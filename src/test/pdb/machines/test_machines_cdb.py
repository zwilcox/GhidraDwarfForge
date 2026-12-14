"""Exercise transcript acceptance for both debugger machines and both address widths."""
from copy import deepcopy
import json
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from machine_debugger_input import select_source_stops
from machines_cdb import check_pair, commands, decode, main, verify_linked_input


class MachineDebuggerTest(unittest.TestCase):
    root = PureWindowsPath(r"D:\fixture\forge")

    def fixture(self, arch):
        arm = arch == "arm64"
        base = 0x7ff600000000 if arm else 0x04000000

        def hexaddr(value):
            digits = f"{value:016x}" if arm else f"{value:08x}"
            return digits[:8] + "`" + digits[8:] if arm else digits

        leaf = "cdecl_calc" if arm else "_cdecl_calc"
        caller = "arm_arguments" if arm else "_entry"
        symbols = {
            leaf: {"display":"cdecl_calc", "rva":0x1000, "parameters":[0x74, 0x74]},
            caller: {"display":caller.lstrip("_"), "rva":0x1030, "parameters":[0] * 11 if arm else []},
        }
        facts = {
            "architecture":arch,
            "symbols":symbols,
            "code":{
                "stops":{"forge_cdecl_stop":0x1004},
                "chain":[caller, leaf],
                "calls":{caller:[{"target":leaf, "return":0x1045}]},
            },
            "steps":[
                {"rva":0x1004,"line":14,"file":"machines.pdb.c","text":"total = first + second;"},
                {"rva":0x1008,"line":15,"file":"machines.pdb.c","text":"observed = total + 1;"},
                {"rva":0x100c,"line":16,"file":"machines.pdb.c","text":"observed = total;"},
                {"rva":0x1010,"line":17,"file":"machines.pdb.c","text":"return total;"},
            ],
        }
        text = [
            "FORGE-MACHINE-MODULE",
            f"{hexaddr(base)} {hexaddr(base+0x8000)} machines (private pdb symbols) {self.root/'machines.pdb'}",
            f"Loaded symbol image file: {self.root/'machines.exe'}",
            "FORGE-MACHINE-NAMES",
            f"prv func {hexaddr(base+0x1000)} 12 machines!cdecl_calc (int, int)",
        ]
        argtypes = ", ".join(["int", "double", "struct FloatPair"] + ["int"] * 8) if arm else "void"
        text.append(f"prv func {hexaddr(base+0x1030)} 38 machines!{symbols[caller]['display']} ({argtypes})")
        text.extend(["FORGE-MACHINE-LAYOUT", "struct FloatPair, 2 elements, 0x8 bytes",
                     "   +0x000 low  : Float", "   +0x004 high : Float"] if arm else
                    ["FORGE-MACHINE-LAYOUT", "struct Accumulator, 1 element, 0x4 bytes", "   +0x000 base : Int4B"])
        if arm:
            facts["code"]["stops"]["forge_arm_arguments_stop"] = 0x1038
            text.extend(["FORGE-MACHINE-ARGUMENTS",f"MACHINE-PC {hexaddr(base+0x1038)}",
                        "@d0 double scale = 4.0",f"{hexaddr(0x9000)} struct FloatPair weight = struct FloatPair",
                        "MACHINE-LOW-MATCH 1", "MACHINE-HIGH-MATCH 1"])
            for idx, (name,value) in enumerate(zip(("first","second","third","fourth","fifth","sixth","seventh","eighth","ninth"),
                                                  (7,11,3,4,5,6,7,8,9))):
                location = f"@w{idx}" if idx < 8 else hexaddr(0x9200)
                text.append(f"{location} int {name} = 0n{value}")
        text.extend(["FORGE-MACHINE-LEAF",f"MACHINE-PC {hexaddr(base+0x1004)}",
                     f"{hexaddr(0x9104)} int first = 0n7",f"{hexaddr(0x9108)} int second = 0n11"])
        if not arm:
            text.extend(["FORGE-MACHINE-STACK","0019ee10 04001045 machines!cdecl_calc+0x4",
                         "0019ee20 77000000 machines!entry+0x15"])
        for index, step in enumerate(facts["steps"]):
            text.extend([f"FORGE-MACHINE-STEP{index}",f"MACHINE-PC {hexaddr(base+step['rva'])}"])
            if index == 1:
                text.extend([f"{hexaddr(0x9104)} int first = 0n7", f"{hexaddr(0x9108)} int second = 0n11"])
            text.extend([f"{self.root/step['file']}({step['line']})","MACHINE-LISTING",
                         f">  {step['line']}: {step['text']}","MACHINE-LISTING-END"])
        text.append("FORGE-MACHINE-END")
        return facts,"\n".join(text)

    def test_checks_layout_name_size_offsets_and_scalar_types_in_each_debugger(self):
        for arch, name in (("x86", "Accumulator"), ("arm64", "FloatPair")):
            facts, log = self.fixture(arch)
            self.assertIn("dt -v machines!" + name, commands(facts, self.root))
            layout = decode(log, self.root, facts)["layout"]
            self.assertEqual(name, layout["name"])
            changes = [("struct " + name, "struct Elsewhere")]
            if arch == "x86":
                changes += [("0x4 bytes", "0x8 bytes"), ("base : Int4B", "base : Uint4B"),
                            ("+0x000 base", "+0x004 base")]
            else:
                changes += [("0x8 bytes", "0x10 bytes"), ("high : Float", "high : Int4B"),
                            ("+0x004 high", "+0x000 high"), ("+0x004 high", "+0x004 low")]
            for expected, wrong in changes:
                with self.subTest(architecture=arch, change=wrong), self.assertRaises(ValueError):
                    self.assertIn(expected, log)
                    decode(log.replace(expected, wrong), self.root, facts)

    def test_compares_floating_members_before_any_integer_conversion(self):
        facts, _ = self.fixture("arm64")
        script = commands(facts, self.root)
        self.assertIn('.printf "MACHINE-LOW-MATCH %d\\n", @@c++(weight.low == 1)', script)
        self.assertIn('.printf "MACHINE-HIGH-MATCH %d\\n", @@c++(weight.high == 2)', script)

    def test_starts_after_compiler_line_reordering_without_skipping_later_transitions(self):
        source = [f"statement {line}" for line in range(1, 18)]
        instructions = range(0x1008, 0x1024, 4)
        rows = dict(zip(instructions, [("machines.cpp", line) for line in (10, 12, 11, 12, 13, 14, 15)]))
        stops = select_source_stops(rows, instructions, "machines.cpp", source)
        self.assertEqual([0x1010, 0x1014, 0x1018, 0x101c], [stop["rva"] for stop in stops])
        self.assertEqual(source[10:14], [stop["text"] for stop in stops])
        with self.assertRaises(ValueError):
            select_source_stops(rows, range(0x1008, 0x101c, 4), "machines.cpp", source)
        del rows[0x1018]
        with self.assertRaisesRegex(ValueError, "contiguous"):
            select_source_stops(rows, instructions, "machines.cpp", source)

    def test_rechecks_the_manifest_against_the_linker_and_pdb(self):
        returned = {"code": {"calls": [4101]}, "locationsAtStops": {"first": [(0x1141, None)]}}
        manifest = {"architecture": "x86", "code": {"calls": [4101]},
                    "locationsAtStops": {"first": [[0x1141, None]]}}
        with patch("machines_cdb.verify", return_value=returned) as linked:
            verify_linked_input(self.root, self.root / "machines.pdb", manifest)
            linked.assert_called_once_with(self.root, "x86", self.root / "machines.pdb")
            for key, wrong in (("code", {"calls": [4102]}), ("locationsAtStops", {})):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                    verify_linked_input(self.root, self.root / "machines.pdb", dict(manifest, **{key: wrong}))

    def test_requires_linker_evidence_before_starting_the_debugger(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            debugger = root / "cdb.exe"
            debugger.touch()
            reference = root / "compiler"
            reference.mkdir()
            (reference / "machines.map").write_text("linker output\n", encoding="utf-8")
            (reference / "instructions.txt").write_text("disassembly\n", encoding="utf-8")
            manifest = reference / "manifest.json"
            args = ["machines_cdb.py", "--inputs", str(root), "--out", str(root / "out"),
                    "--architecture", "x86", "--compiler-reference-only"]
            with (patch("sys.argv", args), patch("machines_cdb.find_cdb", return_value=debugger),
                  patch("machines_cdb.PeImage") as image, patch("machines_cdb.subprocess.run") as run):
                image.return_value.machine = 0x14c
                manifest.write_text("{}", encoding="utf-8")
                with self.assertRaisesRegex(KeyError, "linkerEvidenceSha256"):
                    main()
                manifest.write_text(json.dumps({"linkerEvidenceSha256": {}}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "linker map or disassembly changed"):
                    main()
                run.assert_not_called()

    def test_binds_the_compiler_and_forge_sessions_to_one_image_with_distinct_pdbs(self):
        compiler = {"imageSha256": "a" * 64, "pdbSha256": "b" * 64, "code": {"stops": {"leaf": 42}}}
        forge = dict(compiler, pdbSha256="c" * 64)
        check_pair(compiler, forge)
        for override in ({"imageSha256": "d" * 64}, {"code": {"stops": {"leaf": 43}}},
                         {"pdbSha256": compiler["pdbSha256"]}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                check_pair(compiler, {**forge, **override})

    def test_requires_names_types_locations_returns_and_three_source_steps(self):
        for arch in ("x86","arm64"):
            facts, log = self.fixture(arch)
            with self.subTest(architecture=arch):
                observation = decode(log,self.root,facts)
                self.assertEqual(observation["sourceSteps"], facts["steps"])
                alternate = log.replace("machines (private pdb symbols)", "machines C (pdb symbols)")
                self.assertEqual(observation, decode(alternate, self.root, facts))
                prompt_log = "\n".join("0:000> 0:000> " + line for line in log.splitlines())
                self.assertEqual(observation, decode(prompt_log, self.root, facts))
                script = commands(facts,self.root)
                self.assertEqual(script.count("p"),3)
                first_step = script.index(".echo FORGE-MACHINE-STEP1")
                self.assertEqual(script[first_step + 2], "dv /t /v")
                self.assertEqual("k" in script, arch == "x86")
                self.assertEqual("bp machines+0x1038" in script, arch == "arm64")
            corrupt = [
                ("machines.exe","other.exe"), ("machines.pdb\n","other.pdb\n"),
                ("private pdb symbols", "deferred"),
                ("prv func", "pub func"),
                ("machines!cdecl_calc (int, int)", "machines!cdecl_calc (float, int)"),
                ("int first = 0n7", "int first = 0n17"),
                (">  17: return total;", "   17: return total;"),
                (">  17: return total;", ">  17: return first;"),
                ("FORGE-MACHINE-STEP1","FORGE-MACHINE-STEP0"),
                ("FORGE-MACHINE-STEP3",""),
            ]
            if arch == "arm64":
                corrupt.extend([("MACHINE-LOW-MATCH 1","MACHINE-LOW-MATCH 0"),
                                ("MACHINE-HIGH-MATCH 1","MACHINE-HIGH-MATCH 0"), ("double scale = 4.0","double scale = 8.0"),
                                ("int ninth = 0n9","int ninth = 0n11")])
            else:
                corrupt.append(("0019ee10 04001045", "0019ee10 04001041"))
            for good, bad in corrupt:
                with self.subTest(architecture=arch, change=bad), self.assertRaises(ValueError):
                    self.assertIn(good,log)
                    decode(log.replace(good,bad),self.root,facts)
            wrong_pc = deepcopy(facts)
            wrong_pc["steps"][3]["rva"] += 1
            with self.assertRaises(ValueError):
                decode(log,self.root,wrong_pc)
            short_manifest = dict(facts, steps=facts["steps"][:2])
            with self.assertRaises(ValueError):
                commands(short_manifest, self.root)
            with self.assertRaises(ValueError):
                decode(log, self.root, short_manifest)
            prefix, tail = log.split("FORGE-MACHINE-STEP1", 1)
            with self.assertRaises(ValueError):
                decode(prefix + "FORGE-MACHINE-STEP1" + tail.replace("int second = 0n11", "int second = 0n0", 1),
                       self.root, facts)


if __name__ == "__main__":
    unittest.main()
