import unittest
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from check_pretty import check_renamed_procedure, collect, inspect_output


GUID = "{01234567-89AB-CDEF-0123-456789ABCDEF}"
DUMP = f"  Age: 1\n  GUID: {GUID}\n"
PRETTY = f"Summary for fixture.pdb\n  Size: 100 bytes\n  Guid: {GUID}\n  Age: 1\n---COMPILANDS---\n---TYPES---\n"


class PrettyFixtureTests(unittest.TestCase):
    def test_windows_export_inventory_requires_each_fixture_and_its_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = {}
            def pdb(name):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                data = name.encode()
                path.write_bytes(data)
                expected[name] = sha256(data).hexdigest()
                return expected[name]

            def report(name, fields):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(fields), encoding="utf-8")

            runs = {delta: {"debugSha256": pdb(f"pdb-names/case-{delta}/fixture.pdb")} for delta in ("0","0x2000000")}
            report("pdb-names/validation.json", {"runs":runs, "ownedReplacement": {
                "beforePdbSha256":runs["0"]["debugSha256"], "afterPdbSha256":pdb("pdb-names/owned-replacement/fixture.pdb")}})
            for suite, key in (("types", "pdb-hashes.json"), ("locals", "manifest.json")):
                hashes = {kind:pdb(f"pdb-{suite}/inputs/{kind}/{suite}.pdb") for kind in ("compiler","forge")}
                report(f"pdb-{suite}/inputs/{key}", hashes if suite == "types" else {"pdbSha256":hashes})
            for mode in ("single","split"):
                directory = f"pdb-lines/inputs/{mode}"
                report(directory+"/manifest.json", {"files":{"steps.pdb":pdb(directory+"/steps.pdb")}})
            for arch in ("arm32","mips","powerpc","sh4"):
                directory = f"pdb-experimental/{arch}"
                report(directory+"/result.json", {"hashes":{"output":pdb(directory+"/generated/legacy.pdb")}})

            self.assertEqual(collect(root, windows_exports=True), expected)
            with self.assertRaises(FileNotFoundError):
                collect(root)
            (root/"pdb-experimental/sh4/generated/legacy.pdb").write_bytes(b"wrong fixture")
            with self.assertRaisesRegex(ValueError, "Missing or changed fixture"):
                collect(root, windows_exports=True)

    def test_structural_and_semantic_identity_and_size_must_agree(self):
        path = "pdb-names/case-0/fixture.pdb"
        self.assertEqual(inspect_output(path, 100, DUMP, PRETTY)["age"], 1)
        for invalid in (PRETTY.replace("Age: 1","Age: 2"), PRETTY.replace("01234567","01234568"),
                        PRETTY.replace("100 bytes", "10 bytes"), PRETTY + "Age: 1\n",
                        PRETTY.replace("---COMPILANDS---",""), "llvm-pdbutil: Success\n"):
            with self.subTest(output=invalid):
                with self.assertRaises(ValueError):
                    inspect_output(path, 100, DUMP, invalid)

    def test_require_recovered_type_at_a_declaration_boundary(self):
        path = "pdb-experimental/sh4/generated/legacy.pdb"
        good = PRETTY + "Classes: (Showing 2 items)struct RecoveredPairstruct Later\n"
        self.assertEqual(inspect_output(path, 100, DUMP, good)["types"], ["RecoveredPair"])
        for suffix in ("struct Other\n", "struct RecoveredPairExtra\n", "RecoveredPair\n"):
            with self.subTest(suffix=suffix):
                with self.assertRaises(ValueError):
                    inspect_output(path, 100, DUMP, PRETTY + suffix)

    def test_separates_original_and_recovered_arm_structures(self):
        path = "pdb-experimental/arm32/compiler/legacy.pdb"
        original = PRETTY + "struct ForgePair\n"
        self.assertEqual(inspect_output(path, 100, DUMP, original)["types"], ["ForgePair"])
        with self.assertRaisesRegex(ValueError, "Missing semantic type"):
            inspect_output(path, 100, DUMP, PRETTY + "struct RecoveredPair\n")

    def test_rename_requires_the_new_procedure_in_the_symbol_stream(self):
        row = "120 | S_GPROC32 [size = 48] `revised_scale`\n"
        self.assertEqual(check_renamed_procedure(row), "revised_scale")
        for incorrect in (row.replace("S_GPROC32", "S_PUB32"), row * 2, row + row.replace("revised", "curated")):
            with self.subTest(records=incorrect), self.assertRaisesRegex(ValueError, "analyst rename"):
                check_renamed_procedure(incorrect)

    def test_read_all_aggregate_and_enum_types_in_typed_fixture(self):
        path = "pdb-types/inputs/forge/types.pdb"
        good = PRETTY + "enum Color : unsigned short {\n Red = 3\n Blue = 11\n}\nstruct Chainstruct Flagsstruct Pairunion Word\n"
        self.assertEqual(inspect_output(path, 100, DUMP, good)["types"], ["Chain","Flags","Pair","Word"])
        for old,new in (("union Word","union Wrong"), ("Blue = 11","Blue = 12"), ("enum Color","class Color")):
            with self.assertRaises(ValueError):
                inspect_output(path, 100, DUMP, good.replace(old, new))


if __name__ == "__main__":
    unittest.main()
