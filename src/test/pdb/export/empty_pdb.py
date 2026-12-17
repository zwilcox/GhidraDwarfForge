"""Build PE fixtures, export each with the installed extension, and prepare the hosted cdb inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
from build_prototype import HERE, MsfFile, PeImage, TARGETS
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "integration"))
from integration_coverage import Collection, save

PDB_NAME = "analysis-symbols.pdb"
NB10_NAME = "legacy.pdb"
NB10_AGE = 7
NB10_SIGNATURE = 0xD19A3205
REPORT = re.compile(r"^INFO\s+GhidraDwarfForge\.java> GhidraDwarfForge report: (\{.*\})", re.MULTILINE)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, directory, transcript, env=None):
    with transcript.open("w", encoding="utf-8") as stream:
        subprocess.run(command, cwd=directory, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=300, env=env)


def verify_module_build_info(ipi, symbols, object_name, *, required):
    # Resolve the module symbol through IPI, including all five build arguments.
    links = re.findall(r"S_BUILDINFO \[size = \d+\] BuildId = `(0x[0-9A-Fa-f]+)`", symbols)
    header, first, end, size = struct.unpack_from("<IIII", ipi, 4)
    assert header >= 56 and first == 0x1000 and end >= first and header + size == len(ipi)
    if first == end:
        assert not required and "S_BUILDINFO" not in symbols and size == 0, "missing or inconsistent module build information"
        return
    symbol_id, = links
    lf_buildinfo, lf_string_id = 0x1603, 0x1605
    records = {}
    offset = header
    for index in range(first, end):
        length, kind = struct.unpack_from("<HH", ipi, offset)
        following = offset + 2 + length
        assert length >= 2 and following <= len(ipi), (index, length)
        records[index] = kind, ipi[offset + 4:following]
        offset = following
    assert offset == len(ipi)
    build_id = int(symbol_id, 16)
    assert [index for index, (kind, _) in records.items() if kind == lf_buildinfo] == [build_id], symbol_id
    count, *arguments = struct.unpack_from("<H5I", records[build_id][1])
    assert count == 5
    values = []
    for argument in arguments:
        kind, data = records[argument]
        assert kind == lf_string_id and struct.unpack_from("<I", data)[0] == 0, argument
        values.append(data[4:data.index(b"\0", 4)].decode("utf-8"))
    assert values == ["", "GhidraDwarfForge", object_name, "", ""], values


def verify_pdb(path, target, guid, age, signature, symbols, object_name):
    pdb = MsfFile(path.read_bytes())
    info = pdb.read(1)
    dbi = pdb.read(3)
    assert info[12:28] == guid and struct.unpack_from("<II", info, 4) == (signature, age)
    assert struct.unpack_from("<I", dbi, 8)[0] == age
    assert struct.unpack_from("<H", dbi, 58)[0] == target
    assert struct.unpack_from("<i", dbi, 24)[0] > 0, "missing recovered module debug information"
    for stream in (2, 4):
        data = pdb.read(stream)
        header, first, end, record_bytes = struct.unpack_from("<IIII", data, 4)
        assert header >= 56 and first == 0x1000 and end >= first and header + record_bytes == len(data)
        offset = header
        for index in range(first, end):
            length = struct.unpack_from("<H", data, offset)[0]
            assert length >= 2 and offset + length + 2 <= len(data), (stream, index)
            offset += length + 2
        assert offset == len(data)
        if stream == 2:
            assert end > first, "missing type records for recovered functions"
    verify_module_build_info(pdb.read(4), symbols, object_name, required=True)


def export_case(args, root, pe, origin, guid, age, signature, leaf, collection, *, variant=None):
    fixture = root / (variant or origin)
    input_dir = fixture / "input"
    input_dir.mkdir(parents=True)
    original = input_dir / "fixture.exe"
    original.write_bytes(pe.data)
    before = sha(original)
    files = {}
    for execution in ("first", "repeat"):
        case = fixture / execution
        case.mkdir()
        pdb = (input_dir if execution == "first" else case) / leaf
        command = [args.wrapper, "--ghidra-dir=" + str(args.ghidra), "--import=" + str(original)]
        if execution == "repeat":
            # Publish a fresh pair while keeping the PE path bound into the PDB unchanged.
            command.append("--output=" + str(pdb))
        transcript = case / "export.log"
        with collection.jvm_option(f"{root.name}-{variant or origin}-{execution}") as option:
            env = os.environ.copy()
            if option:
                if any(re.search(r'[\s"&|<>^()%!$\x60]', str(path)) for path in (collection.agent, collection.root)):
                    raise ValueError("The headless launcher requires plain coverage paths")
                env['GHIDRA_HEADLESS_JAVA_OPTIONS'] = ' '.join(filter(None, (
                    env.get('GHIDRA_HEADLESS_JAVA_OPTIONS'), option)))
            run(command, case, transcript, env)
        matches = REPORT.findall(transcript.read_text(encoding="utf-8"))
        assert len(matches) == 1, transcript
        report = json.loads(matches[0])
        assert (report["status"], report["format"], report["identitySource"], report["machine"],
                report["guidWire"], report["age"], report["signature"]) == (
                    "SUCCESS", "PE_PDB", origin, pe.machine, guid.hex(), age, signature), report
        assert report["functionsExported"] >= 2 and report["publicNamesExported"] >= 1, report
        source = pdb.with_name(leaf + ".c")
        assert source.stat().st_size and before == sha(original), original
        for name, path in (("input", original), ("output", pdb), ("source", source)):
            assert Path(report["artifacts"][name + "Path"]).samefile(path)
            assert report["artifacts"][name + "Sha256"] == sha(path)
        transcript = case / "pdbutil.log"
        run([args.pdbutil, "dump", "-summary", "-streams", "-modules", "-types", "-ids", "-symbols", pdb],
            case, transcript)
        verify_pdb(pdb, pe.machine, guid, age, signature, transcript.read_text(encoding="utf-8"), original.name + ".obj")
        if execution == "first":
            # Archive the default pair so Ghidra cannot load it during the next import.
            files = {"fixture.exe": original, leaf: pdb.rename(case / leaf),
                     source.name: source.rename(case / source.name)}
        else:
            for artifact in (pdb, source):
                assert files[artifact.name].read_bytes() == artifact.read_bytes(), (origin, artifact.name)
    return files


def build(args, arch, output, collection):
    work = output / "diagnostics" / arch
    work.mkdir(parents=True)
    run([args.clang, "--target=" + TARGETS[arch], "-O0", "-g", "-gcodeview", "-ffreestanding",
         "-fno-stack-protector", "-c", HERE / "fixture.c", "-o", "fixture.obj"], work, work / "compile.log")
    run([args.linker, "/entry:entry", "/subsystem:console", "/nodefaultlib", "/debug", "/Brepro",
         "/pdb:reference.pdb", "/pdbaltpath:" + PDB_NAME, "/out:fixture.exe", "fixture.obj"],
        work, work / "link.log")
    pe = PeImage((work / "fixture.exe").read_bytes())
    guid, age, leaf = pe.rsds()
    assert leaf == PDB_NAME
    header = struct.unpack_from("<I", pe.data, 60)[0]
    timestamp = struct.unpack_from("<I", pe.data, header + 8)[0]
    rsds_files = export_case(args, work, pe, "RSDS", guid, age, timestamp, leaf, collection)
    nb10 = pe.with_nb10(NB10_SIGNATURE, NB10_AGE).with_pdb_path(NB10_NAME)
    nb10_files = export_case(args, work, nb10, "NB10", hashlib.sha256(nb10.data).digest()[:16],
        NB10_AGE, NB10_SIGNATURE, NB10_NAME, collection)
    run([args.linker, "/entry:entry", "/subsystem:console", "/nodefaultlib", "/build-id", "/Brepro",
         "/out:build-id.exe", "fixture.obj"], work, work / "link-build-id.log")
    build_id = PeImage((work / "build-id.exe").read_bytes())
    build_guid, build_age, build_name = build_id.rsds()
    assert build_name == "" and build_id.codeview()[2] == 25, "expected a build-ID-only RSDS record"
    build_header = struct.unpack_from("<I", build_id.data, 60)[0]
    build_timestamp = struct.unpack_from("<I", build_id.data, build_header + 8)[0]
    build_files = export_case(args, work, build_id, "RSDS", build_guid, build_age, build_timestamp,
        "fixture.pdb", collection, variant="RSDS-build-id")
    bare = pe.without_debug_directory()
    hashed = hashlib.sha256(bare.data).digest()
    bare_files = export_case(args, work, bare, "IMAGE_SHA256", hashed[:16],
        1, int.from_bytes(hashed[16:20], "little"), "fixture.pdb", collection)
    assert hashed[:16] != guid
    # Ship only the original module and the chosen production PDB to each debugger scenario.
    # The compiler PDB stays on the Linux producer, outside the Windows symbol search path.
    payload = output / "inputs" / arch
    manifest = {}
    for label, pdb_name, files, symbols in (
            ("matched-rsds", leaf, rsds_files, rsds_files[leaf]),
            ("matched-nb10", NB10_NAME, nb10_files, nb10_files[NB10_NAME]),
            ("build-id-match", "fixture.pdb", build_files, build_files["fixture.pdb"]),
            ("build-id-mismatch", "fixture.pdb", build_files, bare_files["fixture.pdb"]),
            ("forced-no-directory", "fixture.pdb", bare_files, bare_files["fixture.pdb"]),
            ("wrong-identity", leaf, rsds_files, bare_files["fixture.pdb"])):
        directory = payload / label
        directory.mkdir(parents=True)
        for name, source in (("fixture.exe", files["fixture.exe"]), (pdb_name, symbols)):
            shutil.copyfile(source, directory / name)
        manifest[label] = {"pdb": pdb_name, "imageSha256": sha(directory / "fixture.exe"),
            "pdbSha256": sha(directory / pdb_name)}
    (payload / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
    return {label: {**manifest[label], "sourceSha256": sha(files[manifest[label]["pdb"] + ".c"])}
        for label, files in (("matched-rsds", rsds_files), ("matched-nb10", nb10_files),
            ("build-id-match", build_files), ("forced-no-directory", bare_files))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", type=Path, required=True)
    parser.add_argument("--wrapper", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--linker", default="lld-link-18")
    parser.add_argument("--pdbutil", default="llvm-pdbutil-18")
    options = parser.parse_args()
    options.ghidra = options.ghidra.resolve(strict=True)
    options.wrapper = options.wrapper.resolve(strict=True)
    installed = options.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    collection = Collection("host-pe-export", installed, "headless")
    records = {}
    for architecture in TARGETS:
        records[architecture] = build(options, architecture, options.out.resolve(), collection)
        print(f"{architecture}: repeated named and nameless RSDS, NB10 and PE-hash exports passed", flush=True)
    receipt = options.out / "pe-exports.json"
    save(receipt, {"status": "PASS_HOST_PE_EXPORT", "exports": records})
    collection.finish(receipt)
