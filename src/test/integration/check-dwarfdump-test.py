#!/usr/bin/env python3
"""Controls for complete checker output, including the observed exit-zero failure."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import struct
import runpy


def main():
    repository = Path(__file__).resolve().parents[3]
    root = repository / "build/test-results/check-dwarfdump"
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run.", dir=root))
    print("strict-dwarfdump-test-results=" + str(work), flush=True)
    helper = repository / "src/test/integration/check-dwarfdump.py"
    fixtures = repository / "src/test/fixtures/dwarfdump"
    clean = ("forge-dwarf-check 1 units=1 entries=4 attributes=8 references=1 ranges=1 line_rows=0 "
        "locations=0 expressions=0 frames=0 frame_alignment=0\n")
    historical = (fixtures / "exit-zero-errors-20210528.txt").read_text()
    artifact = work / "input with spaces.dbg"
    artifact.write_bytes(b"private parser control\n")
    fake = work / "replay checker"
    fake.write_text("#!/usr/bin/env python3\n" +
        "import os, pathlib, sys\n" +
        "assert len(sys.argv) == 3 and sys.argv[1] in ('--verify', '--verify-original')\n" +
        "replay = os.environ.get('CHECK_ORIGINAL_REPLAY') if sys.argv[-1] == " +
        "os.environ.get('CHECK_ORIGINAL_PATH') else os.environ['CHECK_REPLAY']\n" +
        "sys.stderr.write(os.environ.get('CHECK_STDERR', ''))\n" +
        "sys.stderr.flush()\n" +
        "sys.stdout.buffer.write(pathlib.Path(replay).read_bytes())\n" +
        "sys.stdout.flush()\n" +
        "sys.exit(int(os.environ.get('CHECK_EXIT', '0')))\n")
    fake.chmod(0o755)

    def run_case(name, text, expected, exit_status=0, stderr=""):
        replay = work / (name + ".replay")
        replay.write_text(text)
        log = work / (name + ".txt")
        environment = dict(os.environ, CHECK_REPLAY=str(replay),
            CHECK_EXIT=str(exit_status), CHECK_STDERR=stderr)
        result = subprocess.run([sys.executable, str(helper), str(artifact), str(log),
            "--tool", str(fake)], env=environment, text=True, capture_output=True)
        (work / (name + ".runner.txt")).write_text(result.stdout + result.stderr)
        metadata = json.loads(log.with_name(log.name + ".check.json").read_text())
        assert (result.returncode == 0) == expected, (name, result.stderr)
        assert (metadata["status"] == "PASS") == expected, (name, metadata)
        assert metadata["exit_status"] == exit_status, (name, metadata)
        assert log.read_bytes() == text.encode(), name
        assert log.with_name(log.name + ".stderr").read_bytes() == stderr.encode(), name
        print(name + "=PASS", flush=True)

    run_case("clean", clean, True)
    # Real retained Ubuntu 20210528 output: its tool returned zero despite
    # line_table=13, harmless_errors=3 and total errors=16.
    run_case("historical-exit-zero-errors", historical, False)
    run_case("old-success-banner", (fixtures / "clean-2.3.2.txt").read_text(), False)
    for field in ("units", "entries", "attributes", "references", "ranges", "line_rows",
            "locations", "expressions", "frames", "frame_alignment"):
        token = re.search(r"\b" + field + r"=\d+", clean)[0]
        run_case("missing-" + field, clean.replace(token, ""), False)
        run_case("duplicate-" + field, clean.replace(token, token + " " + token), False)
    run_case("zero-units", clean.replace("units=1", "units=0"), False)
    run_case("unbounded-counter", clean.replace("entries=4", "entries=99999999999999999999"), False)
    run_case("references-exceed-attributes", clean.replace("references=1", "references=42"), False)
    run_case("missing-frame-record", clean.replace("frame_alignment=0", "frame_alignment=1"), False)
    run_case("trailing-output", clean + "incomplete record\n", False)
    run_case("empty", "", False)
    run_case("nonzero-exit", clean, False, exit_status=7)
    run_case("stderr-warning", clean, False, stderr="warning: unclassified checker problem\n")
    run_case("stderr-before-clean-output", clean, False, stderr="unexpected checker diagnostic\n")
    assert artifact.read_bytes() == b"private parser control\n"

    for destination in ("raw", "stderr", "metadata", "original", "original-stderr"):
        for kind in ("direct", "symlink", "hardlink"):
            case = work / ("alias-" + destination + "-" + kind)
            case.mkdir()
            log = case / "checker.txt"
            suffix = {"raw": "", "stderr": ".stderr", "metadata": ".check.json",
                "original": ".original.txt", "original-stderr": ".original.txt.stderr"}[destination]
            colliding = log.with_name(log.name + suffix)
            original = colliding if kind == "direct" else case / "original.elf"
            original.write_bytes(b"preserve original ELF control\n")
            if kind == "symlink":
                colliding.symlink_to(original)
            elif kind == "hardlink":
                os.link(original, colliding)
            result = subprocess.run([sys.executable, str(helper), str(artifact), str(log),
                "--tool", str(fake), "--original", str(original)], text=True, capture_output=True)
            assert result.returncode != 0 and "aliases an ELF input" in result.stderr, result.stderr
            assert original.read_bytes() == b"preserve original ELF control\n"
            assert artifact.read_bytes() == b"private parser control\n"
    print("all-log-original-aliases=PASS", flush=True)

    # An actual source-built DWARF5 object also exercises the selected checker,
    # independently of the replay controls. No frame data is needed here.
    source = work / "clean.c"
    source.write_text("int clean_value(int input) { return input + 1; }\n")
    original = work / "clean.o"
    subprocess.run(["gcc", "-g", "-gdwarf-5", "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables", "-c", str(source), "-o", str(original)], check=True)
    subprocess.run([sys.executable, str(helper), str(original), str(work / "real-clean.txt")],
        check=True)

    # A separate compiler-built x86 ELF pair has identical inherited frame
    # bytes. This is the only eligible diagnostic family; counts alone cannot
    # establish inheritance. The selected pinned checker reports these records.
    source.write_text("int main(void) { return 0; }\n")
    artifact = work / "compiler.dbg"
    original = work / "compiler.stripped"
    subprocess.run(["gcc", "-g", "-gdwarf-5", "-O0", "-fno-pie", "-no-pie",
        str(source), "-o", str(artifact)], check=True)
    subprocess.run(["objcopy", "--strip-debug", str(artifact), str(original)], check=True)
    without_original = subprocess.run([sys.executable, str(helper), str(artifact),
        str(work / "without-original.txt")], text=True, capture_output=True)
    assert without_original.returncode != 0 and "uncorroborated inherited" in without_original.stderr
    proof = work / "corroborated.txt"
    subprocess.run([sys.executable, str(helper), str(artifact), str(proof),
        "--original", str(original)], check=True)
    evidence = json.loads(proof.with_name(proof.name + ".check.json").read_text())
    assert evidence["inherited_frame_evidence"]["diagnostics"]
    assert evidence["reported_errors"] > 0 and evidence["uncorroborated_errors"] == 0

    # Mutate private copies, preserving the exact original/compiler baselines.
    baseline = original.read_bytes()
    section_offset = struct.unpack_from("<Q", baseline, 40)[0]
    entry_size, section_count, names_index = struct.unpack_from("<HHH", baseline, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", baseline, section_offset + index * entry_size)
        for index in range(section_count)]
    names = sections[names_index]
    strings = baseline[names[4]:names[4] + names[5]]
    frame_index = next(index for index, section in enumerate(sections)
        if strings[section[0]:].split(b"\0", 1)[0] == b".eh_frame")
    # The processor-defined AMD64 frame type must preserve the same identity
    # and payload proof. Never accept that numeric value on other processors.
    checker = runpy.run_path(str(helper))
    typed = work / "processor-typed.elf"
    typed_bytes = bytearray(baseline)
    struct.pack_into("<I", typed_bytes, section_offset + frame_index * entry_size + 4, 0x70000001)
    typed.write_bytes(typed_bytes)
    assert checker['elf_frame_identity'](typed) == checker['elf_frame_identity'](original)
    subprocess.run([sys.executable, str(helper), str(artifact), str(work / "typed-original.txt"),
        "--original", str(typed)], check=True)
    for machine in (3, 8, 40, 183, 243):
        other = bytearray(typed_bytes)
        struct.pack_into("<H", other, 18, machine)
        typed.write_bytes(other)
        try:
            checker['elf_frame_identity'](typed)
            raise AssertionError("processor frame type accepted for another machine")
        except checker['ValidationFailure']:
            pass
    unknown = bytearray(typed_bytes)
    struct.pack_into("<I", unknown, section_offset + frame_index * entry_size + 4, 0x70000002)
    typed.write_bytes(unknown)
    try:
        checker['elf_frame_identity'](typed)
        raise AssertionError("unknown processor frame type accepted")
    except checker['ValidationFailure']:
        pass
    typed.write_bytes(typed_bytes)
    for wide, order in ((False, "<"), (False, ">"), (True, ">")):
        # Metadata-only foreign layouts isolate class/endianness rejection
        # with EM_X86_64 unchanged. The payload is never decoded by this helper.
        data = bytearray(0x400)
        data[:8] = bytes([0x7f, 69, 76, 70, 2 if wide else 1, 1 if order == "<" else 2, 1, 0])
        struct.pack_into(order + "HHI", data, 16, 2, 62, 1)
        sh = 0x100
        if wide:
            struct.pack_into(order + "Q", data, 40, sh)
            struct.pack_into(order + "HHHH", data, 58, 64, 3, 1, 0)
            fmt, size = order + "IIQQQQIIQQ", 64
        else:
            struct.pack_into(order + "I", data, 32, sh)
            struct.pack_into(order + "HHH", data, 46, 40, 3, 1)
            fmt, size = order + "IIIIIIIIII", 40
        names = b"\0.shstrtab\0.eh_frame\0"
        data[0x200:0x200 + len(names)] = names
        struct.pack_into(fmt, data, sh + size, 1, 3, 0, 0, 0x200, len(names), 0, 0, 1, 0)
        struct.pack_into(fmt, data, sh + 2 * size, 11, 0x70000001, 2, 0x1000, 0x300, 4, 0, 0, 4, 0)
        typed.write_bytes(data)
        try:
            checker['elf_frame_identity'](typed)
            raise AssertionError("processor frame type accepted for an unaudited class/byte order")
        except checker['ValidationFailure']:
            pass
        # The same metadata layout still accepts ordinary PROGBITS.
        struct.pack_into(order + "I", data, sh + 2 * size + 4, 1)
        typed.write_bytes(data)
        assert checker['elf_frame_identity'](typed)[1] == b"\0" * 4
    typed.write_bytes(typed_bytes)
    assert original.read_bytes() == baseline
    print("processor-frame-type-and-target-controls=PASS", flush=True)
    sectionless = work / "sectionless.elf"
    erased = bytearray(baseline)
    struct.pack_into("<Q", erased, 40, 0)
    struct.pack_into("<HH", erased, 60, 0, 0)
    sectionless.write_bytes(erased)
    subprocess.run([sys.executable, str(helper), str(artifact), str(work / "bound-frame-reference.txt"),
        "--original", str(sectionless), "--frame-reference", str(original)], check=True)
    truncated = work / "sectionless-trailing-table-removed.elf"
    shortened = erased[:section_offset]
    struct.pack_into("<H", shortened, 58, 0)
    truncated.write_bytes(shortened)
    subprocess.run([sys.executable, str(helper), str(artifact), str(work / "trailing-table-reference.txt"),
        "--original", str(truncated), "--frame-reference", str(original)], check=True)
    for label, data in (
            ("missing-frame-tail", shortened[:sections[frame_index][4] + sections[frame_index][5] - 1]),
            ("changed-retained-byte", shortened[:])):
        if label == "changed-retained-byte":
            data[0x100] ^= 1
        candidate = work / (label + ".elf")
        candidate.write_bytes(data)
        result = subprocess.run([sys.executable, str(helper), str(artifact), str(work / (label + ".txt")),
            "--original", str(candidate), "--frame-reference", str(original)], text=True, capture_output=True)
        assert result.returncode != 0 and ("frame reference" in result.stderr or
            "frame bytes differ" in result.stderr), result.stderr
    for label, offset in (("body", 0x100), ("header", 18), ("frame", sections[frame_index][4])):
        candidate = work / ("reference-mismatch-" + label)
        changed = bytearray(baseline)
        changed[offset] ^= 1
        candidate.write_bytes(changed)
        result = subprocess.run([sys.executable, str(helper), str(artifact),
            str(work / ("reference-mismatch-" + label + ".txt")), "--original", str(sectionless),
            "--frame-reference", str(candidate)], text=True, capture_output=True)
        assert result.returncode != 0 and "frame reference" in result.stderr
    assert sections[frame_index][5] > 4 and baseline[
        sections[frame_index][4] + sections[frame_index][5] - 4:
        sections[frame_index][4] + sections[frame_index][5]] == bytes(4)
    # A table-proven extent can stop before the original zero terminator.
    trimmed = work / "trimmed-frame.dbg"
    data = bytearray(artifact.read_bytes())
    table = struct.unpack_from("<Q", data, 40)[0]
    width, count, names_index_ = struct.unpack_from("<HHH", data, 58)
    headers = [struct.unpack_from("<IIQQQQIIQQ", data, table + i * width) for i in range(count)]
    strings_ = headers[names_index_]
    names_ = data[strings_[4]:strings_[4] + strings_[5]]
    index = next(i for i, h in enumerate(headers) if names_[h[0]:].split(b"\0", 1)[0] == b".eh_frame")
    struct.pack_into("<Q", data, table + index * width + 32, headers[index][5] - 4)
    trimmed.write_bytes(data)
    subprocess.run([sys.executable, str(helper), str(trimmed), str(work / "trimmed-bound-reference.txt"),
        "--original", str(sectionless), "--frame-reference", str(original)], check=True)
    for kind in ("direct", "symlink", "hardlink"):
        collision = work / ("reference-log-alias-" + kind)
        if kind == "direct":
            collision = original
        elif kind == "symlink":
            collision.symlink_to(original)
        else:
            os.link(original, collision)
        result = subprocess.run([sys.executable, str(helper), str(artifact), str(collision),
            "--original", str(sectionless), "--frame-reference", str(original)], text=True, capture_output=True)
        assert result.returncode != 0 and "aliases an ELF input" in result.stderr
        assert original.read_bytes() == baseline
    print("sectionless-frame-reference-byte-binding-and-controls=PASS", flush=True)
    for name, offset in (("frame-byte", sections[frame_index][4]), ("machine", 18),
            ("frame-address", section_offset + frame_index * entry_size + 16)):
        changed = bytearray(baseline)
        changed[offset] ^= 1
        candidate = work / (name + ".elf")
        candidate.write_bytes(changed)
        result = subprocess.run([sys.executable, str(helper), str(artifact),
            str(work / (name + ".txt")), "--original", str(candidate)], text=True, capture_output=True)
        assert result.returncode != 0 and "identities or bytes differ" in result.stderr, result.stderr
    assert original.read_bytes() == baseline

    raw = proof.read_text()
    original_raw = proof.with_name(proof.name + ".original.txt").read_text()
    frame_lines = checker['frame_diagnostics'](raw)
    assert len(set(frame_lines)) >= 2, "multiplicity control needs distinct frame records"
    replay = work / "inherited-replay.txt"
    reference_replay = work / "original-replay.txt"
    for name, side_text, original_text in (
            ("different-diagnostic-offset", raw,
                re.sub(r"kind=(cie|fde)", lambda m: "kind=" + ("fde" if m[1] == "cie" else "cie"), original_raw, count=1)),
            ("duplicate-diagnostic-same-count", raw.replace(frame_lines[1], frame_lines[0], 1),
                original_raw),
            ("extra-emitted-line-error", raw.replace("line_rows=", "line_rows=error"),
                original_raw)):
        replay.write_text(side_text)
        reference_replay.write_text(original_text)
        environment = dict(os.environ, CHECK_REPLAY=str(replay), CHECK_EXIT="0",
            CHECK_ORIGINAL_PATH=str(original), CHECK_ORIGINAL_REPLAY=str(reference_replay))
        result = subprocess.run([sys.executable, str(helper), str(artifact),
            str(work / (name + ".txt")), "--original", str(original), "--tool", str(fake)],
            env=environment, text=True, capture_output=True)
        assert result.returncode != 0, name
    print("inherited-frame-exact-evidence-and-corruption-controls=PASS", flush=True)
    (work / "result.txt").write_text("strict-dwarfdump-controls=PASS\n")
    print("strict-dwarfdump-controls=PASS")


if __name__ == "__main__":
    main()
