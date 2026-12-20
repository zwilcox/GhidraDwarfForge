#!/usr/bin/env python3
"""Live native GDB check of production mapping arithmetic.

Uses compiler DWARF as an independent consumer reference. This is a prerequisite
test, not acceptance of Forge companion generation or lifecycle integration.
All files are newly created under build/test-results; input copies are hashed.
The reference is the complete compiler ELF, preserving valid program headers.
"""

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile
from integration_coverage import Collection


ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "build/test-results/gdb-loader-mappings"
ENGINE = ROOT / "src/main/resources/ghidradwarfforge/gdb/loader.py"


def run(argv, cwd, log):
    result = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, timeout=60)
    log.write_text(result.stdout)
    if result.returncode:
        raise RuntimeError(f"failed {argv!r}; see {log}")
    return result.stdout


def elf_loads(path):
    # Independent ELF program-header decoding. Do not import production ELF
    # parsing or assume .text equals the first mapped segment.
    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF":
        raise ValueError("fixture is not ELF")
    order = "<" if raw[5] == 1 else ">"
    bits = {1: 32, 2: 64}[raw[4]]
    if bits == 64:
        offset = struct.unpack_from(order + "Q", raw, 32)[0]
        size, count = struct.unpack_from(order + "HH", raw, 54)
        layout = "IIQQQQQQ"
    else:
        offset = struct.unpack_from(order + "I", raw, 28)[0]
        size, count = struct.unpack_from(order + "HH", raw, 42)
        layout = "IIIIIIII"
    segments = []
    checks = []
    for index in range(count):
        entry = struct.unpack_from(order + layout, raw, offset + size * index)
        if entry[0] == 1:
            if bits == 64:
                segment = [entry[2], entry[3], entry[5], entry[6]]
                flags = entry[1]
            else:
                segment = [entry[1], entry[2], entry[4], entry[5]]
                flags = entry[6]
            segments.append(segment)
            if flags & 1 and not flags & 2 and segment[2]:
                checks.append({"address": segment[1], "size": segment[2],
                    "sha256": hashlib.sha256(raw[segment[0]:segment[0] + segment[2]]).hexdigest()})
    return bits, segments, checks


def manifest(original, sidecar, source, bits, segments, checks):
    result = {"schema": 1, "address_bits": bits, "segments": segments, "checks": checks}
    for role, path in (("target", original), ("sidecar", sidecar), ("source", source)):
        result[role] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    return result


def quote(path):
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def python_command(source):
    return "python\n" + source + "\nend\n"


def validate_reference(original, sidecar, directory):
    for index, arguments in enumerate((['-h'], ['-S'], ['--debug-dump=info'],
            ['--debug-dump=abbrev'], ['--debug-dump=aranges'],
            ['--debug-dump=decodedline'], ['-n'])):
        output = run(["readelf", *arguments, str(sidecar)], directory,
            directory / f"readelf-sidecar-{index}.txt")
        if "error:" in output.lower() or "warning:" in output.lower():
            raise AssertionError("compiler reference has a readelf diagnostic")
    for flag in ("h", "S", "n"):
        run(["readelf", "-" + flag, str(original)], directory,
            directory / f"readelf-original-{flag}.txt")
    output = run(["llvm-dwarfdump", "--verify", str(sidecar)], directory,
        directory / "llvm-verify.txt")
    if "No errors." not in output or "error:" in output.lower() or "warning:" in output.lower():
        raise AssertionError("compiler reference failed LLVM verification")
    # A zero exit status alone does not establish a complete strict validator receipt.
    # Corroborate inherited frame diagnostics against the original ELF bytes.
    run([sys.executable, str(Path(__file__).with_name("check-dwarfdump.py")),
        str(sidecar), str(directory / "dwarfdump.txt"),
        "--tool", os.environ.get("DWARFDUMP", "forge-dwarf-check"),
        "--original", str(original)], directory, directory / "strict-check.txt")
    strict = json.loads((directory / "dwarfdump.txt.check.json").read_text())
    if strict["status"] != "PASS" or strict["exit_status"] != 0:
        raise AssertionError("matched companion failed strict DWARF validation")


def generated_companion(directory, original, reference, source, classpath, coverage):
    if classpath is None:
        return reference, None
    sidecar = directory / "matched companion.dbg"
    companion = directory / "matched companion.dbg.gdb.py"
    command = ["java", "-cp", classpath, "ghidradwarfforge.elf.GdbCompanionSmoke",
        str(original), str(reference), str(source), str(sidecar), str(companion)]
    session = coverage.session(command, directory.name) if coverage else nullcontext(command)
    with session as measured:
        run(measured, directory, directory / "companion-generation.txt")
    return sidecar, companion


def registration(binding, companion):
    if companion is None:
        return python_command(f"identifier = loader.register({binding!r})")
    # Exercise the documented source command twice: sourcing an unchanged
    # companion must not duplicate commands, manifests or event handlers.
    return "source " + str(companion) + "\nsource " + str(companion) + "\n" + python_command(
        "assert len(gdb._forge_loader_registry_v1.manifests) == 1\n"
        "identifier = next(iter(gdb._forge_loader_registry_v1.manifests))")


def rejection_checks():
    return python_command("""registry = gdb._forge_loader_registry_v1
assert not registry.loaded
before = list(gdb.objfiles())
for option in (' --bias 0x1', ' --module /definitely/not/the/selected/module'):
    try:
        gdb.execute('forge-load ' + identifier + option)
    except gdb.error:
        pass
    else:
        raise AssertionError('contradictory runtime mapping accepted')
    assert list(gdb.objfiles()) == before
for role in ('target', 'sidecar', 'source', 'checks'):
    bad = json.loads(json.dumps(registry.manifests[identifier]))
    if role == 'checks':
        bad[role][-1]['sha256'] = '0' * 64
    else:
        bad[role]['sha256'] = '0' * 64
    bad_id = registry.register(bad)
    try:
        gdb.execute('forge-load ' + bad_id)
    except gdb.error as error:
        assert 'mismatch' in str(error)
    else:
        raise AssertionError('mismatched companion accepted: ' + role)
    assert list(gdb.objfiles()) == before
    assert not registry.loaded
print('FORGE_REJECTIONS=PASS')""")


def shared_stop_observations():
    return python_command("""import os, shutil
registry = gdb._forge_loader_registry_v1
other = json.loads(json.dumps(registry.manifests[identifier]))
alternate = other['sidecar']['path'] + '.second.dbg'
shutil.copyfile(other['sidecar']['path'], alternate)
other['sidecar']['path'] = alternate
if 'name' in other['sidecar']:
    other['sidecar']['name'] = os.path.basename(alternate)
alternate_id = registry.register(other)
assert gdb.parameter('forge-verify') == 'stop'
loaded = gdb.execute('forge-load ' + alternate_id, to_string=True)
assert 'Forge rechecks executable bytes at each stop' in loaded, loaded
engine = registry.stopped.__globals__
compute = engine['_runtime_digest']
snapshot = registry.read_mappings
digests, maps = [], []
def measured_digest(address, size, read):
    digests.append((address, size))
    return compute(address, size, read)
def measured_mappings():
    maps.append(None)
    return snapshot()
engine['_runtime_digest'] = measured_digest
registry.read_mappings = measured_mappings
try:
    expected = {(registry.loaded[identifier]['bias'] + row['address'], row['size']) for row in other['checks']}
    for repeat in range(2):
        digests.clear()
        maps.clear()
        gdb.execute('stepi', to_string=True)
        assert set(digests) == expected and len(digests) == len(expected), digests
        assert len(maps) == 1 and len(registry.loaded) == 2, (maps, registry.loaded)
    # The load-only setting reads neither code nor mappings at a stop.
    gdb.execute('set forge-verify load', to_string=True)
    assert 'only at forge-load' in gdb.execute('show forge-verify', to_string=True)
    digests.clear()
    maps.clear()
    gdb.execute('stepi', to_string=True)
    assert not digests and not maps and len(registry.loaded) == 2, (digests, maps, registry.loaded)
finally:
    gdb.execute('set forge-verify stop', to_string=True)
    engine['_runtime_digest'] = compute
    del registry.read_mappings
    gdb.execute('forge-unload ' + alternate_id)
print('FORGE_TWO_COMPANION_STOPS=PASS')""")


def foreign_inferior_events():
    return python_command("""registry = gdb._forge_loader_registry_v1
owner = gdb.selected_inferior()
state = registry.loaded[identifier]
owned = state['object']
sidecar_path = loader._quote(owned.filename)
# Deliver a real new-inferior event after changing the selected program space.
# This ordering exercises callbacks independently of GDB's current selection.
events = []
capture = events.append
bus = gdb.events.new_inferior
handler = next(fn for event, fn in registry.handlers if event is bus)
bus.disconnect(handler)
bus.connect(capture)
try:
    gdb.execute('add-inferior', to_string=True)
finally:
    bus.disconnect(capture)
    bus.connect(handler)
other = events[0].inferior
gdb.execute('inferior %d' % other.num, to_string=True)
gdb.execute('file ' + loader._quote(state['module']), to_string=True)
gdb.execute('add-symbol-file ' + sidecar_path + ' -o ' + hex(state['bias']), to_string=True)
foreign = next(obj for obj in gdb.objfiles() if obj.filename == owned.filename)
assert foreign != owned and foreign.progspace != owned.progspace
assert owned.is_valid() and not state['pending']
handler(events[0])
assert state['pending'] and owned.is_valid() and foreign.is_valid()
gdb.execute('forge-load --list', to_string=True)
assert foreign.is_valid() and owned.is_valid()
gdb.execute('inferior %d' % owner.num, to_string=True)
gdb.execute('forge-load --list', to_string=True)
assert identifier not in registry.loaded and not owned.is_valid()
assert foreign.is_valid(), 'unloaded the user-selected sidecar in the other program space'
gdb.execute('remove-inferiors %d' % other.num, to_string=True)
gdb.execute('forge-load ' + identifier)
assert registry.loaded[identifier]['object'].is_valid()
print('FORGE_PROGRAM_SPACE=PASS')""")


def live_check(directory, role, classpath, coverage):
    source = directory / "mapping fixture.c"
    source.write_text("""volatile int mapping_global = 7;
__attribute__((noinline)) int mapping_function(int left, int right) {
    mapping_global = left + right;
    return mapping_global;
}
int main(void) { return mapping_function(19, 23) == 42 ? 0 : 1; }
""")
    original = directory / "mapping target"
    sidecar = directory / "mapping target.dbg"
    flags = ["-fPIE", "-pie"] if role == "pie" else ["-fno-pie", "-no-pie"]
    run(["gcc", "-O0", "-gdwarf-5", *flags, str(source), "-o", str(original)],
        directory, directory / "compile.txt")
    symbols = run(["nm", "-n", str(original)], directory, directory / "symbols.txt")
    addresses = {line.split()[2]: int(line.split()[0], 16)
        for line in symbols.splitlines() if len(line.split()) == 3}
    shutil.copyfile(original, sidecar)
    run(["strip", "--strip-all", str(original)], directory, directory / "strip.txt")
    sidecar, companion = generated_companion(directory, original, sidecar, source, classpath, coverage)
    validate_reference(original, sidecar, directory)
    bits, segments, checks = elf_loads(original)
    binding = manifest(original, sidecar, source, bits, segments, checks)
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (original, sidecar, source)}
    commands = ["set pagination off", "set confirm off", "set debuginfod enabled off",
        "set auto-solib-add off", "set disable-randomization off", "file " + quote(original)]
    commands.append(python_command(
        "import importlib.util, json, sys\nsys.dont_write_bytecode = True\n"
        f"spec = importlib.util.spec_from_file_location('forge_loader', {str(ENGINE)!r})\n"
        "loader = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(loader)\n"
        f"segments = [loader.LoadSegment(*row) for row in {segments!r}]\n"
        "biases = []"))
    commands.append(registration(binding, companion))
    for iteration in range(3):
        commands.append("starti")
        if iteration == 0:
            commands.append(rejection_checks())
        commands.append(python_command(
            "maps = loader.parse_mappings(gdb.execute('info proc mappings', to_string=True))\n"
            f"selected = [row for row in maps if row.path == {str(original)!r}]\n"
            f"bias = loader.select_bias(segments, selected, {bits})\n"
            "biases.append(bias)\n"
            "gdb.execute('forge-load ' + identifier)\n"
            "objects = list(gdb.objfiles())\n"
            "gdb.execute('forge-load ' + identifier)\n"
            "assert list(gdb.objfiles()) == objects, 'duplicate symbol load'\n"
            f"assert int(gdb.parse_and_eval('&mapping_function')) == bias + {addresses['mapping_function']}\n"
            f"assert int(gdb.parse_and_eval('&mapping_global')) == bias + {addresses['mapping_global']}\n"
            "assert int(gdb.parse_and_eval('mapping_global')) == 7\n"
            "assert 'mapping_global = left + right' in gdb.execute('list mapping_function', to_string=True)\n"
            "point = gdb.Breakpoint('mapping_function')"))
        if iteration == 0:
            commands.append(shared_stop_observations())
        commands.append("continue")
        commands.append(python_command(
            "assert int(gdb.parse_and_eval('left')) == 19\n"
            "assert int(gdb.parse_and_eval('right')) == 23\n"
            "assert gdb.selected_frame().name() == 'mapping_function'"))
        commands.extend(["next", "next"])
        commands.append(python_command("assert int(gdb.parse_and_eval('mapping_global')) == 42\npoint.delete()"))
        if iteration == 0:
            commands.append(foreign_inferior_events())
        commands.append("continue")
        commands.append(python_command(
            "assert not gdb._forge_loader_registry_v1.loaded, 'exit retained symbols'\n"
            f"assert not any(obj.filename == {str(sidecar)!r} for obj in gdb.objfiles())"))
    commands.append(python_command(
        ("assert len(set(biases)) > 1, 'ASLR did not produce distinct biases'\n" if role == "pie"
            else "assert biases == [0, 0, 0]\n") +
        "print('FORGE_MAPPING_RESULT=' + json.dumps(biases))"))
    script = directory / "commands.gdb"
    script.write_text("\n".join(commands) + "\n")
    text = run(["gdb-multiarch", "-nx", "-q", "-batch", "-x", str(script)],
        directory, directory / "gdb.txt")
    if any(marker not in text for marker in ("FORGE_MAPPING_RESULT=", "FORGE_REJECTIONS=PASS", "FORGE_PROGRAM_SPACE=PASS", "FORGE_TWO_COMPANION_STOPS=PASS")):
        raise AssertionError("missing GDB completion marker")
    if "Python Exception" in text or "Traceback" in text:
        raise AssertionError("GDB Python callback failed")
    for path, digest in before.items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
            raise AssertionError(f"fixture changed: {path}")
    return {"role": role, "bits": bits, "preserved": before,
        "biases": json.loads(next(line.split("=", 1)[1] for line in text.splitlines()
            if line.startswith("FORGE_MAPPING_RESULT=")))}


def shared_check(directory, classpath, coverage, link_base):
    source = directory / "library source.c"
    source.write_text("""volatile int shared_value = 7;
__attribute__((noinline)) int shared_function(int left, int right) {
    shared_value = left + right;
    return shared_value;
}
""")
    driver_source = directory / "driver.c"
    driver_source.write_text("""#include <dlfcn.h>
int (*resolved_function)(int, int);
__attribute__((noinline)) void after_load(void) { __asm__ volatile ("" ::: "memory"); }
__attribute__((noinline)) void after_unload(void) { __asm__ volatile ("" ::: "memory"); }
int main(int argc, char **argv) {
    for (int i = 0; i < 2; i++) {
        void *handle = dlopen(argv[1], RTLD_NOW);
        if (!handle) return 2;
        resolved_function = dlsym(handle, "shared_function");
        if (!resolved_function) return 3;
        after_load();
        if (resolved_function(19, 23) != 42) return 4;
        if (dlclose(handle)) return 5;
        after_unload();
    }
    return 0;
}
""")
    original = directory / "mapped library.so"
    sidecar = directory / "mapped library.so.dbg"
    driver = directory / "driver"
    layout = [] if link_base is None else [f"-Wl,-Ttext-segment={link_base:#x}"]
    run(["gcc", "-O0", "-gdwarf-5", "-shared", "-fPIC", *layout, str(source), "-o", str(original)],
        directory, directory / "compile-library.txt")
    run(["gcc", "-O0", "-g", str(driver_source), "-ldl", "-o", str(driver)],
        directory, directory / "compile-driver.txt")
    symbols = run(["nm", "-n", str(original)], directory, directory / "symbols.txt")
    addresses = {line.split()[2]: int(line.split()[0], 16)
        for line in symbols.splitlines() if len(line.split()) == 3}
    shutil.copyfile(original, sidecar)
    run(["strip", "--strip-all", str(original)], directory, directory / "strip.txt")
    sidecar, companion = generated_companion(directory, original, sidecar, source, classpath, coverage)
    validate_reference(original, sidecar, directory)
    bits, segments, checks = elf_loads(original)
    if link_base is not None and min(segment[1] for segment in segments) != link_base:
        raise AssertionError("linked shared object did not use the requested load address")
    binding = manifest(original, sidecar, source, bits, segments, checks)
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (original, sidecar, source, driver, driver_source)}
    commands = ["set pagination off", "set confirm off", "set debuginfod enabled off",
        "set auto-solib-add off", "set disable-randomization off", "file " + quote(driver),
        "set args " + quote(original), "break after_load", "break after_unload"]
    commands.append(python_command(
        "import importlib.util, json, sys\nsys.dont_write_bytecode = True\n"
        f"spec = importlib.util.spec_from_file_location('forge_loader', {str(ENGINE)!r})\n"
        "loader = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(loader)\n"
        f"segments = [loader.LoadSegment(*row) for row in {segments!r}]\n"
        "biases = []"))
    commands.append(registration(binding, companion))
    commands.append("run")
    for iteration in range(2):
        if iteration == 0:
            commands.append(rejection_checks())
        commands.append(python_command(
            "assert gdb.selected_frame().name() == 'after_load'\n"
            "maps = loader.parse_mappings(gdb.execute('info proc mappings', to_string=True))\n"
            f"selected = [row for row in maps if row.path == {str(original)!r}]\n"
            f"bias = loader.select_bias(segments, selected, {bits})\n"
            "biases.append(bias)\n"
            "gdb.execute('forge-load ' + identifier)\n"
            f"assert int(gdb.parse_and_eval('&shared_function')) == bias + {addresses['shared_function']}\n"
            "assert int(gdb.parse_and_eval('&shared_function')) == int(gdb.parse_and_eval('resolved_function'))\n"
            f"assert int(gdb.parse_and_eval('&shared_value')) == bias + {addresses['shared_value']}\n"
            "assert int(gdb.parse_and_eval('shared_value')) == 7\n"
            "assert 'shared_value = left + right' in gdb.execute('list shared_function', to_string=True)\n"
            "point = gdb.Breakpoint('shared_function')"))
        commands.append("continue")
        commands.append(python_command(
            "assert gdb.selected_frame().name() == 'shared_function'\n"
            "assert int(gdb.parse_and_eval('left')) == 19\n"
            "assert int(gdb.parse_and_eval('right')) == 23\npoint.delete()"))
        commands.extend(["next", "next"])
        commands.append(python_command("assert int(gdb.parse_and_eval('shared_value')) == 42"))
        commands.append("continue")
        commands.append(python_command(
            "assert gdb.selected_frame().name() == 'after_unload'\n"
            "maps = loader.parse_mappings(gdb.execute('info proc mappings', to_string=True))\n"
            f"selected = [row for row in maps if row.path == {str(original)!r}]\n"
            f"assert loader.mapping_biases(segments, selected, {bits}) == ()\n"
            "assert not gdb._forge_loader_registry_v1.loaded, 'unload retained symbols'\n"
            f"assert not any(obj.filename == {str(sidecar)!r} for obj in gdb.objfiles())"))
        commands.append("continue")
    commands.append(python_command("print('FORGE_MAPPING_RESULT=' + json.dumps(biases))"))
    script = directory / "commands.gdb"
    script.write_text("\n".join(commands) + "\n")
    text = run(["gdb-multiarch", "-nx", "-q", "-batch", "-x", str(script)],
        directory, directory / "gdb.txt")
    if "FORGE_REJECTIONS=PASS" not in text or "Python Exception" in text or "Traceback" in text:
        raise AssertionError("GDB rejection checks or callback failed")
    for path, digest in before.items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
            raise AssertionError(f"fixture changed: {path}")
    biases = json.loads(next(line.split("=", 1)[1] for line in text.splitlines()
        if line.startswith("FORGE_MAPPING_RESULT=")))
    if link_base is not None and not all(bias < -(1 << 63) for bias in biases):
        raise AssertionError("upper-half shared object did not exercise a bias below INT64_MIN")
    return {"role": directory.name, "bits": bits, "preserved": before, "biases": biases}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--companion-jar", type=Path,
        help="exercise generator and packaged runtime from this extension JAR")
    args = parser.parse_args()
    for executable in ("gcc", "strip", "nm", "gdb-multiarch", "readelf",
            "llvm-dwarfdump", os.environ.get("DWARFDUMP", "forge-dwarf-check")):
        if shutil.which(executable) is None:
            raise SystemExit(f"required tool unavailable: {executable}")
    RESULTS.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="run.", dir=RESULTS))
    classpath = None
    coverage = None
    if args.companion_jar is not None:
        jar = args.companion_jar.resolve(strict=True)
        coverage = Collection('gdb-companion', jar, 'native-java',
            test_classes=('ghidradwarfforge.elf.GdbCompanionSmoke',))
        with ZipFile(jar) as archive:
            if archive.read("ghidradwarfforge/gdb/loader.py") != ENGINE.read_bytes():
                raise AssertionError("packaged runtime does not match selected source")
        classes = directory / "classes"
        classes.mkdir()
        run(["javac", "-cp", str(jar), "-d", str(classes),
            str(ROOT / "src/test/java/ghidradwarfforge/elf/GdbCompanionSmoke.java")],
            directory, directory / "compile-helper.txt")
        classpath = os.pathsep.join((str(jar), str(classes)))
    results = []
    for role in ("exec", "pie"):
        case = directory / role
        case.mkdir()
        results.append(live_check(case, role, classpath, coverage))
    for role, link_base in (("shared", None), ("shared-upper-half", 0xffffffff81000000)):
        shared = directory / role
        shared.mkdir()
        results.append(shared_check(shared, classpath, coverage, link_base))
    (directory / "result.json").write_text(json.dumps({"status": "PASS",
        "engineSha256": hashlib.sha256(ENGINE.read_bytes()).hexdigest(),
        "packagedGenerator": classpath is not None,
        "jarSha256": hashlib.sha256(jar.read_bytes()).hexdigest() if classpath else None,
        "cases": results}, indent=4) + "\n")
    if coverage:
        coverage.finish(directory / 'result.json')
    print(f"gdb-loader-mappings=PASS {directory}")


if __name__ == "__main__":
    main()
