"""Read both aggregate prototypes from the exact four PDB controls in cdb."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess

from compare_module_wire import CHECKSUMS
from windbg_checks import find_cdb


def observe(cdb, case):
    pdb, image = (case / f"indirect.{suffix}" for suffix in ("pdb", "exe"))
    if hashlib.sha256(image.read_bytes()).hexdigest() != CHECKSUMS["indirect.exe"]:
        raise ValueError(f"Wrong image in {case}")
    script = case / "commands.cdb"
    script.write_text(
        ".symopt-0x40\n.symopt+0x400\n.reload /f indirect.exe\nlm v m indirect\n"
        "x /f /v indirect!by_register\nx /f /v indirect!by_spill\nq\n", encoding="ascii")
    env = {key: value for key, value in os.environ.items()
        if key.upper() not in ("_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH")}
    with (case / "debugger.log").open("wb") as log:
        subprocess.run([cdb, "-G", "-y", case, "-c", "$<" + str(script), image],
            cwd=case, env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=90)
    log = (case / "debugger.log").read_text(encoding="utf-8", errors="replace")
    loaded = re.findall(r"^\s*([0-9a-f`]+)\s+([0-9a-f`]+)\s+indirect\s+(?:[A-Z]\s+)?"
        r"\(([^)]+)\)\s+([^\n]+\.pdb)\s*$", log, re.I | re.M)
    if len(loaded) != 1:
        raise ValueError(f"Expected one loaded indirect module in {case}: {loaded}")
    low, high, state, used_pdb = loaded[0]
    if "pdb symbols" not in state.lower() or PureWindowsPath(used_pdb) != PureWindowsPath(pdb):
        raise ValueError(f"The debugger did not load the expected PDB in {case}: {used_pdb}")
    paths = re.findall(r"^\s*Loaded symbol image file:\s*(.+?\.exe)\s*$", log, re.I | re.M)
    if [PureWindowsPath(path) for path in paths] != [PureWindowsPath(image)]:
        raise ValueError(f"The debugger did not load the expected image in {case}: {paths}")
    low, high = int(low.replace("`", ""), 16), int(high.replace("`", ""), 16)
    rvas = {"by_register": 0x1080, "by_spill": 0x10B0}
    records = re.findall(r"^\s*prv\s+func\s+([0-9a-f`]+)\s+[0-9a-f]+\s+indirect!(by_register|by_spill)\s+"
        r"\((struct pair(?: \*)?), int\)\s*$", log, re.I | re.M)
    result = {}
    for address, name, parameter in records:
        pc = int(address.replace("`", ""), 16)
        if name in result or pc != low + rvas[name] or pc >= high:
            raise ValueError(f"Unexpected procedure address in {case}: {name} {address}")
        result[name] = parameter
    if result.keys() != rvas.keys():
        raise ValueError(f"Expected exactly two private function prototypes in {case}: {result}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args()
    cdb = find_cdb(None, "x64")
    if cdb is None:
        raise ValueError("The x64 Windows SDK debugger is required")
    cases = args.cases.resolve()
    observed = {case.name: observe(cdb, case) for case in sorted(cases.iterdir()) if case.is_dir()}
    (cases / "comparison.json").write_text(json.dumps(observed, indent=4) + "\n", encoding="utf-8")
    print(json.dumps(observed, indent=4))
    if set(observed["forge-control"].values()) != {"struct pair *"}:
        raise ValueError("The writer's baseline symptom did not reproduce")
    if set(observed["lld-control"].values()) != {"struct pair"}:
        raise ValueError("The lld baseline did not reproduce its by-value prototype")


if __name__ == "__main__":
    main()
