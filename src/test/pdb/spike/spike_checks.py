#!/usr/bin/env python3
"""Run the #261 risk-spike stops in cdb on a Windows runner.

For each build this debugger architecture can run, every PDB copy (the original and
the record-edited ones) gets one cdb session. Each stop in stops.json is a breakpoint
whose commands print their output between markers, and the results are split per stop
and per command into spike-results.json. The original copies must hit every stop, so
the harness itself is known to work; what the debugger shows is evidence to compare
with Track B's expected values, not a pass/fail check here.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "prototype"))
from windbg_checks import find_cdb, timeout_log  # noqa: E402

TIMEOUT_SECONDS = 180
BUILD_ARCHES = {"x64": "x86_64", "x86": "i686", "arm64": "aarch64"}
# A stop runs until its end marker; if a command aborts the rest of the breakpoint's commands,
# it runs until the next stop or the end of the log and is recorded as incomplete.
STOP = re.compile(r"^FORGE-STOP (?P<id>\S+)\s*$(?P<body>.*?)(?P<end>^FORGE-STOP-END (?P=id)\s*$|(?=^FORGE-STOP )|\Z)",
    re.MULTILINE | re.DOTALL)
COMMAND = re.compile(r"^FORGE-CMD (?P<command>.*?)\s*$(?P<output>.*?)(?=^FORGE-CMD |\Z)", re.MULTILINE | re.DOTALL)


def fixture_of(build):
    return build.split("-", 1)[0]


def runs_on(build, arch):
    return build.split("-")[1] == BUILD_ARCHES[arch]


def echoed(commands):
    return ";".join(f".echo FORGE-CMD {command};{command}" for command in commands)


def stop_commands(spec, fixture, stop):
    commands = list(spec[fixture]["commands"])
    # A stop's own commands read the stopped function's locals, so they run before any .frame.
    first_frame = next((i for i, command in enumerate(commands) if command.startswith(".frame")), len(commands))
    commands[first_frame:first_frame] = spec[fixture].get("stop-commands", {}).get(stop, [])
    if fixture == "r3":
        commands += [f".frame {spec['r3']['entry-frame'][stop]}", *spec["r3"]["entry-commands"]]
    return commands


def script(spec, fixture, build, directory, module):
    lines = [".echo FORGE-BEGIN", f".sympath {directory}", f".reload /f {module}.exe", ".echo FORGE-STOP lm",
        f".echo FORGE-CMD lm v m {module}", f"lm v m {module}"]
    for command in spec[fixture].get("static-commands", []):
        lines += [f".echo FORGE-CMD {command}", command]
    lines.append(".echo FORGE-STOP-END lm")
    for stop, _, rva, _ in spec[fixture]["stops"][build]:
        body = echoed(stop_commands(spec, fixture, stop))
        lines.append(f'bp {module}+{rva} ".echo FORGE-STOP {stop};{body};.echo FORGE-STOP-END {stop};g"')
    lines.append("g")
    return "\n".join(lines) + "\n"


def parse(log):
    stops = {}
    for match in STOP.finditer(log):
        commands = [[found.group("command"), found.group("output").strip("\n")]
            for found in COMMAND.finditer(match.group("body"))]
        stops[match.group("id")] = {"hit": True, "complete": bool(match.group("end")), "commands": commands}
    return stops


def run_copy(cdb, spec, fixture, build, copy_directory, results):
    image = next(copy_directory.glob("*.exe")).resolve()
    module = image.stem
    name = f"{build}--{copy_directory.name}"
    command_file = results / f"{name}.cdb.txt"
    command_file.write_text(script(spec, fixture, build, image.parent, module), encoding="utf-8")
    # -G skips the final breakpoint, so cdb exits when the fixture does.
    command = [str(cdb), "-G", "-lines", "-y", str(image.parent), "-c", f"$<{command_file.resolve()}", str(image)]
    environment = {key: value for key, value in os.environ.items()
        if key.upper() not in ("_NT_SOURCE_PATH", "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH")}
    try:
        completed = subprocess.run(command, capture_output=True, text=True, errors="replace",
            timeout=TIMEOUT_SECONDS, cwd=results.resolve(), env=environment)
        log, code = completed.stdout + completed.stderr, completed.returncode
    except subprocess.TimeoutExpired as expired:
        log, code = timeout_log(expired, TIMEOUT_SECONDS), None
    (results / f"{name}.log").write_text(log, encoding="utf-8")
    stops = parse(log)
    expected = [stop for stop, _, _, _ in spec[fixture]["stops"][build]]
    for stop in expected:
        stops.setdefault(stop, {"hit": False, "complete": False, "commands": []})
    return {"build": build, "copy": copy_directory.name, "exit_code": code, "stops": stops,
        "missed": [stop for stop in expected if not stops[stop]["complete"]]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--debugger-arch", choices=sorted(BUILD_ARCHES), required=True)
    parser.add_argument("--cdb")
    parser.add_argument("--allow-missing-debugger", action="store_true")
    options = parser.parse_args()
    options.results.mkdir(parents=True, exist_ok=True)
    spec = json.loads((HERE / "stops.json").read_text())
    cdb = find_cdb(options.cdb, options.debugger_arch)
    if cdb is None:
        message = f"cdb.exe for {options.debugger_arch} was not found\n"
        (options.results / "missing-debugger.txt").write_text(message)
        print(message, end="")
        return 0 if options.allow_missing_debugger else 1
    version = subprocess.run([str(cdb), "-version"], capture_output=True, text=True, errors="replace").stdout.strip()
    runs = []
    for fixture in ("r1", "r2", "r3"):
        for build in spec[fixture]["stops"]:
            if not runs_on(build, options.debugger_arch):
                continue
            for copy_directory in sorted((options.builds / build / "copies").iterdir()):
                result = run_copy(cdb, spec, fixture, build, copy_directory, options.results)
                print(f"{build} {copy_directory.name}: exit {result['exit_code']}, missed {result['missed'] or 'none'}")
                runs.append(result)
    (options.results / "spike-results.json").write_text(json.dumps({"cdb": str(cdb), "version": version, "runs": runs},
        indent=2) + "\n", encoding="utf-8")
    broken = [f"{run['build']}/{run['copy']}" for run in runs if run["copy"] == "original" and run["missed"]]
    if broken:
        print(f"FORGE-SPIKE-HARNESS: the original PDB missed stops in {', '.join(broken)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
