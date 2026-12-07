#!/usr/bin/env python3
"""Run the #262 PDB prototype scenarios in cdb on a Windows runner.

Each scenario launches one fixture under cdb, loads its PDB, sets a breakpoint
at the address of the fixture's first statement in scale(), and records what
the debugger reports: the symbol load state, the source file and line at the
breakpoint, and the source text it finds, through .srcpath or, for scenarios
with no source path, beside the PDB. Scenarios marked required must show the
expected file, line and text, and cdb must run the breakpoint's commands to
their end marker and exit with 0; the rest are recorded as observations. Logs,
results.json and summary.md are written to --results.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_prototype import MsfFile, rename_source  # noqa: E402

TIMEOUT_SECONDS = 180
# `ln` prints the source as `path(line)` on its own line; `k` prints `[path @ line]`.
LN_SOURCE = re.compile(r"^(?P<path>[^\s(].*?)\((?P<line>\d+)\)\s*$", re.MULTILINE)
STACK_SOURCE = re.compile(r"\[(?P<path>[^\[\]]+?) @ (?P<line>\d+)\]")
CURRENT_LINE = re.compile(r"^>\s*(?P<line>\d+):\s?(?P<text>.*)$", re.MULTILINE)

def module_state(module):
    return re.compile(rf"\b{re.escape(module)}\s+(?:[A-Z]\s+)?\((?P<state>[^)]*)\)")


def find_cdb(explicit, arch):
    candidates = [Path(explicit)] if explicit else []
    for variable in ("ProgramFiles(x86)", "ProgramFiles"):
        root = os.environ.get(variable)
        if root:
            candidates.append(Path(root) / "Windows Kits" / "10" / "Debuggers" / arch / "cdb.exe")
    found = shutil.which("cdb")
    if found:
        candidates.append(Path(found))
    return next((candidate for candidate in candidates if candidate.is_file()), None)


def source_path(root, scenario):
    return (root / scenario["sources"]).resolve() if scenario["sources"] else None


def record_runtime_path(root, scenario, placeholder):
    """Write the real Windows path of the source beside the PDB over the recorded placeholder."""
    directory = (root / scenario["directory"]).resolve()
    pdb_file = directory / scenario.get("pdb_name", "fixture.pdb")
    pdb = MsfFile(pdb_file.read_bytes())
    rename_source(pdb, placeholder, str(directory / "fixture.dbg.c"))
    pdb_file.write_bytes(bytes(pdb.data))


def commands(scenario, root, break_rva):
    module = scenario.get("module", "fixture")
    directory = (root / scenario["directory"]).resolve()
    sources = source_path(root, scenario)
    lines = [".echo FORGE-BEGIN", "!sym noisy"]
    if scenario["symopt"]:
        lines.append(f".symopt+{scenario['symopt']}")
    lines.append(f".sympath {directory}")
    if sources:
        lines.append(f".srcpath {sources}")
    lines += [
        ".echo FORGE-SRCPATH",
        ".srcpath",
        "l+t",
        "l+s",
        f".reload {scenario['reload']} {module}.exe",
        ".echo FORGE-LM",
        f"lm v m {module}",
        ".echo FORGE-LN",
        f"ln {module}+{break_rva}",
        ".echo FORGE-X",
        f"x {module}!*",
        ".echo FORGE-XF",
        f"x /f /v {module}!*",
        ".echo FORGE-BP",
        f'bp {breakpoint(scenario, module, break_rva)} ".echo FORGE-HIT;ln @$ip;.echo FORGE-LSA;lsa @$ip;.echo FORGE-STACK;k;'
        f'.echo FORGE-LOCALS;dv /t /v;.echo FORGE-TYPE;dt {module}!point;.echo FORGE-END;q"',
        "g",
    ]
    return "\n".join(lines) + "\n"


def breakpoint(scenario, module, break_rva):
    """A name scenario breaks on its function by name; the others break at the line's address."""
    expect = scenario["expect"]
    if expect and "names" in expect:
        return f"{module}!{expect['function']}"
    return f"{module}+{break_rva}"


def module_names(text, module):
    return re.findall(rf"\b{re.escape(module)}!(\w+)", text)


def signatures(text, module):
    """The parameter list x prints after each function of the module."""
    return dict(re.findall(rf"\b{re.escape(module)}!(\w+) (\([^)]*\))", text))


def layout(text):
    """dt's member lines, with runs of spaces collapsed."""
    return [" ".join(line.split()) for line in text.splitlines() if line.strip()]


def marker(log, name, start=0):
    """Find a marker printed by .echo on its own line, not the echoed command that prints it."""
    if not name:
        return re.match("", log[start:]), start
    found = re.compile(rf"^{re.escape(name)}\s*$", re.MULTILINE).search(log, start)
    return found, found.end() if found else -1


def section(log, start, end):
    begin, after = marker(log, start)
    if begin is None:
        return ""
    finish, _ = marker(log, end, after)
    return log[after:finish.start() if finish else len(log)]


def observe(log, scenario, exit_code):
    module = section(log, "FORGE-LM", "FORGE-LN")
    state = module_state(scenario.get("module", "fixture")).search(module)
    hit_marker, after_hit = marker(log, "FORGE-HIT")
    hit = section(log, "FORGE-HIT", "FORGE-END")
    at = LN_SOURCE.search(section(hit, "", "FORGE-LSA"))
    frame = STACK_SOURCE.search(section(hit, "FORGE-STACK", "FORGE-LOCALS"))
    current = CURRENT_LINE.search(section(hit, "FORGE-LSA", "FORGE-STACK"))
    shown_path = at.group("path") if at else None
    result = {
        "name": scenario["name"],
        "question": scenario["question"],
        "required": scenario["required"],
        "symbols": state.group("state") if state else None,
        "symbol_file": next((line.split(":", 1)[1].strip() for line in module.splitlines()
            if line.strip().startswith("Symbol file:")), None),
        "hit": hit_marker is not None,
        # The breakpoint's last command prints FORGE-END; a timeout or an aborted command leaves it out.
        "ended": hit_marker is not None and marker(log, "FORGE-END", after_hit)[0] is not None,
        "exit_code": exit_code,
        "shown_file": re.split(r"[\\/]", shown_path)[-1] if shown_path else None,
        "shown_path": shown_path,
        "shown_line": int(at.group("line")) if at else None,
        "stack_source": f"{frame.group('path')} @ {frame.group('line')}" if frame else None,
        "locals": [line.strip() for line in section(hit, "FORGE-LOCALS", "FORGE-TYPE").splitlines()
            if line.strip()][:8],
        "source_line": int(current.group("line")) if current else None,
        "source_text": current.group("text").strip() if current else None,
        "notes": sorted({line.strip() for line in log.splitlines()
            if re.search(r"checksum|mismatch|unmatched|missing debug info|Searching for pdb|"
                r"No .pdb|load anything|SYMSRV:.*fixture|DBGHELP:.*fixture", line, re.IGNORECASE)})[:40],
    }
    expect = scenario["expect"]
    if expect is None:
        result["outcome"] = "OBSERVED"
        return result
    if "names" in expect:
        # The PDB's names: x lists them, and ln, the breakpoint and the top stack frame name the
        # function. The caller isn't required: the recorded x64 run of lld's own PDB shows no
        # frame below the function.
        module_name = scenario.get("module", "fixture")
        # x lists every name; x /f /v, which transcripts from before it was added lack, lists the
        # functions with their sizes.
        functions_end = "FORGE-XF" if marker(log, "FORGE-XF")[0] else "FORGE-BP"
        names = section(log, "FORGE-X", functions_end)
        listed = set(module_names(names, module_name))
        near = module_names(section(log, "FORGE-LN", "FORGE-X"), module_name)
        at_hit = module_names(section(hit, "", "FORGE-LSA"), module_name)
        stack = module_names(section(hit, "FORGE-STACK", "FORGE-LOCALS"), module_name)
        result.update({"names_listed": sorted(listed), "ln_name": near[0] if near else None,
            "hit_name": at_hit[0] if at_hit else None, "stack_functions": stack[:6]})
        shown = (result["symbols"] is not None and "pdb symbols" in result["symbols"]
            and set(expect["names"]) <= listed and result["ln_name"] == expect["function"] and result["hit"]
            and result["hit_name"] == expect["function"] and stack[:1] == [expect["function"]])
        # What x prints after each function, and with type records dt's layout of the structure.
        result["listing"] = [" ".join(line.split()) for line in section(log, "FORGE-XF", "FORGE-BP").splitlines()
            if f"{module_name}!" in line and not line.startswith("0:")]
        result["signatures"] = signatures(names, module_name)
        if "signatures" in expect:
            shown = shown and all(result["signatures"].get(name) == value
                for name, value in expect["signatures"].items())
        if "layout" in expect:
            result["layout"] = layout(section(hit, "FORGE-TYPE", "FORGE-END"))
            shown = shown and result["layout"] == expect["layout"]
    else:
        shown = (result["hit"] and result["shown_file"] == expect["file"] and result["shown_line"] == expect["line"]
            and result["source_text"] is not None and result["source_text"].startswith(expect["text"]))
    if "locals" in expect:
        # Each expected variable is a prefix of what dv prints after the variable's address.
        shown = shown and all(any(line.split(" ", 1)[-1].startswith(variable) for line in result["locals"])
            for variable in expect["locals"])
    # A required scenario also needs the whole breakpoint run and a clean exit, so a session that
    # timed out or failed after printing what it expects cannot pass.
    complete = result["ended"] and exit_code == 0
    if shown and (complete or not scenario["required"]):
        result["outcome"] = "PASS"
    else:
        result["outcome"] = "FAIL" if scenario["required"] else "DIFFERENT"
    return result


def timeout_log(expired, seconds):
    """Keep what cdb printed before the timeout. TimeoutExpired holds bytes even in text mode."""
    captured = [stream.decode("utf-8", errors="replace") if isinstance(stream, bytes) else stream or ""
        for stream in (expired.stdout, expired.stderr)]
    return "".join(captured) + f"\nFORGE-TIMEOUT after {seconds} seconds\n"


def run_scenario(cdb, root, results, scenario, break_rva, placeholder):
    if scenario.get("record_runtime_path"):
        record_runtime_path(root, scenario, placeholder)
    script = results / f"{scenario['name']}.cdb.txt"
    script.write_text(commands(scenario, root, break_rva), encoding="utf-8")
    image = (root / scenario["directory"] / "fixture.exe").resolve()
    sources = source_path(root, scenario)
    # -G skips the final breakpoint, so cdb exits if the breakpoint is never hit.
    command = [str(cdb), "-G", "-lines", "-y", str(image.parent)]
    if sources:
        command += ["-srcpath", str(sources)]
    command += ["-c", f"$<{script.resolve()}", str(image)]
    # Run from the results directory, so a relative source name cannot resolve through cdb's
    # working directory. _NT_SOURCE_PATH is cleared so only the scenario's source path applies.
    environment = {key: value for key, value in os.environ.items()
        if key.upper() not in ("_NT_SOURCE_PATH", "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH")}
    try:
        completed = subprocess.run(command, capture_output=True, text=True, errors="replace",
            timeout=TIMEOUT_SECONDS, cwd=results.resolve(), env=environment)
        log, code = completed.stdout + completed.stderr, completed.returncode
    except subprocess.TimeoutExpired as expired:
        log, code = timeout_log(expired, TIMEOUT_SECONDS), None
    (results / f"{scenario['name']}.log").write_text(log, encoding="utf-8")
    result = observe(log, scenario, code)
    result["command"] = " ".join(command)
    return result, log


def summary(manifest, cdb, version, observed):
    lines = [f"### PDB prototype: {manifest['arch']} ({manifest['target']})", "",
        f"- cdb: `{cdb}`" + (f" ({version})" if version else ""),
        f"- RSDS: GUID `{manifest['rsds']['guid']}`, age {manifest['rsds']['age']}, path `{manifest['rsds']['path']}`",
        f"- NB10 copy: signature `{manifest['nb10']['signature']}`, age {manifest['nb10']['age']}",
        f"- Breakpoint: `fixture+{manifest['break']['rva']}`, fixture.c:{manifest['break']['fixture_line']}, "
        f"fixture.dbg.c:{manifest['break']['synthetic_line']}", "",
        "| Scenario | Outcome | Symbols | Hit | Shown | Source text |", "|---|---|---|---|---|---|"]
    for result in observed:
        shown = f"{result['shown_file']}:{result['shown_line']}" if result["shown_file"] else ""
        text = (result["source_text"] or "").replace("|", "\\|")
        lines.append(f"| {result['name']} | {result['outcome']} | {result['symbols'] or ''} | "
            f"{'yes' if result['hit'] else 'no'} | {shown} | `{text}` |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--prototype", required=True, type=Path)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--debugger-arch", required=True, choices=["x64", "arm64"])
    parser.add_argument("--cdb")
    parser.add_argument("--allow-missing-debugger", action="store_true")
    options = parser.parse_args()
    manifest = json.loads((options.prototype / "manifest.json").read_text(encoding="utf-8"))
    options.results.mkdir(parents=True, exist_ok=True)
    cdb = find_cdb(options.cdb, options.debugger_arch)
    if cdb is None:
        message = f"cdb.exe for {options.debugger_arch} was not found\n"
        (options.results / "summary.md").write_text(message, encoding="utf-8")
        print(message, end="")
        return 0 if options.allow_missing_debugger else 1

    observed, version = [], None
    for scenario in manifest["scenarios"]:
        result, log = run_scenario(cdb, options.prototype, options.results, scenario, manifest["break"]["rva"],
            manifest["runtime_path_placeholder"])
        version = version or next((line.strip() for line in log.splitlines() if "Debugger Version" in line), None)
        observed.append(result)
        print(f"{result['name']}: {result['outcome']} symbols={result['symbols']} hit={result['hit']} "
            f"ended={result['ended']} exit={result['exit_code']} shown={result['shown_file']}:{result['shown_line']} text={result['source_text']!r}")
    report = {"cdb": str(cdb), "version": version, "manifest": manifest, "results": observed}
    (options.results / "results.json").write_text(json.dumps(report, indent=4) + "\n", encoding="utf-8")
    text = summary(manifest, cdb, version, observed)
    (options.results / "summary.md").write_text(text, encoding="utf-8")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(text)
    failed = [result["name"] for result in observed if result["outcome"] == "FAIL"]
    if failed:
        print("required scenarios failed: " + ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
