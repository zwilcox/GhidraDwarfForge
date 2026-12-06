#!/usr/bin/env python3
"""Run the #262 PDB prototype scenarios in cdb on a Windows runner.

Each scenario launches one fixture under cdb, loads its PDB, sets a breakpoint
at the address of the fixture's first statement in scale(), and records what
the debugger reports: the symbol load state, the source file and line at the
breakpoint, and the source text it finds through .srcpath. Scenarios marked
required must show the expected file, line and text; the rest are recorded as
observations. Logs, results.json and summary.md are written to --results.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

TIMEOUT_SECONDS = 180
SOURCE_AT = re.compile(r"\[(?P<path>[^\[\]]+?) @ (?P<line>\d+)\]")
CURRENT_LINE = re.compile(r"^>\s*(?P<line>\d+):\s?(?P<text>.*)$", re.MULTILINE)
MODULE_STATE = re.compile(r"\bfixture\s+(?:[A-Z]\s+)?\((?P<state>[^)]*)\)")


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


def commands(scenario, root, break_rva):
    directory = (root / scenario["directory"]).resolve()
    sources = (root / scenario["sources"]).resolve()
    lines = [".echo FORGE-BEGIN", "!sym noisy"]
    if scenario["symopt"]:
        lines.append(f".symopt+{scenario['symopt']}")
    lines += [
        f".sympath {directory}",
        f".srcpath {sources}",
        "l+t",
        "l+s",
        f".reload {scenario['reload']} fixture.exe",
        ".echo FORGE-LM",
        "lm v m fixture",
        ".echo FORGE-LN",
        f"ln fixture+{break_rva}",
        ".echo FORGE-X",
        "x fixture!*",
        ".echo FORGE-BP",
        f'bp fixture+{break_rva} ".echo FORGE-HIT;ln @$ip;.echo FORGE-LSA;lsa @$ip;.echo FORGE-STACK;k;'
        f'.echo FORGE-LOCALS;dv /t /v;.echo FORGE-TYPE;dt fixture!point;.echo FORGE-END;q"',
        "g",
    ]
    return "\n".join(lines) + "\n"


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


def observe(log, scenario):
    module = section(log, "FORGE-LM", "FORGE-LN")
    state = MODULE_STATE.search(module)
    hit = section(log, "FORGE-HIT", "FORGE-END")
    at = SOURCE_AT.search(section(hit, "", "FORGE-LSA"))
    current = CURRENT_LINE.search(section(hit, "FORGE-LSA", "FORGE-STACK"))
    shown_path = at.group("path") if at else None
    result = {
        "name": scenario["name"],
        "question": scenario["question"],
        "required": scenario["required"],
        "symbols": state.group("state") if state else None,
        "symbol_file": next((line.split(":", 1)[1].strip() for line in module.splitlines()
            if line.strip().startswith("Symbol file:")), None),
        "hit": marker(log, "FORGE-HIT")[0] is not None,
        "shown_file": re.split(r"[\\/]", shown_path)[-1] if shown_path else None,
        "shown_path": shown_path,
        "shown_line": int(at.group("line")) if at else None,
        "source_line": int(current.group("line")) if current else None,
        "source_text": current.group("text").strip() if current else None,
        "notes": sorted({line.strip() for line in log.splitlines()
            if re.search(r"checksum|mismatch|unmatched|missing debug info|Searching for pdb|"
                r"No .pdb|load anything|SYMSRV:.*fixture|DBGHELP:.*fixture", line, re.IGNORECASE)})[:40],
    }
    expect = scenario["expect"]
    if expect is None:
        result["outcome"] = "OBSERVED"
    elif (result["hit"] and result["shown_file"] == expect["file"] and result["shown_line"] == expect["line"]
            and result["source_text"] is not None and result["source_text"].startswith(expect["text"])):
        result["outcome"] = "PASS"
    else:
        result["outcome"] = "FAIL" if scenario["required"] else "DIFFERENT"
    return result


def run_scenario(cdb, root, results, scenario, break_rva):
    script = results / f"{scenario['name']}.cdb.txt"
    script.write_text(commands(scenario, root, break_rva), encoding="utf-8")
    image = (root / scenario["directory"] / "fixture.exe").resolve()
    sources = (root / scenario["sources"]).resolve()
    # -G skips the final breakpoint, so cdb exits if the breakpoint is never hit.
    command = [str(cdb), "-G", "-lines", "-y", str(image.parent), "-srcpath", str(sources),
        "-c", f"$<{script.resolve()}", str(image)]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, errors="replace",
            timeout=TIMEOUT_SECONDS, cwd=image.parent)
        log, code = completed.stdout + completed.stderr, completed.returncode
    except subprocess.TimeoutExpired as expired:
        log = (expired.stdout or "") if isinstance(expired.stdout, str) else ""
        log, code = log + f"\nFORGE-TIMEOUT after {TIMEOUT_SECONDS} seconds\n", None
    (results / f"{scenario['name']}.log").write_text(log, encoding="utf-8")
    result = observe(log, scenario)
    result["exit_code"] = code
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
        result, log = run_scenario(cdb, options.prototype, options.results, scenario, manifest["break"]["rva"])
        version = version or next((line.strip() for line in log.splitlines() if "Debugger Version" in line), None)
        observed.append(result)
        print(f"{result['name']}: {result['outcome']} symbols={result['symbols']} hit={result['hit']} "
            f"shown={result['shown_file']}:{result['shown_line']} text={result['source_text']!r}")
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
