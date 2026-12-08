"""Check the M2 names, location, named breakpoint and stack against fixture RVAs on live x64."""
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess

MARKERS = ("FORGE-LOAD", "FORGE-LM", "FORGE-X", "FORGE-LN", "FORGE-SET-BP", "FORGE-HIT", "FORGE-STACK", "FORGE-END")
ADDRESS = r"[0-9a-fA-F]{8}`?[0-9a-fA-F]{8}"
NAMES = ("curated_scale", "curated_entry", "curated_counter")


def address(value):
    return int(value.replace("`", ""), 16)


def sections(text):
    lines = text.splitlines()
    if any(lines.count(marker) != 1 for marker in MARKERS):
        raise ValueError("a debugger command marker was missing or repeated")
    indices = [lines.index(marker) for marker in MARKERS]
    if indices != sorted(indices):
        raise ValueError("debugger commands ran out of order")
    return {name: lines[first + 1:last] for name, first, last in zip(MARKERS, indices, indices[1:])}


def observe(text, expected_pdb, rvas):
    part = sections(text)
    loaded = [match for line in part["FORGE-LM"] if (match := re.fullmatch(
        rf"\s*({ADDRESS})\s+({ADDRESS})\s+fixture\s+(?:[A-Z]\s+)?\(([^)]+)\)\s+(.+?\.pdb)\s*", line, re.I))]
    if len(loaded) != 1 or "pdb symbols" not in loaded[0][3].lower() or PureWindowsPath(loaded[0][4]) != expected_pdb:
        raise ValueError("the expected Forge PDB was not loaded for the fixture")
    base, limit = address(loaded[0][1]), address(loaded[0][2])
    lines = text.splitlines()
    startup = lines[:lines.index("FORGE-LOAD")]
    images = [PureWindowsPath(line.removeprefix("CommandLine: ").strip().strip('"')) for line in startup
        if line.startswith("CommandLine: ")]
    loader = next((re.fullmatch(rf"ModLoad:\s+({ADDRESS})\s+({ADDRESS})\s+.+", line, re.I)
        for line in startup if line.startswith("ModLoad: ")), None)
    if images != [expected_pdb.with_name("fixture.exe")] or not loader or (address(loader[1]), address(loader[2])) != (base, limit):
        raise ValueError("the symbol listing does not describe the launched executable at its runtime base")
    locations = {name: base + rvas[name] for name in NAMES}
    if any(value < base or value >= limit for value in locations.values()):
        raise ValueError("expected fixture RVA outside the live module")
    for name, wanted in locations.items():
        rows = [address(match[1]) for line in part["FORGE-X"] if (match := re.fullmatch(
            rf"\s*({ADDRESS})\s+fixture!{name}(?:\s.*)?", line, re.I))]
        if rows != [wanted]:
            raise ValueError(f"x returned {rows} for {name}, expected {wanted:#x}")
    function = locations["curated_scale"]
    near = [line for line in part["FORGE-LN"] if re.match(rf"\s*\(({ADDRESS})\)\s+fixture!curated_scale\+0x1\b", line, re.I)]
    if len(near) != 1 or address(re.search(ADDRESS, near[0])[0]) != function:
        raise ValueError("ln did not resolve the byte after the renamed callee entry")
    if not any(re.fullmatch(r"\d+:\d+>\s*bp fixture!curated_scale\s+\".*\"", line.strip(),
            re.I) for line in part["FORGE-SET-BP"]):
        raise ValueError("missing named breakpoint command")
    hits = [address(match[1]) for line in part["FORGE-HIT"] if (match := re.fullmatch(
        rf"\s*rip=({ADDRESS})\s*", line, re.I))]
    if hits != [function]:
        raise ValueError("named breakpoint did not stop on the expected live instruction")
    frames = []
    for line in part["FORGE-STACK"]:
        match = re.fullmatch(rf"\s*({ADDRESS})\s+({ADDRESS})\s+([^\s+]+)(?:\+0x[0-9a-f]+)?(?:\s+.*)?", line, re.I)
        if match:
            frames.append((address(match[2]), match[3].lower()))
    if [row[1] for row in frames[:2]] != ["fixture!curated_scale", "fixture!curated_entry"]:
        raise ValueError(f"unexpected first two stack frames {frames[:2]}")
    saved_return = frames[0][0]
    caller = locations["curated_entry"]
    if not caller <= saved_return < caller + rvas["entryLength"]:
        raise ValueError("the callee's saved return address is outside the recovered caller body")
    return {"loadedPdb": str(expected_pdb), "moduleBase": hex(base),
        "symbols": {name: hex(value) for name, value in locations.items()}, "hit": hex(hits[0]),
        "topFrames": [row[1] for row in frames[:2]], "savedReturn": hex(saved_return)}


def run(cdb, image, pdb, rvas, expected_hashes, out):
    image, pdb = image.resolve(strict=True), pdb.resolve(strict=True)
    if image.name != "fixture.exe" or image.parent != pdb.parent or set(image.parent.iterdir()) != {image, pdb}:
        raise ValueError("the fixture symbol search directory must contain just the original PE and Forge's PDB")
    for path in (image, pdb):
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected_hashes[path.name]:
            raise ValueError(f"debugger input changed: {path.name}")
    if cdb.parent.name.lower() != "x64":
        raise ValueError("this WinDbg test requires the x64 Windows SDK debugger")
    script = out / "symbols.cdb.txt"
    script.write_text("\n".join((
        ".echo FORGE-LOAD", "!sym noisy", ".symopt-0x40", ".symopt+0x400", ".reload /f fixture.exe",
        ".echo FORGE-LM", "lm v m fixture", ".echo FORGE-X", "x fixture!curated_*", ".echo FORGE-LN",
        f"ln fixture+0x{rvas['curated_scale'] + 1:x}", ".echo FORGE-SET-BP",
        'bp fixture!curated_scale ".echo FORGE-HIT;r rip;.echo FORGE-STACK;k;.echo FORGE-END;q"', "g", "")), encoding="ascii")
    env = {key:value for key, value in os.environ.items()
        if key.upper() not in ("_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH")}
    log = out / "symbols.cdb.log"
    with log.open("wb") as transcript:
        result = subprocess.run([cdb, "-G", "-y", image.parent, "-c", "$<"+str(script.resolve()), image],
            cwd=out, env=env, stdout=transcript, stderr=subprocess.STDOUT, timeout=180)
    if result.returncode != 0:
        raise ValueError(f"cdb exited {result.returncode}")
    observation = observe(log.read_text(encoding="utf-8", errors="replace"), PureWindowsPath(pdb), rvas)
    observation.update(exitCode=result.returncode, inputSha256=expected_hashes[image.name],
        pdbSha256=expected_hashes[pdb.name], debugger=str(cdb))
    (out / "symbols.json").write_text(json.dumps(observation, indent=4)+"\n", encoding="utf-8")
    return observation


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--cdb", type=Path)
    args = parser.parse_args()
    inputs = args.inputs.resolve(strict=True)
    receipt = json.loads((inputs / "manifest.json").read_text(encoding="utf-8"))
    pdb_name = receipt["pdb"]
    if Path(pdb_name).name != pdb_name or not pdb_name.lower().endswith(".pdb"):
        raise ValueError("expected a PDB leaf name in the fixture manifest")
    case = inputs / "symbols"
    out = args.results.resolve()
    out.mkdir(exist_ok=True, parents=True)
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
    from windbg_checks import find_cdb
    cdb = find_cdb(args.cdb, "x64")
    if cdb is None:
        raise SystemExit("Cannot find the x64 Windows SDK debugger")
    print(json.dumps(run(cdb.resolve(strict=True), case/"fixture.exe", case/pdb_name,
        receipt["rvas"], receipt["sha256"], out), indent=4))


if __name__ == "__main__":
    main()
