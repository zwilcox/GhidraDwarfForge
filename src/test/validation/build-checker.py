#!/usr/bin/env python3
"""Build the independent checker and record its executable, sources, toolchain and locked dependencies."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
CRATE = Path(__file__).resolve().with_name("forge-dwarf-check")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    destination = args.output.absolute()
    if destination.exists() or destination.is_symlink():
        parser.error(f"output already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "build/validation-checker"))
    options = ["--release", "--locked", "--manifest-path", str(CRATE / "Cargo.toml")]
    subprocess.run(["cargo", "test", *options], env=env, check=True)
    cmd = ["cargo", "build", *options, "--message-format=json-render-diagnostics"]
    process = subprocess.run(cmd, env=env, check=True, stdout=subprocess.PIPE, text=True)
    artifacts = [json.loads(line) for line in process.stdout.splitlines()]
    binary, = [Path(item["executable"]) for item in artifacts if item.get("reason") == "compiler-artifact"
        and item.get("executable") and item["target"]["name"] == "forge-dwarf-check"]
    metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1",
        "--manifest-path", str(CRATE / "Cargo.toml")], text=True, env=env))
    compiled = {item["package_id"] for item in artifacts if item.get("reason") == "compiler-artifact"}
    with tempfile.TemporaryDirectory(prefix=".forge-validation-", dir=destination.parent) as tmp:
        bundle = Path(tmp) / "bundle"
        (bundle / "bin").mkdir(parents=True)
        checker = bundle / "bin" / binary.name
        shutil.copy2(binary, checker)
        version = subprocess.check_output([str(checker), "--version"], text=True).strip()
        if version != "forge-dwarf-check 1.0.0":
            raise ValueError("unexpected checker version: " + version)
        sources = bundle / "source"
        shutil.copytree(CRATE / "src", sources / "src")
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(CRATE / name, sources / name)
        packages = []
        for package in sorted(metadata["packages"], key=lambda p: p["name"]):
            if package["id"] not in compiled or package["source"] is None:
                continue
            name = package["name"] + "-" + package["version"]
            crate = Path(package["manifest_path"]).parent
            licenses = sorted(path for path in crate.iterdir() if path.is_file()
                and path.name.upper().startswith(("COPYING", "LICENSE", "LICENCE", "UNLICENSE")))
            if not licenses:
                raise ValueError("missing third-party notices for " + name)
            directory = bundle / "licenses" / name
            directory.mkdir(parents=True)
            for path in licenses:
                shutil.copyfile(path, directory / path.name)
            packages.append({"name": package["name"], "version": package["version"], "license": package["license"]})
        info = {"version": version, "rustc": subprocess.check_output(["rustc", "-vV"], text=True).strip(),
            "cargo": subprocess.check_output(["cargo", "-V"], text=True).strip(), "compiledDependencies": packages}
        (bundle / "BUILD-METADATA.json").write_text(json.dumps(info, indent=4) + "\n", encoding="utf-8")
        hashes = [f"{digest(path)}  {path.relative_to(bundle).as_posix()}\n"
            for path in sorted(bundle.rglob("*")) if path.is_file()]
        (bundle / "SHA256SUMS").write_text("".join(hashes), encoding="utf-8", newline="\n")
        bundle.rename(destination)
    print(f"{version} {destination}")


if __name__ == "__main__":
    main()
