"""Exercise the CI package installer across temporary and permanent failures."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

import yaml


INSTALLER = Path(__file__).with_name("install-target-packages.sh").resolve()
PACKAGES = ["gdb-multiarch", "lldb-18=1:18.1.3-1ubuntu1"]


class TargetInstallerTest(unittest.TestCase):
    def run_scenario(self, outcomes, expected_status, expected_calls, *,
            workflow_command=None, packages=PACKAGES, recommends=False, expected_deadlines=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            programs = {
                "sudo": '''if [ "$1" = timeout ]; then
    echo "$3" >> deadlines
fi
exec "$@"''',
                "sleep": 'exit 0',
                "apt-get": '''
echo "$*" >> calls
head -c 20000 /dev/zero
echo "apt diagnostic"
status=$(head -n 1 outcomes)
sed -i '1d' outcomes
exit "${status:?unexpected invocation}"
''',
            }
            for name, body in programs.items():
                program = root / name
                program.write_text("#!/bin/sh\n" + body + "\n")
                program.chmod(0o755)
            (root / "outcomes").write_text("".join(f"{status}\n" for status in outcomes))
            command = ["bash", INSTALLER, *packages]
            if workflow_command is not None:
                (root / "support").mkdir()
                (root / "support/ci").symlink_to(INSTALLER.parent)
                command = ["bash", "-e", "-c", workflow_command]
            result = subprocess.run(command, cwd=root,
                env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"},
                capture_output=True, timeout=10)
            self.assertEqual(result.returncode, expected_status, result.stderr)
            calls = [line.split() for line in (root / "calls").read_text().splitlines()]
            phases = []
            for call in calls:
                self.assertIn("Dir::Etc::sourcelist=sources.list.d/ubuntu.sources", call)
                self.assertIn("Dir::Etc::sourceparts=-", call)
                if "update" in call:
                    self.assertIn("APT::Update::Error-Mode=any", call)
                    phases.append("indexes")
                else:
                    self.assertEqual(call[-len(packages):], packages)
                    self.assertEqual("--install-recommends" in call, recommends)
                    self.assertEqual("--no-install-recommends" in call, not recommends)
                    self.assertIn("install", call)
                    phases.append("packages" if "--download-only" in call else "install")
                    if phases[-1] == "install":
                        self.assertIn("--no-download", call)
            self.assertEqual(phases, expected_calls)
            deadlines = (root / "deadlines").read_text().splitlines()
            if expected_deadlines is None:
                expected_deadlines = ["10m" for phase in expected_calls if phase != "install"]
            self.assertEqual(deadlines, expected_deadlines)
            logs = list((root / "build/test-results/target-toolchain").glob("*.log"))
            self.assertEqual(len(logs), sum(phase != "install" for phase in phases))
            for log in logs:
                self.assertEqual(log.stat().st_size, 16384)
                self.assertTrue(log.read_bytes().endswith(b"apt diagnostic\n"))
            return calls

    def test_hosted_tool_installation_steps(self):
        workflow = INSTALLER.parents[2] / ".github/workflows/ci.yml"
        jobs = yaml.safe_load(workflow.read_text())["jobs"]
        for job, step, packages, recommends in (
            ("cortex-m-profile", "Install Cortex-M compiler and system debugger",
             ["gcc-arm-none-eabi=15:13.2.rel1-2", "binutils-arm-none-eabi=2.42-1ubuntu1+23",
              "qemu-system-arm", "gdb-multiarch", "llvm", "binutils"], False),
            ("cortex-m-profiles", "Install Cortex-M compiler, system emulator and system debugger",
             ["gcc-arm-none-eabi=15:13.2.rel1-2", "binutils-arm-none-eabi=2.42-1ubuntu1+23",
              "qemu-system-arm", "gdb-multiarch", "llvm"], False),
            ("riscv-profile", "Install RISC-V compiler, user-mode emulator and system debugger",
             ["gcc-riscv64-linux-gnu", "binutils-riscv64-linux-gnu", "qemu-user-static",
              "gdb-multiarch", "llvm"], False),
            ("windows-export-gdb", "Install Linux target debugger and validators",
             ["gdb", "gdb-multiarch", "qemu-system-arm", "llvm", "llvm-18", "binutils",
              "lldb-18=1:18.1.3-1ubuntu1", "python3-lldb-18=1:18.1.3-1ubuntu1"], True),
        ):
            with self.subTest(job=job):
                command = next(s["run"] for s in jobs[job]["steps"] if s.get("name") == step)
                self.run_scenario([0, 0, 0], 0, ["indexes", "packages", "install"],
                    workflow_command=command, packages=packages, recommends=recommends)

    def test_desktop_and_perf_packages_follow_their_integration_steps(self):
        ci = INSTALLER.parent
        workflow = yaml.safe_load((ci.parents[1] / ".github/workflows/ci.yml").read_text())
        steps = workflow["jobs"]["target-integration"]["steps"]
        install = next(s for s in steps if s.get("name", "").startswith("[target-004]"))
        desktop = [s["name"][1:11] for s in steps if "src/test/integration/gui-" in s.get("run", "")]
        perf = [s["name"][1:11] for s in steps if "export FORGE_PERF" in s.get("run", "")]
        for flag, consumers in (("NEEDS_DESKTOP", desktop), ("NEEDS_PERF", perf)):
            predicate = install["env"][flag]
            self.assertEqual(predicate, "${{ " + " || ".join(
                f"contains(fromJSON(matrix.steps), '{identifier}')" for identifier in consumers) + " }}")
        inventory = json.loads((ci / "integration-groups.json").read_text())
        rows = runpy.run_path(ci / "integration-plan.py")["matrix"](inventory)["include"]
        with tempfile.TemporaryDirectory() as directory:
            helper = Path(directory) / "support/ci/install-target-packages.sh"
            helper.parent.mkdir(parents=True)
            helper.write_text('printf "%s\\n" "$@"\n')
            for row in rows:
                tests = set(row["tests"])
                supported = row["target"] in ("x86_64", "aarch64")
                env = {**os.environ, "TARGET": row["target"],
                    "NEEDS_DESKTOP": str(bool(tests.intersection(desktop))).lower(),
                    "NEEDS_PERF": str(bool(tests.intersection(perf))).lower()}
                with self.subTest(target=row["target"], group=row["group"]):
                    packages = subprocess.check_output(["bash", "-c", install["run"]],
                        cwd=directory, env=env, text=True).splitlines()
                    self.assertIn("qemu-user-static", packages)
                    self.assertIn("gdb-multiarch", packages)
                    for name in ("xvfb", "openbox", "x11-utils"):
                        self.assertEqual(name in packages, supported and bool(tests.intersection(desktop)))
                    self.assertEqual("linux-tools-generic" in packages, supported and bool(tests.intersection(perf)))

    def test_unrelated_runner_repository_is_never_consulted(self):
        calls = self.run_scenario([0, 0, 0], 0, ["indexes", "packages", "install"])
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)
            (config / "sources.list").touch()
            sources = config / "sources.list.d"
            sources.mkdir()
            (sources / "ubuntu.sources").write_text(
                "Types: deb\nURIs: https://ubuntu.invalid/ubuntu\n"
                "Suites: noble noble-updates noble-security\nComponents: main universe\n")
            (sources / "vendor.list").write_text("deb https://vendor.invalid/ubuntu noble main\n")
            apt = ["apt-get", "-o", f"Dir::Etc={directory}", "--print-uris"]
            unscoped = subprocess.check_output([*apt, "update"], text=True)
            self.assertIn("vendor.invalid", unscoped)
            for call in calls:
                options = []
                for i, value in enumerate(call):
                    if value == "-o":
                        options.extend(call[i:i + 2])
                uris = subprocess.check_output([*apt, *options, "update"], text=True)
                self.assertNotIn("vendor.invalid", uris)
                for suite in ("noble", "noble-updates", "noble-security"):
                    self.assertIn(f"https://ubuntu.invalid/ubuntu/dists/{suite}/InRelease", uris)

    def test_recover_and_install_once(self):
        self.run_scenario([100, 0, 100, 0, 0], 0,
            ["indexes", "indexes", "packages", "packages", "install"])

    def test_fetch_exhausted(self):
        self.run_scenario([0, 100, 100], 100, ["indexes", "packages", "packages"])

    def test_retry_slow_archive_download_with_more_time(self):
        self.run_scenario([124, 0, 124, 0, 0], 0,
            ["indexes", "indexes", "packages", "packages", "install"],
            expected_deadlines=["10m", "10m", "10m", "30m"])

    def test_second_archive_timeout_stops_before_install(self):
        self.run_scenario([0, 124, 124], 124, ["indexes", "packages", "packages"],
            expected_deadlines=["10m", "10m", "30m"])

    def test_index_failure_stops_before_downloading_packages(self):
        self.run_scenario([100, 100], 100, ["indexes", "indexes"])

    def test_install_error_propagates(self):
        self.run_scenario([0, 0, 42], 42, ["indexes", "packages", "install"])


if __name__ == "__main__":
    unittest.main()
