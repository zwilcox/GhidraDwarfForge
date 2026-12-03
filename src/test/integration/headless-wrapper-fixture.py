"""Prepare the real Java report reader and shared launcher transcripts for both wrapper suites."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys


def prepare(ghidra, jar, fake):
    files = {'Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar': jar}
    for path in ('support/LaunchSupport.jar', 'support/launch.properties', 'Ghidra/application.properties',
                 'Ghidra/Framework/Pty/lib/jna-5.14.0.jar', 'Ghidra/Framework/Generic/lib/gson-2.13.2.jar'):
        files[path] = ghidra / path
    for relative, source in files.items():
        destination = fake / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    reports = fake / 'reports'
    reports.mkdir()
    # Ghidra 12.0.3 exports from a one-function x86-64 shared object and executable.
    # The three artifact paths were shortened to their basenames for portability.
    samples = Path(__file__).parent / 'fixtures' / 'headless-reports'
    completed = json.loads((samples / 'success.json').read_text(encoding='utf-8'))
    partial = json.loads((samples / 'partial.json').read_text(encoding='utf-8'))
    assert completed['status'] == 'SUCCESS' and partial['status'] == 'PARTIAL'
    terminal = dict(schemaVersion=2, target=None, artifacts=None, counts=None, sections=[],
                    failedFunctions=[], skippedFunctions=[], omittedLocations=[], unsupportedConstructs=[],
                    diagnostics=[], validation={'status': 'NOT_RUN'}, native={'libdwarfVersion': None},
                    failure={'type': 'fixture', 'message': 'fixture'}, coverage=None)
    incomplete = dict(schemaVersion=2, status='SUCCESS', artifacts={'outputPath': 'fixture.dbg'},
                      counts={'functionsExported': 1}, coverage={}, failure=None)
    marker = 'INFO  GhidraDwarfForge.java> GhidraDwarfForge report: '

    def record(document):
        prefix = marker.replace('INFO', 'ERROR') if document['status'] in ('CANCELLED', 'FATAL') else marker
        return prefix + json.dumps(document, separators=(',', ':')) + ' (GhidraScript)\n'

    success = record(completed)
    logs = {'SUCCESS': success, 'PARTIAL': record(partial), 'NONE': '', 'MULTIPLE': success * 2,
            'FATAL': record(dict(terminal, status='FATAL')), 'CANCELLED': record(dict(terminal, status='CANCELLED')),
            'INCOMPLETE': record(incomplete), 'TRUNCATED': marker + '{"schemaVersion":2,"status":"SUCCESS","counts":',
            'TRAILING_SUCCESS': success.rstrip() + ' unexpected\n',
            'PATH_MARKER': 'INFO  GhidraDwarfForge.java> input: /tmp/GhidraDwarfForge report: filename\n' + success}
    for group in ('artifacts', 'coverage'):
        logs['MISSING_' + group] = record({k: value for k, value in completed.items() if k != group})
        for key in completed[group]:
            fields = completed[group].copy()
            del fields[key]
            logs[f'MISSING_{group}_{key}'] = record({**completed, group: fields})
    for name, contents in logs.items():
        (reports / (name + '.log')).write_text(contents, encoding='utf-8')


def preview_commands(fake, work):
    support = Path(__file__).resolve().parents[3] / "support"
    module = fake / "Ghidra/Extensions/GhidraDwarfForge"
    roles = ("target", "sidecar", "source", "exportReport", "originalBackup", "validationEvidence",
        "receipt", "recoveryReceipt", "restoreImage", "recoveryInvocation")
    paths = {role: str(work / role) for role in roles}
    for role in ("target", "sidecar", "source", "exportReport"):
        Path(paths[role]).write_text("preview fixture", encoding="ascii")
    requests = {
        "attach": ({"schemaVersion": 1, "operation": "ATTACH", "paths": paths,
            "validatorTools": {"helper": str(module / "lib/GhidraDwarfForge.jar")}}, "PREVIEW"),
        "build-id": ({"schema": "forge-build-id-request-v1", "action": "remove",
            "root": str(work), "buildId": "ab" * 20}, "PREVIEW_NOT_VALIDATED")}
    commands = []
    for name, (body, outcome) in requests.items():
        request = work / (name + ".json")
        request.write_text(json.dumps(body), encoding="ascii")
        digest = hashlib.sha256(request.read_bytes()).hexdigest()
        launcher = support / ("ghidra-dwarf-forge-" + name)
        command = ([str(launcher), f"--ghidra-dir={fake}", f"--extension-dir={module}",
            f"--request={request}", f"--request-sha256={digest}", "--preview"] if os.name != "nt" else
            ["pwsh", "-NoProfile", "-File", str(launcher) + ".ps1", "-GhidraDirectory", fake,
                "-ExtensionDirectory", module, "-RequestFile", request, "-RequestSha256", digest, "-Preview"])
        commands.append((command, outcome, digest))
    return commands


def split_java(fake, powershell):
    legacy = os.environ.get("JAVA_HOME_21_X64", "/usr/lib/jvm/java-21-openjdk-amd64")
    java = "java.exe" if os.name == "nt" else "java"
    legacy = Path(legacy) / "bin" / java
    if not legacy.is_file():
        if os.environ.get("GITHUB_ACTIONS") == "true":
            raise RuntimeError("mixed-JDK wrapper check requires JDK 21")
        print("mixed-JDK wrapper check skipped: JDK 21 unavailable")
        return
    modern = Path(os.environ["JAVA_HOME"])
    launcher = Path(__file__).resolve().parents[3] / "support" / "ghidra-dwarf-forge-headless"
    props = fake / "support/launch.properties"
    original = props.read_bytes()
    with tempfile.TemporaryDirectory(dir=fake.parent) as directory:
        work = Path(directory)
        env = os.environ.copy()
        env.pop("JAVA_HOME", None)
        env.update(PATH=str(legacy.parent) + os.pathsep + env["PATH"],
            JAVA_TOOL_OPTIONS=f'"-Duser.home={work.as_posix()}"',
            XDG_CONFIG_HOME=str(work), APPDATA=str(work), LOCALAPPDATA=str(work),
            FAKE_ARGUMENT_LOG=str(work / "args"), FAKE_REPORT_STATUS="PARTIAL", FAKE_HEADLESS_EXIT="0")
        version = subprocess.run([legacy, "-version"], capture_output=True, text=True, check=True)
        assert 'version "21.' in version.stderr, version.stderr
        source = work / "fixture.elf"
        source.write_bytes(b"fixture")
        previews = preview_commands(fake, work)
        log = work / "existing transcript.log"
        log.write_text("previous transcript", encoding="utf-8")
        if powershell:
            command = ["pwsh", "-NoProfile", "-File", str(launcher) + ".ps1",
                "-GhidraDirectory", fake, "-Import", source, "-Log", log]
        else:
            command = [str(launcher), f"--ghidra-dir={fake}", f"--import={source}", f"--log={log}"]
        try:
            for selection in ("saved", "override"):
                if selection == "saved":
                    subprocess.run([modern / "bin" / java, "-cp", fake / "support/LaunchSupport.jar",
                        "LaunchSupport", fake, "-jdk_home", "-save"], env=env, check=True, capture_output=True)
                    saved = list(work.rglob("java_home.save"))
                    assert len(saved) == 1 and Path(saved[0].read_text().strip()).samefile(modern), saved
                else:
                    saved[0].unlink()
                    props.write_text("JAVA_HOME_OVERRIDE=" + modern.as_posix() + "\n", encoding="utf-8")
                result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
                assert result.returncode == 0, (selection, result.stdout[-300:], result.stderr)
                for preview, outcome, digest in previews:
                    result = subprocess.run(preview, env=env, capture_output=True, text=True, timeout=60)
                    assert result.returncode == 0, (selection, result.stdout[-300:], result.stderr)
                    record = json.loads(result.stdout)
                    assert (record["outcome"], record["requestSha256"]) == (outcome, digest)
        finally:
            props.write_bytes(original)
    print("mixed-JDK headless, attachment and build-ID checks passed using saved and overridden Ghidra settings")


if __name__ == '__main__':
    if sys.argv[1] in ("--split-java", "--split-java-powershell"):
        split_java(Path(sys.argv[2]), powershell=sys.argv[1] == "--split-java-powershell")
    else:
        prepare(*(Path(argument) for argument in sys.argv[1:]))
