package ghidradwarfforge.output;

import com.google.gson.Gson;
import com.google.gson.JsonParser;
import ghidradwarfforge.elf.Arm32SectionModesSmoke;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.jar.JarOutputStream;

/** Real native owner + actual JVM cancellation; no fake supervisor success. */
public final class ValidatorSupervisorSmoke {
    private static int checks;

    public static void main(String[] args) throws Exception {
        if (args.length != 3) throw new IllegalArgumentException("supply helper python new-results-directory");
        Path root = Path.of(args[2]).toAbsolutePath();
        Files.createDirectory(root);
        ValidatorStatusBoundarySmoke.run(root);
        Path script = root.resolve("validator with spaces λ 雪.py");
        Files.writeString(script, """
            import json, os, signal, subprocess, sys, time
            from pathlib import Path
            mode = sys.argv[1]
            marker = Path(sys.argv[2])
            if mode == 'ok':
                print(json.dumps(sys.argv[3:]))
            elif mode == 'quiet':
                pass
            elif mode == 'cwd':
                print(json.dumps(os.getcwd()))
            elif mode == 'error':
                sys.exit(9)
            elif mode == 'flood':
                while True:
                    os.write(1, b'x' * 16384)
            elif mode == 'leaf':
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                marker.write_text(str(os.getpid()))
                while True:
                    time.sleep(.01)
            else:
                child = subprocess.Popen([sys.executable, __file__, 'leaf', str(marker)],
                                         start_new_session=os.name != 'nt', close_fds=False)
                while not marker.exists():
                    time.sleep(.01)
                if mode == 'orphan':
                    sys.exit(0)
                while True:
                    time.sleep(.01)
            """);
        var runner = new ValidatorSupervisor(Path.of(args[0]));
        Path python = Path.of(args[1]);
        ValidatorLaunchBoundarySmoke.run(runner, python, script, root);
        Path authorizedDirectory = Files.createDirectory(root.resolve("authorized-runtime-cwd"));
        var protectedOwner = new ValidatorSupervisor(Path.of(args[0]), authorizedDirectory);
        var protectedRun = protectedOwner.run(python, List.of(script.toString(), "cwd", root.resolve("unused").toString()),
            root, Duration.ofSeconds(5), 65536, () -> false);
        require(Files.isSameFile(authorizedDirectory, Path.of(JsonParser.parseString(Files.readString(protectedRun.stdout())).getAsString())),
            "authorized validator did not run from its installation");
        require(protectedRun.directory().getParent().equals(root), "authorized evidence moved into the installation");
        var values = List.of("", "é", "λ 雪 🐉", "a b", "quote\"slash\\");
        var arguments = new ArrayList<>(List.of(script.toString(), "ok", root.resolve("unused").toString()));
        arguments.addAll(values);
        var success = runner.run(python, arguments,
            root, Duration.ofSeconds(5), 65536, () -> false);
        require(success.status().cleanupComplete(), "successful cleanup not established");
        require(JsonParser.parseString(Files.readString(success.stdout()))
            .equals(new Gson().toJsonTree(values)), "validator arguments changed");
        require(success.stderrDigest().byteCount() == 0, "unexpected stderr");
        if (Path.of(args[0]).getFileName().toString().endsWith(".jar")) {
            Path helperDir = Files.createDirectory(root.resolve("helper 雪"));
            Path helper = Files.copy(Path.of(args[0]), helperDir.resolve("selected-🐉.jar"));
            var unicode = new ValidatorSupervisor(helper).run(python, arguments, root,
                Duration.ofSeconds(5), 65536, () -> false);
            require(Files.isSameFile(unicode.helper(), helper) &&
                unicode.helperSha256().equals(FileDigests.read(helper).sha256()),
                "evidence does not identify the selected Unicode supervisor archive");
            require(JsonParser.parseString(Files.readString(unicode.stdout())).equals(new Gson().toJsonTree(values)),
                "Unicode supervisor archive changed validator arguments");
            Path install = Files.createDirectory(root.resolve("installed 雪 🐉"));
            Path runtime = Files.copy(helper, install.resolve("GhidraDwarfForge.jar"));
            Path jna = Files.copy(Path.of(com.sun.jna.Native.class.getProtectionDomain().getCodeSource().getLocation().toURI()),
                install.resolve("jna-🐉.jar"));
            // Load a real caller from this installation so javaLaunchCommand also discovers this exact JNA.
            URL[] installation = {runtime.toUri().toURL(), jna.toUri().toURL(),
                Gson.class.getProtectionDomain().getCodeSource().getLocation(),
                ValidatorSupervisorSmoke.class.getProtectionDomain().getCodeSource().getLocation()};
            try (var loader = new URLClassLoader(installation, ClassLoader.getPlatformClassLoader())) {
                var probe = loader.loadClass(ValidatorSupervisorSmoke.class.getName());
                probe.getMethod("installedUnicodePaths", Path.class, Path.class, Path.class, Path.class)
                    .invoke(null, helper, python, script, root);
            }
        }
        require(success.stdoutDigest().equals(FileDigests.read(success.stdout())), "retained evidence digest differs");
        Path deep = root;
        while (deep.toString().length() < 310) {
            deep = Files.createDirectory(deep.resolve("long evidence 雪 " + "x".repeat(40)));
        }
        var longPaths = runner.run(python, List.of(script.toString(), "cwd", root.resolve("unused").toString()),
            deep, Duration.ofSeconds(5), 65536, () -> false);
        require(longPaths.directory().getParent().equals(deep), "long evidence was relocated");
        String observedCwd = JsonParser.parseString(Files.readString(longPaths.stdout())).getAsString();
        require(Files.isSameFile(Path.of(observedCwd),
            ValidatorSupervisor.workingDirectory(longPaths.directory())), "validator working directory differs");
        require(longPaths.status().cleanupComplete() && longPaths.stderrDigest().byteCount() == 0,
            "long-path execution or cleanup failed");
        Path longCancel = root.resolve("long-cancel.pid");
        try {
            runner.run(python, List.of(script.toString(), "hang", longCancel.toString()), deep,
                Duration.ofSeconds(5), 4096, () -> Files.exists(longCancel));
            throw new AssertionError("long-path cancelled validator succeeded");
        }
        catch (ValidatorSupervisor.Cancelled expected) {
            require(expected.directory().getParent().equals(deep), "cancel evidence was relocated");
            require(ValidatorSupervisor.readStatus(expected.directory().resolve("status.json")).cleanupComplete(),
                "long-path cancellation did not clean up");
        }
        absent(longCancel);
        for (String mode : List.of("error", "flood", "orphan", "hang")) {
            Path marker = root.resolve(mode + ".pid");
            try {
                runner.run(python, List.of(script.toString(), mode, marker.toString()), root,
                    Duration.ofMillis(mode.equals("hang") ? 1500 : 5000), 4096, () -> false);
                throw new AssertionError("unsafe validator succeeded: " + mode);
            }
            catch (ValidatorSupervisor.Failure expected) {
                require(expected.evidence() != null && expected.evidence().status().cleanupComplete(),
                    "failure did not clean up: mode=" + mode + " status=" +
                    (expected.evidence() == null ? "missing" : expected.evidence().status()) + " cause=" + expected);
                String reason = switch (mode) {
                    case "error" -> "tool_error";
                    case "flood" -> "output_limit";
                    case "orphan" -> "descendants";
                    default -> "timeout";
                };
                require(expected.evidence().status().reason().equals(reason), "wrong failure reason");
                if (mode.equals("flood")) {
                    require(expected.getMessage().contains("4096-byte per-stream validator output limit") &&
                        expected.getMessage().contains(expected.evidence().tool().toString()) &&
                        expected.getMessage().contains("stdout observed " + expected.evidence().status().stdoutObserved()),
                        "missing tool, cap or observed byte count in output-limit diagnostic");
                }
                require(Files.size(expected.evidence().stdout()) <= 4096, "unbounded output");
            }
            absent(marker);
        }
        Path marker = root.resolve("cancel.pid");
        try {
            runner.run(python, List.of(script.toString(), "hang", marker.toString()), root,
                Duration.ofSeconds(5), 4096, () -> Files.exists(marker));
            throw new AssertionError("cancelled validator succeeded");
        }
        catch (ValidatorSupervisor.Cancelled expected) {
            require(ValidatorSupervisor.readStatus(expected.directory().resolve("status.json")).cleanupComplete(), "cancel did not clean up");
        }
        absent(marker);
        Path callbackMarker = root.resolve("callback.pid");
        try {
            runner.run(python, List.of(script.toString(), "hang", callbackMarker.toString()), root,
                Duration.ofSeconds(5), 4096, () -> {
                    if (Files.exists(callbackMarker)) throw new IllegalStateException("fixture callback failure");
                    return false;
                });
            throw new AssertionError("failed cancellation callback was ignored");
        }
        catch (ValidatorSupervisor.Failure expected) {
            require(expected.evidence() != null && expected.evidence().status().cleanupComplete() &&
                expected.getCause() instanceof IllegalStateException, "callback failure lost cleanup or cause");
        }
        absent(callbackMarker);
        Path interruptedMarker = root.resolve("interrupt.pid");
        AtomicReference<Throwable> threadResult = new AtomicReference<>();
        Thread thread = new Thread(() -> {
            try {
                runner.run(python, List.of(script.toString(), "hang", interruptedMarker.toString()), root,
                    Duration.ofSeconds(5), 4096, () -> false);
                threadResult.set(new AssertionError("interrupted validation succeeded"));
            }
            catch (ValidatorSupervisor.Cancelled expected) {
                if (!Thread.currentThread().isInterrupted()) threadResult.set(new AssertionError("interrupt status lost"));
            }
            catch (Throwable failure) { threadResult.set(failure); }
        });
        thread.start();
        long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (!Files.exists(interruptedMarker) && thread.isAlive() && System.nanoTime() < deadline) Thread.sleep(10);
        require(Files.exists(interruptedMarker), "interrupt child did not start");
        thread.interrupt();
        thread.join(9000);
        require(!thread.isAlive() && threadResult.get() == null, "interrupt cleanup failed: " + threadResult.get());
        absent(interruptedMarker);
        String valid = "{\"schemaVersion\":1,\"reason\":\"completed\",\"exitCode\":0,\"exitSignal\":0,\"cleanupComplete\":true," +
            "\"stdoutObserved\":0,\"stdoutRetained\":0,\"stderrObserved\":0,\"stderrRetained\":0}";
        Path report = root.resolve("status-control.json");
        for (String invalid : List.of(valid.replace("true", "\"true\""), valid.replace("\"exitCode\":0", "\"exitCode\":0,\"exitCode\":0"),
                valid.replace("\"stdoutObserved\":0", "\"stdoutObserved\":-1"), valid.replace("\"stdoutRetained\":0", "\"stdoutRetained\":1"),
                valid + "{}", valid.replace("completed", "unknown"), " ".repeat(4097))) {
            Files.writeString(report, invalid);
            try { ValidatorSupervisor.readStatus(report); throw new AssertionError("invalid status accepted"); }
            catch (IOException expected) { checks++; }
        }
        ValidatorEvidenceBoundarySmoke.run(python, root);
        System.out.println("validator-supervisor-java=PASS checks=" + checks + " java=" + Runtime.version().feature());
    }

    public static void installedUnicodePaths(Path helper, Path python, Path script, Path root) throws Exception {
        var arguments = List.of(script.toString(), "cwd", root.resolve("unused").toString());
        var evidence = new ValidatorSupervisor(helper).run(python, arguments, root, Duration.ofSeconds(5), 4096, () -> false);
        Path observed = Path.of(JsonParser.parseString(Files.readString(evidence.stdout())).getAsString());
        require(Files.isSameFile(observed, ValidatorSupervisor.workingDirectory(evidence.directory())),
            "validator did not retain its working directory with an installed Unicode classpath");
        Path empty = helper.resolveSibling("empty-🐉.jar");
        try (var jar = new JarOutputStream(Files.newOutputStream(empty))) { jar.finish(); }
        try {
            new ValidatorSupervisor(empty).run(python, arguments, root, Duration.ofSeconds(5), 4096, () -> false);
            throw new AssertionError("supervisor loaded from bootstrap despite the empty selected archive");
        }
        catch (ValidatorSupervisor.Failure expected) {
            require(Files.readString(expected.directory().resolve("supervisor.stderr"))
                .contains("ClassNotFoundException: ghidradwarfforge.supervisor.ValidatorSupervisorMain") &&
                Files.notExists(expected.directory().resolve("status.json")), "empty selected archive did not fail in isolation");
        }
        var supervisor = new ValidatorSupervisor(helper);
        boolean windows = System.getProperty("os.name").startsWith("Windows");
        Path java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java");
        var version = new ArrayList<>(List.of("--sun-misc-unsafe-memory-access=allow", "-cp", helper.toString(),
            "ghidradwarfforge.validation.StrictDwarfChecker", "--version"));
        var checker = supervisor.run(java, version, root, Duration.ofSeconds(10), 4096, () -> false);
        require(Files.readString(checker.stdout()).strip().equals("forge-dwarf-check 1.0.0"),
            "installed supervisor did not run the selected checker");
        Path artifact = Files.write(root.resolve("original 雪 🐉.elf"), Arm32SectionModesSmoke.fixture());
        var before = FileDigests.read(artifact);
        var verify = new ArrayList<>(version);
        verify.set(4, "--verify-original");
        Path input = windows && root.toString().length() + 60 > 240 ? artifact : Path.of("..").resolve(artifact.getFileName());
        verify.add(input.toString());
        var checked = supervisor.run(java, verify, root, Duration.ofSeconds(10), 4096, () -> false);
        require(Files.readString(checked.stdout()).startsWith("forge-dwarf-check 1 units=0 ") &&
            before.equals(FileDigests.read(artifact)), "installed checker did not verify the selected original ELF");
        version.set(2, empty.toString());
        try {
            supervisor.run(java, version, root, Duration.ofSeconds(10), 4096, () -> false);
            throw new AssertionError("checker loaded from the bootstrap despite the empty selected archive");
        }
        catch (ValidatorSupervisor.Failure expected) {
            require(expected.evidence() != null && Files.readString(expected.evidence().stderr())
                .contains("ClassNotFoundException: ghidradwarfforge.validation.StrictDwarfChecker"),
                "empty checker did not fail in isolation");
        }
    }

    private static void absent(Path marker) throws Exception {
        if (Files.exists(marker)) {
            long pid = Long.parseLong(Files.readString(marker));
            require(ProcessHandle.of(pid).map(process -> !process.isAlive()).orElse(true), "descendant survived: " + pid);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
        checks++;
    }
}
