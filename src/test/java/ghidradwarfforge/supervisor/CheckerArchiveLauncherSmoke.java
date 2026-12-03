package ghidradwarfforge.supervisor;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.ToolProvider;

/** Observe which checker the launcher loads, its arguments and its working directory. */
final class CheckerArchiveLauncherSmoke {
    private static final String CHECKER = "ghidradwarfforge.validation.StrictDwarfChecker";
    private static final String VM_OPTION = "--sun-misc-unsafe-memory-access=allow";
    private static final String DIRECTORY = "ghidradwarfforge.supervisor.toolDirectory";

    static void check(Path root) throws Exception {
        Path selected = Files.createDirectory(root.resolve("checker λ"));
        Path archive = probeArchive(selected);
        String java = Path.of(System.getProperty("java.home"), "bin",
            File.separatorChar == '\\' ? "java.exe" : "java").toString();
        var version = List.of(java, VM_OPTION, "-cp", archive.toString(), CHECKER, "--version");
        Path artifact = Files.writeString(selected.resolve("my 雪.elf"), "untouched");
        String previousDirectory = System.getProperty(DIRECTORY);
        String previousClasspath = System.getProperty("java.class.path");
        try {
            // The outer supervisor starts with one bootstrap archive or classes directory.
            var bootstrap = CheckerArchiveLauncher.class.getProtectionDomain().getCodeSource().getLocation();
            System.setProperty("java.class.path", Path.of(bootstrap.toURI()).toString());
            System.setProperty(DIRECTORY, selected.toString());
            passthrough(List.of("tool", "--version"), selected);
            // Multiple classpath entries, another JVM or another main class belong to the selected tool.
            var alternate = Files.createFile(selected.resolve("different-java"));
            passthrough(changed(version, 0, alternate.toString()), selected);
            passthrough(changed(version, 1, "-ea"), selected);
            passthrough(changed(version, 2, "--class-path"), selected);
            passthrough(changed(version, 3, "relative λ.jar"), selected);
            passthrough(changed(version, 3, archive + File.pathSeparator + archive), selected);
            passthrough(changed(version, 4, "example.Main"), selected);
            passthrough(changed(version, 5, "--verify"), selected);
            var extra = new ArrayList<>(version);
            extra.add(artifact.toString());
            passthrough(extra, selected);
            extra.add("extra");
            passthrough(extra, selected);
            var bootstrapPath = Path.of(bootstrap.toURI());
            System.setProperty("java.class.path", bootstrapPath.getFileName().toString());
            var relative = CheckerArchiveLauncher.childCommand(version);
            require(relative.directory() == null && relative.command().contains("-Xbootclasspath/a:" + bootstrapPath.getFileName()),
                "relative bootstrap lost the outer process working directory");
            System.setProperty("java.class.path", bootstrapPath.toString());
            for (String mode : List.of("--verify", "--verify-original", "--verify-export")) {
                var verify = changed(version, 5, mode);
                verify.add(artifact.getFileName().toString());
                var launch = CheckerArchiveLauncher.childCommand(verify);
                var command = launch.command();
                var tail = command.subList(command.size() - 3, command.size());
                require(selected.toString().equals(launch.directory()), "checker lost its working directory");
                require(tail.equals(List.of(archive.toUri().toASCIIString(), mode, artifact.toUri().toASCIIString())),
                    "checker archive or relative artifact lost during transport");
                runSelectedChecker(launch);
                require(Files.readAllLines(selected.resolve("observed")).equals(List.of(mode, artifact.toString())),
                    "selected checker received incorrect arguments");
                require(Files.isSameFile(Path.of(Files.readString(selected.resolve("working-directory"))), selected),
                    "selected checker did not run in the selected directory");
            }
            System.clearProperty(DIRECTORY);
            var launch = CheckerArchiveLauncher.childCommand(version);
            require(launch.directory() == null, "unexpected working directory for a direct invocation");
            runSelectedChecker(launch);
            require(Files.readAllLines(selected.resolve("observed")).equals(List.of("--version")), "wrong version command");
            require(Files.isSameFile(Path.of(Files.readString(selected.resolve("working-directory"))), Path.of(".")),
                "direct checker did not inherit the working directory");
            var absoluteInput = changed(version, 5, "--verify-original");
            absoluteInput.add(artifact.toString());
            var direct = CheckerArchiveLauncher.childCommand(absoluteInput);
            require(direct.command().getLast().equals(artifact.toUri().toASCIIString()) && direct.directory() == null,
                "direct checker changed the absolute artifact");
            for (String[] arguments : List.of(new String[]{"one"}, new String[]{"1", "2", "3", "4"})) {
                try {
                    CheckerArchiveLauncher.main(arguments);
                    throw new AssertionError("accepted wrong number of checker arguments");
                }
                catch (IllegalArgumentException expected) {
                    require(expected.getMessage().contains("expected checker archive"), "wrong arity diagnostic");
                }
            }
            require(Files.readString(artifact).equals("untouched"), "checker launch changed the selected artifact");
        }
        finally {
            System.setProperty("java.class.path", previousClasspath);
            if (previousDirectory == null) System.clearProperty(DIRECTORY);
            else System.setProperty(DIRECTORY, previousDirectory);
        }
        System.out.println("checker-archive-selection=PASS");
    }

    private static ArrayList<String> changed(List<String> command, int index, String value) {
        var changed = new ArrayList<>(command);
        changed.set(index, value);
        return changed;
    }

    private static void runSelectedChecker(CheckerArchiveLauncher.Launch launch) throws Exception {
        // The selected archive deliberately supplies its own StrictDwarfChecker.
        // Run the production child command so that fixture class stays in the child JVM.
        var builder = new ProcessBuilder(launch.command()).inheritIO();
        if (launch.directory() != null) builder.directory(new File(launch.directory()));
        var process = builder.start();
        try {
            require(process.waitFor(30, TimeUnit.SECONDS), "selected checker timed out");
            require(process.exitValue() == 0, "selected checker exited with " + process.exitValue());
        }
        finally {
            if (process.isAlive()) process.destroyForcibly().waitFor();
        }
    }

    private static void passthrough(List<String> original, Path directory) throws Exception {
        var launch = CheckerArchiveLauncher.childCommand(original);
        require(launch.command().equals(original) && directory.toString().equals(launch.directory()),
            "rewrote external command " + original);
    }

    private static Path probeArchive(Path directory) throws Exception {
        Path source = directory.resolve("StrictDwarfChecker.java");
        Files.writeString(source, """
            package ghidradwarfforge.validation;
            import java.nio.file.*;
            import java.util.List;
            public final class StrictDwarfChecker {
                public static void main(String[] args) throws Exception {
                    var own = StrictDwarfChecker.class;
                    if (Thread.currentThread().getContextClassLoader() != own.getClassLoader())
                        throw new AssertionError("incorrect checker context loader");
                    var jar = Path.of(own.getProtectionDomain().getCodeSource().getLocation().toURI());
                    Files.write(jar.resolveSibling("observed"), List.of(args));
                    Files.writeString(jar.resolveSibling("working-directory"), Path.of("").toAbsolutePath().toString());
                }
            }
            """);
        int result = ToolProvider.getSystemJavaCompiler().run(null, null, null, "-proc:none", "-d",
            directory.toString(), source.toString());
        require(result == 0, "could not compile selected checker fixture");
        String entry = CHECKER.replace('.', '/') + ".class";
        Path archive = directory.resolve("checker.jar");
        try (var out = new JarOutputStream(Files.newOutputStream(archive))) {
            out.putNextEntry(new JarEntry(entry));
            Files.copy(directory.resolve(entry), out);
        }
        return archive;
    }

    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
