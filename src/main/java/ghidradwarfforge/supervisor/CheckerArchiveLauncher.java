package ghidradwarfforge.supervisor;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Open the selected archive inside Java so the native launcher never decodes its classpath. */
public final class CheckerArchiveLauncher {
    private static final String CHECKER = "ghidradwarfforge.validation.StrictDwarfChecker";

    private CheckerArchiveLauncher() { }

    record Launch(List<String> command, String directory) { }

    static Launch childCommand(List<String> selected) throws IOException {
        String directory = SupervisorArchiveLauncher.toolDirectory();
        if (!checkerCommand(selected) || selected.stream().allMatch(value -> value.chars().allMatch(c -> c < 128))) {
            return new Launch(selected, directory);
        }
        String executable = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";
        if (!Files.isSameFile(Path.of(selected.getFirst()), Path.of(System.getProperty("java.home"), "bin", executable))) {
            return new Launch(selected, directory);
        }
        var command = new ArrayList<>(List.of(selected.getFirst(), selected.get(1)));
        String bootstrapModule = System.getProperty("jdk.module.main");
        boolean inheritDirectory;
        if (directory != null && bootstrapModule != null) {
            // Reopen the outer Windows bootstrap JAR through the same relative module path.
            command.addAll(List.of("--add-modules", "jdk.unsupported", "--module-path", System.getProperty("jdk.module.path"),
                "--module", bootstrapModule + "/" + CheckerArchiveLauncher.class.getName()));
            inheritDirectory = true;
        }
        else {
            String classPath = System.getProperty("java.class.path");
            inheritDirectory = directory != null && !Path.of(classPath).isAbsolute();
            if (inheritDirectory) command.add("-Xbootclasspath/a:" + classPath);
            command.addAll(List.of("-cp", classPath, CheckerArchiveLauncher.class.getName()));
        }
        command.add(Path.of(selected.get(3)).toUri().toASCIIString());
        command.add(selected.get(5));
        if (selected.size() == 7) {
            Path artifact = Path.of(selected.get(6));
            if (directory != null) artifact = Path.of(directory).resolve(artifact);
            command.add(artifact.toUri().toASCIIString());
        }
        return new Launch(command, inheritDirectory ? null : directory);
    }

    private static boolean checkerCommand(List<String> selected) {
        return (selected.size() == 6 && selected.get(5).equals("--version")
            || selected.size() == 7 && List.of("--verify", "--verify-export", "--verify-original").contains(selected.get(5)))
            && selected.get(1).equals("--sun-misc-unsafe-memory-access=allow")
            && selected.get(2).equals("-cp") && selected.get(4).equals(CHECKER)
            && !selected.get(3).contains(java.io.File.pathSeparator)
            && Path.of(selected.get(3)).isAbsolute();
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2 || args.length > 3) throw new IllegalArgumentException("expected checker archive and arguments");
        URL archive = Path.of(URI.create(args[0])).toUri().toURL();
        // The bootstrap classpath may also contain a checker. Resolve application
        // classes exclusively from the archive selected in the recorded command.
        try (var loader = new URLClassLoader(new URL[]{archive}, SupervisorArchiveLauncher.platformModules())) {
            Thread.currentThread().setContextClassLoader(loader);
            Class<?> checker = Class.forName(CHECKER, true, loader);
            String[] arguments = args.length == 2 ? new String[]{args[1]} :
                new String[]{args[1], Path.of(URI.create(args[2])).toString()};
            checker.getMethod("main", String[].class).invoke(null, (Object) arguments);
        }
    }
}
