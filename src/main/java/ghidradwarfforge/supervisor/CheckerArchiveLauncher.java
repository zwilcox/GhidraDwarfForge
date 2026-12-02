package ghidradwarfforge.supervisor;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Open the selected archive inside Java so the native launcher never decodes its classpath. */
public final class CheckerArchiveLauncher {
    private static final String CHECKER = "ghidradwarfforge.validation.StrictDwarfChecker";

    private CheckerArchiveLauncher() { }

    static List<String> childCommand(List<String> selected, String[] transport) throws IOException {
        if (!checkerCommand(selected) || selected.stream().allMatch(value -> value.chars().allMatch(c -> c < 128))) {
            return selected;
        }
        String executable = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";
        if (!Files.isSameFile(Path.of(selected.getFirst()), Path.of(System.getProperty("java.home"), "bin", executable))) {
            return selected;
        }
        var command = new ArrayList<>(List.of(selected.getFirst(), selected.get(1), "-cp",
            System.getProperty("java.class.path"), CheckerArchiveLauncher.class.getName()));
        if (WindowsJavaArguments.transported(transport)) {
            // The child inherits the same Unicode environment as this supervisor.
            command.addAll(List.of(transport));
        }
        else {
            command.addAll(archiveArguments(selected));
        }
        return command;
    }

    private static boolean checkerCommand(List<String> selected) {
        return (selected.size() == 6 && selected.get(5).equals("--version")
            || selected.size() == 7 && List.of("--verify", "--verify-export", "--verify-original").contains(selected.get(5)))
            && selected.get(1).equals("--sun-misc-unsafe-memory-access=allow")
            && selected.get(2).equals("-cp") && selected.get(4).equals(CHECKER)
            && !selected.get(3).contains(java.io.File.pathSeparator)
            && Path.of(selected.get(3)).isAbsolute();
    }

    private static List<String> archiveArguments(List<String> selected) {
        var arguments = new ArrayList<String>();
        arguments.add(selected.get(3));
        arguments.addAll(selected.subList(5, selected.size()));
        return arguments;
    }

    public static void main(String[] args) throws Exception {
        if (WindowsJavaArguments.transported(args)) {
            String[] request = WindowsJavaArguments.restore(args, System.getenv());
            if (request.length < 12 || !request[5].equals("--")) throw new IllegalArgumentException("invalid checker request");
            List<String> selected = Arrays.asList(request).subList(6, request.length);
            if (!checkerCommand(selected)) throw new IllegalArgumentException("invalid checker command");
            args = archiveArguments(selected).toArray(String[]::new);
        }
        if (args.length < 2) throw new IllegalArgumentException("expected checker archive and arguments");
        URL archive = Path.of(args[0]).toUri().toURL();
        // The bootstrap classpath may also contain a checker. Resolve application
        // classes exclusively from the archive selected in the recorded command.
        try (var loader = new URLClassLoader(new URL[]{archive}, ClassLoader.getPlatformClassLoader())) {
            Thread.currentThread().setContextClassLoader(loader);
            Class<?> checker = Class.forName(CHECKER, true, loader);
            String[] arguments = Arrays.copyOfRange(args, 1, args.length);
            checker.getMethod("main", String[].class).invoke(null, (Object) arguments);
        }
    }
}
