package ghidradwarfforge.supervisor;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

/** Verify the supervisor's launcher protocol without starting a validator. */
final class SupervisorLaunchProtocolSmoke {
    private SupervisorLaunchProtocolSmoke() { }

    static void check(Path root) throws Exception {
        checkWindowsArguments();
        var evidence = Files.createDirectory(root.resolve("validator evidence"));
        var selected = Files.createDirectory(root.resolve("selected-λ"));
        Path helper = selected.resolve("helper.jar"), jna = selected.resolve("jna.jar");
        var ordinary = builder(evidence);
        List<String> original = List.copyOf(ordinary.command());
        SupervisorArchiveLauncher.configure(ordinary, Path.of("helper.jar"), Path.of("jna.jar"));
        require(ordinary.command().equals(original) && ordinary.directory().equals(evidence.toFile()),
            "plain launch changed command or working directory");
        // Either selected archive can require the Unicode-safe launch.
        for (var archives : List.of(List.of(helper, jna), List.of(evidence.resolve("plain.jar"), jna))) {
            var chosen = builder(evidence);
            SupervisorArchiveLauncher.configure(chosen, archives.get(0), archives.get(1));
            verifyLaunch(chosen, evidence, archives.get(0), archives.get(1));
        }
        var bootstrap = selected.resolve("bootstrap.jar");
        try (var jar = new JarOutputStream(Files.newOutputStream(bootstrap))) {
            for (String suffix : List.of("", "$1")) {
                String entry = SupervisorArchiveLauncher.class.getName().replace('.', '/') + suffix + ".class";
                jar.putNextEntry(new JarEntry(entry));
                try (var bytes = SupervisorArchiveLauncher.class.getResourceAsStream("/" + entry)) {
                    if (bytes == null) throw new IOException("missing launcher fixture class " + entry);
                    bytes.transferTo(jar);
                }
                jar.closeEntry();
            }
        }
        try (var loader = new URLClassLoader(new URL[]{bootstrap.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            var configure = loader.loadClass(SupervisorArchiveLauncher.class.getName()).getMethod("configure",
                ProcessBuilder.class, Path.class, Path.class);
            var chosen = builder(evidence);
            configure.invoke(null, chosen, helper, jna);
            verifyLaunch(chosen, evidence, helper, jna);
            require(chosen.directory().equals(selected.toFile()), "bootstrap did not select its own directory");
            require(chosen.command().contains(System.getProperty("os.name").startsWith("Windows")
                ? "--module-path" : "-Xbootclasspath/a:bootstrap.jar"), "missing relative bootstrap");
        }
        Path unusable = Files.copy(bootstrap, selected.resolve("bootstrap-λ.jar"));
        try (var loader = new URLClassLoader(new URL[]{unusable.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            var configure = loader.loadClass(SupervisorArchiveLauncher.class.getName()).getMethod("configure",
                ProcessBuilder.class, Path.class, Path.class);
            try {
                configure.invoke(null, builder(evidence), helper, jna);
                throw new AssertionError("unaddressable bootstrap accepted");
            }
            catch (InvocationTargetException expected) {
                require(expected.getCause() instanceof IOException &&
                    expected.getCause().getMessage().contains("cannot address installed supervisor bootstrap"),
                    "unexpected bootstrap refusal");
            }
        }
        var parent = SupervisorArchiveLauncher.platformModules();
        require(parent.loadClass("java.lang.String") == String.class, "JDK module was not shared");
        for (String name : List.of("DefaultPackage", SupervisorLaunchProtocolSmoke.class.getName())) {
            try {
                parent.loadClass(name);
                throw new AssertionError("exposed application class " + name);
            }
            catch (ClassNotFoundException expected) {
                require(name.equals(expected.getMessage()), "wrong rejected class");
            }
        }
        // Unselected classes from the application class path must never supply the entry point.
        ClassLoader previousLoader = Thread.currentThread().getContextClassLoader();
        String key = "ghidradwarfforge.supervisor.toolDirectory";
        String previousDirectory = System.getProperty(key);
        try {
            SupervisorArchiveLauncher.main(new String[]{helper.toUri().toASCIIString(),
                jna.toUri().toASCIIString(), evidence.toUri().toASCIIString(), "--invalid-test-argument"});
            throw new AssertionError("launcher used the ambient supervisor");
        }
        catch (ClassNotFoundException expected) {
            require(expected.getMessage().contains("ValidatorSupervisorMain"), "wrong missing archive entry");
            require(Path.of(SupervisorArchiveLauncher.toolDirectory()).equals(evidence), "lost tool directory");
        }
        finally {
            Thread.currentThread().setContextClassLoader(previousLoader);
            if (previousDirectory == null) System.clearProperty(key); else System.setProperty(key, previousDirectory);
        }
    }

    private static ProcessBuilder builder(Path evidence) {
        return new ProcessBuilder("java", "--enable-native-access=ALL-UNNAMED", "-cp", "unused-classpath",
            ValidatorSupervisorMain.class.getName(), "--version").directory(evidence.toFile());
    }

    private static void verifyLaunch(ProcessBuilder chosen, Path directory, Path helper, Path jna) {
        List<String> command = chosen.command();
        require(command.subList(command.size() - 4, command.size()).equals(List.of(helper.toUri().toASCIIString(),
            jna.toUri().toASCIIString(), directory.toUri().toASCIIString(), "--version")), "changed archive or arguments");
        require(command.stream().allMatch(arg -> arg.chars().allMatch(c -> c < 128)), "non-ASCII launcher argument");
    }

    private static void checkWindowsArguments() {
        String flag = "--windows-environment-arguments";
        List<String> values = List.of("", "é space", ".", ".prefix", "quoted\"path", "end\\");
        var builder = new ProcessBuilder("java");
        builder.command().addAll(values);
        WindowsJavaArguments.configure(builder, 1);
        String[] encoded = builder.command().subList(1, builder.command().size()).toArray(String[]::new);
        require(Arrays.asList(WindowsJavaArguments.restore(encoded, builder.environment())).equals(values),
            "Windows environment transport changed arguments");
        require(WindowsJavaArguments.restore(new String[]{flag, "0"}, Map.of()).length == 0, "empty arguments");
        for (String[] original : List.of(new String[0], new String[]{"direct"})) {
            require(WindowsJavaArguments.restore(original, Map.of()) == original, "changed direct launch");
        }
        for (String[] bad : List.of(new String[]{flag}, new String[]{flag, "-1"}, new String[]{flag, "32768"},
                new String[]{flag, "bad"}, new String[]{flag, "1"}, new String[]{flag, "1", "extra"})) {
            reject(() -> WindowsJavaArguments.restore(bad, Map.of()));
        }
        reject(() -> WindowsJavaArguments.restore(new String[]{flag, "1"}, Map.of("FORGE_VALIDATOR_ARGUMENT_0", "raw")));
        var tooMany = new ProcessBuilder(Collections.nCopies(32768, "x"));
        reject(() -> WindowsJavaArguments.configure(tooMany, 0));
    }

    private static void reject(Runnable action) {
        try { action.run(); }
        catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("malformed argument transport accepted");
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
