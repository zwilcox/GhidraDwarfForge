package ghidradwarfforge.supervisor;

import java.io.File;
import java.io.IOException;
import java.lang.module.FindException;
import java.lang.module.ModuleFinder;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/** Cross the native JVM launcher using ASCII, then open the selected archives in Java. */
public final class SupervisorArchiveLauncher {
    private static final String MAIN = "ghidradwarfforge.supervisor.ValidatorSupervisorMain";
    private static final String TOOL_DIRECTORY = "ghidradwarfforge.supervisor.toolDirectory";

    private SupervisorArchiveLauncher() { }

    public static void configure(ProcessBuilder builder, Path helper, Path jna) throws IOException {
        if (ascii(helper.toString()) && ascii(jna.toString())) return;
        Path source;
        try {
            source = Path.of(SupervisorArchiveLauncher.class.getProtectionDomain()
                .getCodeSource().getLocation().toURI()).toRealPath();
        }
        catch (URISyntaxException invalid) { throw new IOException("invalid supervisor bootstrap location", invalid); }
        Path toolDirectory = builder.directory().toPath();
        String classPath = source.toString();
        boolean relativeBootstrap = !ascii(classPath) || classPath.indexOf(File.pathSeparatorChar) >= 0;
        if (relativeBootstrap) {
            // A normal installation has an ASCII archive name even when its parent is Unicode.
            // Resolve it from its own trusted directory, never from the evidence directory.
            Path cwd = Files.isDirectory(source) ? source : source.getParent();
            if (System.getProperty("os.name").startsWith("Windows")) {
                while (cwd != null && cwd.toString().length() > 240) cwd = cwd.getParent();
            }
            if (cwd == null) throw new IOException("no usable supervisor bootstrap directory");
            classPath = cwd.equals(source) ? "." : cwd.relativize(source).toString();
            if (!ascii(classPath) || classPath.indexOf(File.pathSeparatorChar) >= 0) {
                throw new IOException("cannot address installed supervisor bootstrap from " + cwd);
            }
            builder.directory(cwd.toFile());
        }
        List<String> original = builder.command();
        var launch = new ArrayList<>(original.subList(0, 2)); // java, native access
        if (relativeBootstrap && Files.isRegularFile(source) && System.getProperty("os.name").startsWith("Windows")) {
            // Module discovery opens a relative JAR through Java's Unicode filesystem API.
            // Windows HotSpot loses the Unicode cwd even for a relative boot classpath JAR.
            try {
                var module = ModuleFinder.of(source).findAll().stream().findFirst()
                    .orElseThrow(() -> new IOException("no supervisor bootstrap module in " + source));
                // The selected supervisor uses ExtendedOpenOption for Windows share modes.
                launch.addAll(List.of("--add-modules", "jdk.unsupported", "--module-path", classPath, "--module",
                    module.descriptor().name() + "/" + SupervisorArchiveLauncher.class.getName()));
            }
            catch (FindException invalid) { throw new IOException("invalid supervisor bootstrap module: " + source, invalid); }
        }
        else {
            if (relativeBootstrap) launch.add("-Xbootclasspath/a:" + classPath);
            launch.addAll(List.of("-cp", classPath, SupervisorArchiveLauncher.class.getName()));
        }
        launch.add(helper.toUri().toASCIIString());
        launch.add(jna.toUri().toASCIIString());
        launch.add(toolDirectory.toUri().toASCIIString());
        launch.addAll(original.subList(5, original.size()));
        builder.command(launch);
    }

    public static void main(String[] args) throws ReflectiveOperationException, IOException {
        Path helper = Path.of(URI.create(args[0]));
        Path jna = Path.of(URI.create(args[1]));
        System.setProperty(TOOL_DIRECTORY, Path.of(URI.create(args[2])).toString());
        try (var loader = new URLClassLoader(new URL[]{helper.toUri().toURL(), jna.toUri().toURL()},
                platformModules())) {
            Thread.currentThread().setContextClassLoader(loader);
            Class<?> supervisor = Class.forName(MAIN, true, loader);
            var arguments = Arrays.copyOfRange(args, 3, args.length);
            supervisor.getMethod("main", String[].class).invoke(null, (Object) arguments);
        }
    }

    static String toolDirectory() { return System.getProperty(TOOL_DIRECTORY); }

    /** A bootstrap archive may be visible to the VM. Only delegate packages supplied by the JDK modules. */
    static ClassLoader platformModules() {
        ClassLoader platform = ClassLoader.getPlatformClassLoader();
        Set<String> packages = ModuleLayer.boot().modules().stream()
            .filter(module -> module.getClassLoader() == null || module.getClassLoader() == platform)
            .flatMap(module -> module.getPackages().stream()).collect(Collectors.toUnmodifiableSet());
        return new ClassLoader(platform) {
            @Override protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                int separator = name.lastIndexOf('.');
                if (separator < 0 || !packages.contains(name.substring(0, separator))) throw new ClassNotFoundException(name);
                return super.loadClass(name, resolve);
            }
        };
    }

    private static boolean ascii(String value) { return value.chars().allMatch(c -> c < 128); }
}
