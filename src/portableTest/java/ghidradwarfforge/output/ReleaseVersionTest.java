package ghidradwarfforge.output;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.List;
import java.util.OptionalLong;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import com.google.gson.JsonParser;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.pe.PdbBackend;
import ghidradwarfforge.pe.PdbLocationInventory;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeWriterContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class ReleaseVersionTest {
    private static final String CLASS_PACKAGE = "ghidradwarfforge.output.";
    private static final String CLASS_DIRECTORY = "ghidradwarfforge/output/";
    private static final String MODULE_JAR = "GhidraDwarfForge.jar";

    @TempDir Path temp;

    @Test
    void loadsNumberedReportsFromTheInstalledModule() throws Exception {
        checkReports("numbered", "lib", MODULE_JAR, "1.12\n", "1.12");
        checkReports("next-major", "lib", MODULE_JAR, "2.0\n", "2.0");
    }

    @Test
    void omitsMissingInvalidAndOversizeStamps() throws Exception {
        checkReports("missing", "lib", MODULE_JAR, null, null);
        checkReports("invalid", "lib", MODULE_JAR, "1.012\n", null);
        checkReports("oversize", "lib", MODULE_JAR, "1." + "9".repeat(62), null);
        assertFalse(ReleaseVersion.valid("1." + "9".repeat(62)));
        for (String invalid : new String[] {"0.1", "01.2", "2", "2.0.1"}) {
            assertFalse(ReleaseVersion.valid(invalid), invalid);
        }
    }

    @Test
    void ignoresAStampOutsideTheInstalledLibraryLayout() throws Exception {
        checkReports("wrong-folder", "classes", MODULE_JAR, "1.12\n", null);
        checkReports("wrong-jar", "lib", "Other.jar", "1.12\n", null);
    }

    @Test
    void ignoresAnAbsentOrNonLocalCodeSource() throws Exception {
        checkCodeSource(null);
        checkCodeSource(new CodeSource(null, (Certificate[]) null));
        checkCodeSource(new CodeSource(
            URI.create("https://example.invalid/Forge/lib/GhidraDwarfForge.jar").toURL(), (Certificate[]) null));
        checkCodeSource(new CodeSource(temp.getRoot().toUri().toURL(), (Certificate[]) null));
        checkCodeSource(new CodeSource(temp.getRoot().resolve(MODULE_JAR).toUri().toURL(), (Certificate[]) null));
    }

    @Test
    void rejectsAnInvalidReleaseNumberInATerminalPeReport() throws Exception {
        var report = JsonParser.parseString(Probe.reports()[1]).getAsJsonObject();
        report.addProperty("releaseVersion", "1.012");
        Path path = Files.writeString(temp.resolve("invalid-pe-release.json"), report.toString());
        assertThrows(IOException.class, () -> PdbExportReport.validate(path, () -> false));
    }

    private static void checkCodeSource(CodeSource source) throws Exception {
        var loader = new ClassLoader(null) {
            Class<?> releaseClass() throws IOException {
                try (var input = ReleaseVersion.class.getResourceAsStream("ReleaseVersion.class")) {
                    assertNotNull(input);
                    byte[] bytes = input.readAllBytes();
                    var domain = new ProtectionDomain(source, null);
                    return defineClass(ReleaseVersion.class.getName(), bytes, 0, bytes.length, domain);
                }
            }
        };
        var installed = loader.releaseClass().getDeclaredMethod("installedNumber");
        assertTrue(installed.trySetAccessible());
        assertNull(assertDoesNotThrow(() -> installed.invoke(null)), String.valueOf(source));
    }

    private void checkReports(String scenario, String libraryDirectory, String jarName,
            String stamp, String expected) throws Exception {
        Path module = temp.resolve(scenario);
        Path jar = Files.createDirectories(module.resolve(libraryDirectory)).resolve(jarName);
        if (stamp != null) Files.writeString(module.resolve("VERSION"), stamp);
        writeFixtureJar(jar);

        // Load the actual report classes from the fixture JAR. Its CodeSource must
        // be independent of the Gradle classes directory used by this test.
        ClassLoader parent = new ClassLoader(getClass().getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.startsWith(CLASS_PACKAGE)) throw new ClassNotFoundException(name);
                return super.loadClass(name, resolve);
            }
        };
        try (var loader = new URLClassLoader(new URL[]{jar.toUri().toURL()}, parent)) {
            var probe = loader.loadClass(Probe.class.getName());
            var reports = probe.getMethod("reports");
            assertTrue(reports.trySetAccessible());
            for (String response : (String[]) reports.invoke(null)) {
                var json = JsonParser.parseString(response).getAsJsonObject();
                if (expected == null) assertFalse(json.has("releaseVersion"), scenario);
                else assertEquals(expected, json.get("releaseVersion").getAsString(), scenario);
            }
        }
    }

    private static void writeFixtureJar(Path jar) throws Exception {
        Path classes = Path.of(ExportReport.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (var output = new JarOutputStream(Files.newOutputStream(jar));
                var outputClasses = Files.list(classes.resolve(CLASS_DIRECTORY))) {
            for (Path file : outputClasses.filter(f -> f.getFileName().toString().endsWith(".class")).toList()) {
                output.putNextEntry(new JarEntry(CLASS_DIRECTORY + file.getFileName()));
                Files.copy(file, output);
                output.closeEntry();
            }
            for (Class<?> fixture : List.of(ReleaseVersionTest.class, Probe.class)) {
                String name = fixture.getName().replace('.', '/') + ".class";
                output.putNextEntry(new JarEntry(name));
                try (var bytes = fixture.getResourceAsStream("/" + name)) {
                    assertNotNull(bytes);
                    bytes.transferTo(output);
                }
                output.closeEntry();
            }
        }
    }

    public static final class Probe {
        public static String[] reports() throws IOException {
            var elf = ExportReport.terminal(ExportReport.Status.FATAL, new IOException("test"));
            var target = new ExportModel.Target("x86_64", 8, true, "x86", OptionalLong.of(0), "fixture");
            byte[] guid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
            var identity = new PeImage.Identity(PeImage.IdentitySource.RSDS, guid, 1, 0, new byte[0]);
            var context = new PeWriterContext(0x8664, 0, identity, List.of(), "m", "m.obj", List.of());
            var artifacts = new ExportReport.Artifacts("m.exe", "0".repeat(64), "m.pdb", "1".repeat(64),
                "m.pdb.c", "2".repeat(64));
            var result = new PdbBackend.Result(target, identity.source().name(),
                new ExportInventory(1, 0, 0, 0, 0, List.of()), 1, PdbLocationInventory.EMPTY);
            var pe = PdbExportReport.completed(result, context, artifacts);
            return new String[]{elf.toJson(), pe.checkedJson(() -> false)};
        }
    }
}
