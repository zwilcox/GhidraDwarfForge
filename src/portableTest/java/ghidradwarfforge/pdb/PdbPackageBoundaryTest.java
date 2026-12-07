package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/** The PDB writer depends only on the JDK and its own package. */
class PdbPackageBoundaryTest {
    private static final byte[] PROJECT = "ghidradwarfforge/".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OWN_PACKAGE = "ghidradwarfforge/pdb/".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] GHIDRA = "ghidra/".getBytes(StandardCharsets.US_ASCII);

    @Test
    void writerClassesReferenceNoOtherProjectOrGhidraPackage() throws IOException, URISyntaxException {
        Path location = Path.of(PdbWriter.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<String> checked = new ArrayList<>();
        if (Files.isDirectory(location)) {
            check(location.resolve("ghidradwarfforge/pdb"), checked);
        } else {
            try (FileSystem jar = FileSystems.newFileSystem(location, Map.of())) {
                check(jar.getPath("ghidradwarfforge/pdb"), checked);
            }
        }
        assertTrue(checked.contains("PdbWriter.class"), "no writer classes found at " + location);
    }

    private static void check(Path directory, List<String> checked) throws IOException {
        try (Stream<Path> classes = Files.list(directory)) {
            for (Path file : classes.filter(PdbPackageBoundaryTest::production).sorted().toList()) {
                byte[] bytes = Files.readAllBytes(file);
                String name = file.getFileName().toString();
                assertEquals(-1, indexOf(bytes, GHIDRA, 0), name + " refers to a Ghidra package");
                for (int at = indexOf(bytes, PROJECT, 0); at >= 0; at = indexOf(bytes, PROJECT, at + 1)) {
                    assertTrue(startsWith(bytes, at, OWN_PACKAGE), name + " refers to another project package");
                }
                checked.add(name);
            }
        }
        assertFalse(checked.isEmpty());
    }

    /** Skips the test sources' classes, for runs that put them beside the production classes. */
    private static boolean production(Path file) {
        String name = file.getFileName().toString();
        return name.endsWith(".class") && !name.matches("(.*Test|MsfReader)(\\$.*)?\\.class");
    }

    private static int indexOf(byte[] bytes, byte[] needle, int from) {
        for (int index = from; index <= bytes.length - needle.length; index++) {
            if (startsWith(bytes, index, needle)) {
                return index;
            }
        }
        return -1;
    }

    private static boolean startsWith(byte[] bytes, int at, byte[] prefix) {
        if (at + prefix.length > bytes.length) {
            return false;
        }
        for (int index = 0; index < prefix.length; index++) {
            if (bytes[at + index] != prefix[index]) {
                return false;
            }
        }
        return true;
    }
}
