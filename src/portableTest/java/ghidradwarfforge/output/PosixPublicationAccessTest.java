package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

@EnabledOnOs(OS.LINUX)
class PosixPublicationAccessTest {
    @TempDir Path temp;

    @Test
    void newFilesGetTheAccessOfTheCallersMask() throws IOException {
        // The process has a mask of its own, as an export does under Ghidra's launcher. No mask shows its effect.
        var expected = Map.of("000", "rw-rw-rw-", "0002", "rw-rw-r--", "0022", "rw-r--r--", "027", "rw-r-----", "077", "rw-------");
        for (var row : expected.entrySet()) {
            var access = PosixPublicationAccess.creationDefaults(temp, row.getKey());
            assertEquals(row.getValue(), PosixFilePermissions.toString(access.mode()), row.getKey());
        }
        for (String invalid : List.of("", "22", "0o22", "00022", "088")) {
            assertThrows(IOException.class, () -> PosixPublicationAccess.creationDefaults(temp, invalid), invalid);
        }
        try (var files = Files.list(temp)) {
            assertEquals(List.of(), files.toList());
        }
    }

    @Test
    void theProcessMaskAppliesWithoutACaller() throws IOException {
        var ordinary = PosixPublicationAccess.read(Files.createFile(temp.resolve("ordinary")));
        assertEquals(ordinary, PosixPublicationAccess.creationDefaults(temp, null));
    }

    @Test
    void anInheritedAclAppliesInPlaceOfTheMask() throws Exception {
        assumeTrue(Files.isExecutable(Path.of("/usr/bin/setfacl")), "setfacl is not installed");
        var setfacl = new ProcessBuilder("/usr/bin/setfacl", "-dm", "u:65533:rw-", temp.toString()).redirectErrorStream(true).start();
        String output = new String(setfacl.getInputStream().readAllBytes());
        assumeTrue(setfacl.waitFor() == 0, output);
        var ordinary = PosixPublicationAccess.read(Files.createFile(temp.resolve("ordinary")));
        assertNotNull(ordinary.acl());
        assertEquals(ordinary, PosixPublicationAccess.creationDefaults(temp, "077"));
    }
}
