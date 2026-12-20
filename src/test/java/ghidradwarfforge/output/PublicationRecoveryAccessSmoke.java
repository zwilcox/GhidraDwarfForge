package ghidradwarfforge.output;

import com.sun.jna.platform.win32.Advapi32Util;
import java.io.Closeable;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

final class PublicationRecoveryAccessSmoke {
    private PublicationRecoveryAccessSmoke() { }

    static void directoryHandle(Path root) throws Exception {
        Path journal = PublicationJournal.createDirectory(root);
        Path renamed = root.resolve("renamed-private-directory");
        Files.writeString(journal.resolve("record"), "record from initial directory");
        try (var scope = new RecoveryDirectories()) {
            Path held = scope.pin(journal, journal);
            if (System.getProperty("os.name").startsWith("Windows")) {
                WindowsRecoveryAccess.requireOwner(held, true);
                refusesOccupiedWindowsDirectory(journal, held.resolve("record"));
                checkWindowsRecord(root, journal, held.resolve("record"));
                try {
                    Files.move(journal, renamed);
                    throw new AssertionError("Windows renamed the held recovery directory");
                }
                catch (java.nio.file.FileSystemException expected) {
                    if (!Files.exists(journal) || Files.exists(renamed)) throw expected;
                }
                scope.verifyNames();
            }
            else {
                Files.move(journal, renamed);
                Files.createDirectory(journal);
                Files.writeString(journal.resolve("record"), "record from replacement directory");
                try {
                    scope.verifyNames();
                    throw new AssertionError("missed a renamed recovery directory");
                }
                catch (IOException expected) {
                    if (!expected.getMessage().contains("moved")) throw expected;
                }
            }
            if (!Files.readString(held.resolve("record")).equals("record from initial directory")) {
                throw new AssertionError("reopening a directory name selected a different record");
            }
        }
        if (!Files.exists(renamed)) Files.move(journal, renamed);
    }

    static void refusesOccupiedWindowsDirectory(Path directory, Path record) throws IOException {
        String previous = Files.readString(record);
        try {
            WindowsRecoveryAccess.createDirectory(directory);
            throw new AssertionError("Windows accepted an occupied recovery directory");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("Create private recovery directory failed")) throw expected;
        }
        if (!Files.readString(record).equals(previous)) {
            throw new AssertionError("Windows changed the existing recovery record after refusing the directory");
        }
        WindowsRecoveryAccess.requireOwner(directory, true);
    }

    private static void checkWindowsRecord(Path root, Path directory, Path record) throws Exception {
        try (var held = WindowsRecoveryAccess.holdOwner(record, false)) {
            try {
                Files.move(record, directory.resolve("renamed-record"));
                throw new AssertionError("Windows renamed a file while its checked owner was held");
            }
            catch (java.nio.file.FileSystemException expected) {
                if (!Files.readString(record).equals("record from initial directory")) throw expected;
            }
        }
        try {
            WindowsRecoveryAccess.requireOwner(directory, false);
            throw new AssertionError("accepted a directory as a regular recovery record");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("Expected a non-reparse file")) throw expected;
        }
        Path missing = directory.resolve("absent-record");
        try {
            WindowsRecoveryAccess.requireOwner(missing, false);
            throw new AssertionError("opened a missing recovery record");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("Open recovery path") || Files.exists(missing)) throw expected;
        }
        // Junctions can be created on the hosted Windows runner without symbolic-link privileges.
        Path junction = root.resolve("recovery-access-junction");
        var mklink = new ProcessBuilder("cmd.exe", "/d", "/c", "mklink", "/J",
            junction.getFileName().toString(), directory.getFileName().toString())
            .directory(root.toFile()).redirectErrorStream(true).start();
        String output = new String(mklink.getInputStream().readAllBytes(), java.nio.charset.Charset.defaultCharset());
        if (mklink.waitFor() != 0) throw new AssertionError("Could not prepare directory junction: " + output);
        try {
            try {
                WindowsRecoveryAccess.requireOwner(junction, true);
                throw new AssertionError("accepted the target's ownership through a directory junction");
            }
            catch (IOException expected) {
                if (!expected.getMessage().contains("non-reparse directory")) throw expected;
            }
        }
        finally { Files.delete(junction); }
    }

    static void interrupted(Path inventory, List<Path> targets, Path original, Path claim, Path otherClaim) throws Exception {
        Path systemDirectory = inventory.getRoot();
        boolean windows = System.getProperty("os.name").startsWith("Windows");
        if (!Files.getOwner(systemDirectory).equals(Files.getOwner(inventory.getParent()))) {
            try {
                if (windows) WindowsRecoveryAccess.requireOwner(systemDirectory, true);
                else PosixPublicationAccess.requireRecoveryOwner(systemDirectory);
                throw new AssertionError("accepted a directory owned by a different OS account");
            }
            catch (IOException expected) {
                if (!expected.getMessage().contains("belongs to another OS account")) throw expected;
            }
        }
        for (Path path : List.of(inventory.getParent(), inventory, claim, inventory.resolveSibling(PublicationJournal.LEASE))) {
            try (var access = grantWrite(path, windows)) {
                for (boolean apply : List.of(false, true)) {
                    try {
                        PublicationRecovery.recover(inventory, targets, apply, false);
                        throw new AssertionError("accepted a shared writable recovery record: " + path);
                    }
                    catch (IOException expected) {
                        if (!expected.getMessage().contains("permits writes by another OS account")) throw expected;
                    }
                    if (!Files.readString(original).equals("keep input") ||
                            !Files.readString(targets.get(0)).equals("new sidecar") ||
                            !Files.readString(targets.get(1)).equals("old source") ||
                            !Files.exists(claim) || !Files.exists(otherClaim) || Files.exists(inventory.resolveSibling("recovered"))) {
                        throw new AssertionError("access refusal changed the interrupted generation");
                    }
                }
            }
        }
    }

    private static Closeable grantWrite(Path path, boolean windows) throws IOException {
        if (windows) {
            var view = Files.getFileAttributeView(path, AclFileAttributeView.class);
            var previous = view.getAcl();
            var acl = new ArrayList<>(previous);
            String everyone = Advapi32Util.getAccountBySid("S-1-1-0").fqn;
            var principal = path.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(everyone);
            acl.addFirst(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(principal)
                .setPermissions(AclEntryPermission.WRITE_DATA).build());
            view.setAcl(acl);
            return () -> view.setAcl(previous);
        }
        var previous = Files.getPosixFilePermissions(path);
        var mode = new HashSet<>(previous);
        mode.add(PosixFilePermission.GROUP_WRITE);
        Files.setPosixFilePermissions(path, mode);
        return () -> Files.setPosixFilePermissions(path, previous);
    }

    static void interruptedClaimRelease(Path inventory, List<Path> targets, Path claim) throws Exception {
        // Resume after the name was moved to the private slot but before its identity was checked.
        Path retained = inventory.resolveSibling("released-backup-0");
        Files.writeString(retained, "independent save");
        Files.writeString(claim, "later publication");
        try {
            PublicationRecovery.recover(inventory, targets, true, false);
            throw new AssertionError("recovery overwrote an occupied claim");
        }
        catch (IOException expected) {
            if (!Files.readString(retained).equals("independent save") ||
                    !Files.readString(claim).equals("later publication")) throw expected;
        }
        Files.delete(claim);
        try {
            PublicationRecovery.recover(inventory, targets, true, false);
            throw new AssertionError("recovery accepted another publication's retained entry");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("claim changed") || Files.exists(retained) ||
                    !Files.readString(claim).equals("independent save")) throw expected;
        }
    }
}
