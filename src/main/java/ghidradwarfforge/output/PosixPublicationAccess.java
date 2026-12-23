package ghidradwarfforge.output;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.NativeLong;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;

/** Access to grant when a completed, private stage takes the place of a published file. */
record PosixPublicationAccess(Set<PosixFilePermission> mode, UserPrincipal owner, GroupPrincipal group, String acl) {
    private static final String ACCESS_ACL = "system.posix_acl_access";

    private interface Linux extends Library {
        Linux C = Native.load("c", Linux.class, Map.of(Library.OPTION_STRING_ENCODING, System.getProperty("sun.jnu.encoding")));
        int geteuid();
        NativeLong lgetxattr(String path, String name, byte[] value, NativeLong bytes);
        int lsetxattr(String path, String name, byte[] value, NativeLong bytes, int flags);
        int lremovexattr(String path, String name);
    }

    static void requireRecoveryOwner(Path path) throws IOException {
        var access = Files.readAttributes(path, "unix:uid,mode", LinkOption.NOFOLLOW_LINKS);
        if ((int) access.get("uid") != Linux.C.geteuid()) {
            throw new IOException("Recovery record belongs to another OS account: " + path);
        }
        // For an extended POSIX access ACL the group mode bits represent its effective mask.
        if (((int) access.get("mode") & 0022) != 0) {
            throw new IOException("Recovery record permits writes by another OS account: " + path);
        }
    }

    static PosixPublicationAccess read(Path path) throws IOException {
        var view = Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        return view == null ? null : read(path, view.readAttributes());
    }

    static PosixPublicationAccess read(Path path, BasicFileAttributes attributes) throws IOException {
        if (!(attributes instanceof PosixFileAttributes posix) || !attributes.isRegularFile()) return null;
        String acl = readAcl(path, ACCESS_ACL);
        return new PosixPublicationAccess(Set.copyOf(posix.permissions()), posix.owner(), posix.group(), acl);
    }

    static PosixPublicationAccess creationDefaults(Path privateDirectory) throws IOException {
        return creationDefaults(privateDirectory, System.getenv("FORGE_EXPORT_UMASK"));
    }

    static PosixPublicationAccess creationDefaults(Path privateDirectory, String callerMask) throws IOException {
        Path probe = privateDirectory.resolve("creation-mode");
        char[] mode = "rw-rw-rw-".toCharArray();
        boolean masked = false;
        if (callerMask != null) {
            if (!callerMask.matches("0?[0-7]{3}")) throw new IOException("Invalid headless export umask");
            // Linux applies the inherited default ACL in place of the umask. Preserve the
            // access an ordinary data file created by the caller in this directory would get.
            masked = readAcl(privateDirectory, "system.posix_acl_default") == null;
            if (masked) {
                int mask = Integer.parseInt(callerMask, 8);
                for (int i = 0; i < mode.length; i++) {
                    if ((mask & (0400 >> i)) != 0) mode[i] = '-';
                }
            }
        }
        var permissions = PosixFilePermissions.fromString(new String(mode));
        Files.createFile(probe, PosixFilePermissions.asFileAttribute(permissions));
        try {
            if (masked) {
                // Ghidra's launcher has replaced the caller's umask with its own, which also applied to the probe.
                try { Files.setPosixFilePermissions(probe, permissions); }
                catch (IOException fixed) { /* This filesystem decides the access of its files itself. */ }
            }
            return read(probe);
        }
        finally {
            Files.delete(probe);
        }
    }

    PosixPublicationAccess ownerOnly() {
        return new PosixPublicationAccess(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
            owner, group, null);
    }

    private static String readAcl(Path path, String attribute) throws IOException {
        if (!System.getProperty("os.name").equals("Linux") || path.getFileSystem() != FileSystems.getDefault()) return null;
        String name = path.toString();
        if (!path.equals(Path.of(name))) throw new IOException("unrepresentable publication access path: " + path);
        long length = Linux.C.lgetxattr(name, attribute, null, new NativeLong(0)).longValue();
        if (length < 0) {
            int error = Native.getLastError();
            if (error == 61 || error == 95) return null; // Linux ENODATA or EOPNOTSUPP.
            throw new IOException("cannot read publication access ACL on " + name + " (errno " + error + ")");
        }
        if (length == 0 || length > 65536) throw new IOException("invalid publication access ACL size on " + name);
        byte[] value = new byte[(int) length];
        if (Linux.C.lgetxattr(name, attribute, value, new NativeLong(length)).longValue() != length) {
            throw new IOException("publication access ACL changed while reading " + name);
        }
        return HexFormat.of().formatHex(value);
    }

    void apply(Path stage, Path target) throws IOException {
        try {
            applyToStage(stage);
        }
        catch (IOException cause) {
            throw new IOException("Cannot preserve access for " + target + " (owner " + owner.getName() +
                ", group " + group.getName() + "). Choose a fresh output directory. " + cause.getMessage(), cause);
        }
    }

    private void applyToStage(Path stage) throws IOException {
        var view = Files.getFileAttributeView(stage, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        var current = read(stage, view.readAttributes());
        if (current == null) throw new IOException("missing regular publication stage: " + stage);
        if (!group.equals(current.group())) view.setGroup(group);
        // Set ordinary permission bits explicitly even when a writer left special mode bits on its stage.
        view.setPermissions(mode);
        if (!Objects.equals(acl, current.acl())) {
            int result;
            if (acl == null) result = Linux.C.lremovexattr(stage.toString(), ACCESS_ACL);
            else {
                byte[] value = HexFormat.of().parseHex(acl);
                result = Linux.C.lsetxattr(stage.toString(), ACCESS_ACL, value, new NativeLong(value.length), 0);
            }
            if (result < 0) {
                int error = Native.getLastError();
                if (acl != null || error != 61) throw new IOException("cannot set publication access ACL on " + stage + " (errno " + error + ")");
            }
        }
        if (!owner.equals(current.owner())) view.setOwner(owner);
        if (!equals(read(stage, view.readAttributes()))) throw new IOException("publication stage access differs: " + stage);
    }

    void record(Properties inventory, String prefix) {
        inventory.setProperty(prefix + ".permissions", PosixFilePermissions.toString(mode));
        inventory.setProperty(prefix + ".owner", owner.getName());
        inventory.setProperty(prefix + ".group", group.getName());
        if (acl != null) inventory.setProperty(prefix + ".accessAcl", acl);
    }
}
