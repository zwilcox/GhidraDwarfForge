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

    static PosixPublicationAccess read(Path path, BasicFileAttributes attributes) throws IOException {
        if (!(attributes instanceof PosixFileAttributes posix) || !attributes.isRegularFile()) return null;
        String acl = null;
        if (System.getProperty("os.name").equals("Linux") && path.getFileSystem() == FileSystems.getDefault()) {
            // Round-trip before addressing the file through libc's native filename encoding.
            String name = path.toString();
            if (!path.equals(Path.of(name))) throw new IOException("unrepresentable publication access path: " + path);
            acl = readAcl(name);
        }
        return new PosixPublicationAccess(Set.copyOf(posix.permissions()), posix.owner(), posix.group(), acl);
    }

    PosixPublicationAccess ownerOnly() {
        return new PosixPublicationAccess(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
            owner, group, null);
    }

    private static String readAcl(String name) throws IOException {
        long length = Linux.C.lgetxattr(name, ACCESS_ACL, null, new NativeLong(0)).longValue();
        if (length < 0) {
            int error = Native.getLastError();
            if (error == 61 || error == 95) return null; // Linux ENODATA or EOPNOTSUPP.
            throw new IOException("cannot read publication access ACL on " + name + " (errno " + error + ")");
        }
        if (length == 0 || length > 65536) throw new IOException("invalid publication access ACL size on " + name);
        byte[] value = new byte[(int) length];
        if (Linux.C.lgetxattr(name, ACCESS_ACL, value, new NativeLong(length)).longValue() != length) {
            throw new IOException("publication access ACL changed while reading " + name);
        }
        return HexFormat.of().formatHex(value);
    }

    void apply(Path stage) throws IOException {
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
