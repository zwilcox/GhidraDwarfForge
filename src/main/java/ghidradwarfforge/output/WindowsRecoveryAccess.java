package ghidradwarfforge.output;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;
import com.sun.security.auth.module.NTSystem;
import java.io.Closeable;
import java.io.IOException;
import java.nio.file.Path;

/** Windows security descriptors and directory handles used by the publication journal. */
final class WindowsRecoveryAccess {
    private interface Security extends StdCallLibrary {
        Security API = Native.load("advapi32", Security.class);
        int ConvertStringSecurityDescriptorToSecurityDescriptorW(WString sddl, int revision,
            PointerByReference descriptor, Pointer size);
        int GetSecurityInfo(Pointer handle, int objectType, int fields, PointerByReference owner,
            Pointer group, PointerByReference dacl, Pointer sacl, PointerByReference descriptor);
        int ConvertSidToStringSidW(Pointer sid, PointerByReference result);
        int IsValidAcl(Pointer acl);
        int GetAce(Pointer acl, int index, PointerByReference ace);
    }

    private interface Kernel extends StdCallLibrary {
        Kernel API = Native.load("kernel32", Kernel.class);
        int CreateDirectoryW(WString path, Pointer attributes);
        Pointer CreateFileW(WString path, int access, int sharing, Pointer attributes,
            int creation, int flags, Pointer template);
        int GetFileInformationByHandleEx(Pointer file, int infoClass, Pointer buffer, int bytes);
        int CloseHandle(Pointer handle);
        Pointer LocalFree(Pointer allocation);
    }

    private static final String SYSTEM = "S-1-5-18";
    private static final String ADMINISTRATORS = "S-1-5-32-544";
    private static final int WRITE_RIGHTS = 0x500d0156; // Generic, owner/DACL, delete and file/directory writes.

    private WindowsRecoveryAccess() { }

    private static String currentSid() throws IOException {
        String sid = new NTSystem().getUserSID();
        if (sid == null || !sid.matches("S-1-[0-9]+(-[0-9]+)+")) throw new IOException("Cannot identify the Windows account");
        return sid;
    }

    static Path createDirectory(Path result) throws IOException {
        WString nativePath = PublicationExchange.WindowsExchange.wide(result);
        String sid = currentSid();
        String sddl = "O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        var descriptor = new PointerByReference();
        if (Security.API.ConvertStringSecurityDescriptorToSecurityDescriptorW(new WString(sddl), 1, descriptor, null) == 0) {
            throw error("Create private recovery security descriptor", result);
        }
        try (var attributes = new Memory(3L * Native.POINTER_SIZE)) {
            // SECURITY_ATTRIBUTES: DWORD, aligned pointer, BOOL, trailing padding.
            attributes.clear();
            attributes.setInt(0, (int) attributes.size());
            attributes.setPointer(Native.POINTER_SIZE, descriptor.getValue());
            if (Kernel.API.CreateDirectoryW(nativePath, attributes) == 0) {
                throw error("Create private recovery directory", result);
            }
            return result;
        }
        finally { Kernel.API.LocalFree(descriptor.getValue()); }
    }

    static Closeable pinDirectory(Path path) throws IOException {
        return open(path, true, 0x81); // LIST_DIRECTORY | READ_ATTRIBUTES
    }

    private record Held(Pointer handle) implements Closeable {
        @Override
        public void close() { Kernel.API.CloseHandle(handle); }
    }

    private static Held open(Path path, boolean directory, int access) throws IOException {
        // Share read/write, deny deletion, and open the reparse point itself.
        Pointer handle = Kernel.API.CreateFileW(PublicationExchange.WindowsExchange.wide(path), access, 3, null,
            3, 0x02200000, null); // OPEN_EXISTING, OPEN_REPARSE_POINT | BACKUP_SEMANTICS
        if (handle == null || Pointer.nativeValue(handle) == -1) throw error("Open recovery path", path);
        try (var tag = new Memory(8)) {
            if (Kernel.API.GetFileInformationByHandleEx(handle, 9, tag, 8) == 0) throw error("Identify recovery path", path);
            if ((tag.getInt(0) & (0x400 | 0x10)) != (directory ? 0x10 : 0)) {
                throw new IOException("Expected a non-reparse " + (directory ? "directory: " : "file: ") + path);
            }
            return new Held(handle);
        }
        catch (IOException | RuntimeException | Error failure) {
            Kernel.API.CloseHandle(handle);
            throw failure;
        }
    }

    static void requireOwner(Path path, boolean directory) throws IOException {
        try (var ignored = holdOwner(path, directory)) { }
    }

    static Closeable holdOwner(Path path, boolean directory) throws IOException {
        // Win32 excludes attribute-only and security-only opens from share checks.
        // FILE_READ_DATA (FILE_LIST_DIRECTORY for directories) makes the no-delete share effective.
        Held held = open(path, directory, 0x20081); // READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_DATA
        try {
            checkOwner(held.handle(), path, directory);
            return held;
        }
        catch (IOException | RuntimeException | Error failure) {
            held.close();
            throw failure;
        }
    }

    private static void checkOwner(Pointer handle, Path path, boolean directory) throws IOException {
        var owner = new PointerByReference();
        var acl = new PointerByReference();
        var descriptor = new PointerByReference();
        int code = Security.API.GetSecurityInfo(handle, 1, 5,
            owner, null, acl, null, descriptor); // SE_FILE_OBJECT, OWNER | DACL
        if (code != 0) throw new IOException("Cannot read recovery access on " + path + " (Win32 " + code + ")");
        try {
            String user = currentSid();
            String principal = sidString(owner.getValue(), path);
            // An elevated token may assign Administrators as the owner of files it creates
            // inside the protected, explicitly user-owned generation directory.
            if (!principal.equals(user) && (directory || !principal.equals(ADMINISTRATORS))) {
                throw new IOException("Recovery record belongs to another OS account: " + path);
            }
            Pointer dacl = acl.getValue();
            if (dacl == null || Security.API.IsValidAcl(dacl) == 0) throw new IOException("Unprotected recovery ACL: " + path);
            int count = Short.toUnsignedInt(dacl.getShort(4)); // ACL.AceCount
            var entry = new PointerByReference();
            for (int i = 0; i < count; i++) {
                if (Security.API.GetAce(dacl, i, entry) == 0) throw error("Inspect recovery ACL", path);
                Pointer ace = entry.getValue();
                int type = Byte.toUnsignedInt(ace.getByte(0));
                if (type == 1) continue; // ACCESS_DENIED_ACE grants no rights.
                if (type != 0) throw new IOException("Unsupported recovery ACL entry on " + path);
                if ((ace.getInt(4) & WRITE_RIGHTS) == 0) continue;
                String trustee = sidString(ace.share(8), path);
                if (trustee.equals(user) || trustee.equals(SYSTEM) || trustee.equals(ADMINISTRATORS)) continue;
                if ((ace.getByte(1) & 8) != 0 && trustee.equals("S-1-3-0")) continue; // inherit-only CREATOR OWNER
                throw new IOException("Recovery record permits writes by another OS account: " + path);
            }
        }
        finally { Kernel.API.LocalFree(descriptor.getValue()); }
    }

    private static String sidString(Pointer sid, Path path) throws IOException {
        var result = new PointerByReference();
        if (sid == null || Security.API.ConvertSidToStringSidW(sid, result) == 0) throw error("Identify recovery trustee", path);
        try { return result.getValue().getWideString(0); }
        finally { Kernel.API.LocalFree(result.getValue()); }
    }

    private static IOException error(String operation, Path path) {
        return new IOException(operation + " failed for " + path + " (Win32 " + Native.getLastError() + ")");
    }
}
