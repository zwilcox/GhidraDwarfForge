package ghidradwarfforge.output;

import com.sun.jna.Native;
import com.sun.jna.Platform;
import java.io.IOException;
import java.nio.ByteOrder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.Set;

/** Linux open(2) flags and the file operations validated on each host. */
enum LinuxFileAbi {
    X86_64("x64", 0x10000, 0x20000),
    AARCH64("aarch64", 0x4000, 0x8000);

    final String contractName;
    final int directory;
    final int noFollow;

    LinuxFileAbi(String contractName, int directory, int noFollow) {
        this.contractName = contractName;
        this.directory = directory;
        this.noFollow = noFollow;
    }

    Set<LinuxAttachmentMount.FileSystem> buildIdFileSystems() {
        return this == AARCH64 ? Set.of(LinuxAttachmentMount.FileSystem.EXT4) :
            EnumSet.allOf(LinuxAttachmentMount.FileSystem.class);
    }

    void requireExecutableAttachment() throws IOException {
        if (this != X86_64) throw new IOException("Linux executable attachment requires an x86-64 host");
    }

    static LinuxFileAbi current() throws IOException {
        if (Platform.isLinux() && Native.LONG_SIZE == 8 && Native.POINTER_SIZE == 8 &&
                ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN &&
                Charset.forName(System.getProperty("sun.jnu.encoding")).equals(StandardCharsets.UTF_8)) {
            if (Platform.isIntel()) return X86_64;
            if (Platform.ARCH.equals("aarch64")) return AARCH64;
        }
        throw new IOException("Linux file operations require x86-64 or AArch64 LP64 and UTF-8 paths");
    }
}
