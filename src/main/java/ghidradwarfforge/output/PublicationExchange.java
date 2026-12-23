package ghidradwarfforge.output;

import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.win32.StdCallLibrary;
import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.util.function.Supplier;

/** Swap two existing leaf names without exposing an empty public name or discarding its occupant. */
interface PublicationExchange {
    void exchange(Path privateName, Path publicName) throws IOException;

    static void requireSupportedHost(String host) throws IOException {
        if (!host.equals("Linux") && !host.startsWith("Windows")) {
            throw new IOException("GhidraDwarfForge export requires a Linux or Windows host (found " + host + ")");
        }
    }

    static PublicationExchange open() throws IOException {
        return open(System.getProperty("os.name"), WindowsExchange::new);
    }

    static PublicationExchange open(String host, Supplier<PublicationExchange> windowsExchange) throws IOException {
        requireSupportedHost(host);
        if (host.equals("Linux")) return LinuxAtomicRename.forOutputExchange()::exchange;
        try { return windowsExchange.get(); }
        catch (RuntimeException | LinkageError unavailable) {
            throw new IOException("Windows transactional rename is unavailable", unavailable);
        }
    }

    final class WindowsExchange implements PublicationExchange {
        interface Transactions extends StdCallLibrary {
            Pointer CreateTransaction(Pointer security, Pointer id, int options, int isolation,
                int isolationFlags, int timeout, WString description);
            int CommitTransaction(Pointer transaction);
        }

        interface Kernel extends StdCallLibrary {
            int MoveFileTransactedW(WString source, WString target, Pointer callback, Pointer data,
                int flags, Pointer transaction);
            int CloseHandle(Pointer handle);
        }

        private final Transactions transactions;
        private final Kernel kernel;

        WindowsExchange() {
            this(Native.load("KtmW32", Transactions.class), Native.load("kernel32", Kernel.class));
        }

        WindowsExchange(Transactions transactions, Kernel kernel) {
            this.transactions = transactions;
            this.kernel = kernel;
        }

        @Override
        public void exchange(Path privateName, Path publicName) throws IOException {
            // A single namespace transaction also exchanges a symlink itself without opening
            // its referent. The third name lives in the writer's private directory.
            Path holding = privateName.resolveSibling(privateName.getFileName() + ".exchange");
            Pointer transaction = transactions.CreateTransaction(null, null, 0, 0, 0, 0, null);
            if (transaction == null || Pointer.nativeValue(transaction) == -1) {
                throw failure("CreateTransaction", publicName, privateName);
            }
            try {
                move(publicName, holding, transaction);
                move(privateName, publicName, transaction);
                move(holding, privateName, transaction);
                if (transactions.CommitTransaction(transaction) == 0) {
                    throw failure("CommitTransaction", publicName, privateName);
                }
            }
            finally {
                // Closing the last handle rolls back an uncommitted transaction, including on process exit.
                kernel.CloseHandle(transaction);
            }
        }

        static WString wide(Path file) throws IOException {
            if (file.getFileSystem() != FileSystems.getDefault()) {
                throw new IOException("Windows export publication requires native paths and hard links " +
                    "on the output filesystem: " + file);
            }
            String path = file.toAbsolutePath().toString();
            if (path.startsWith("\\\\?\\")) return new WString(path);
            return new WString(path.startsWith("\\\\") ? "\\\\?\\UNC\\" + path.substring(2) : "\\\\?\\" + path);
        }

        private void move(Path source, Path target, Pointer transaction) throws IOException {
            if (kernel.MoveFileTransactedW(wide(source), wide(target), null, null, 0, transaction) == 0) {
                throw failure("MoveFileTransactedW", source, target);
            }
        }

        static final String VOLUME_HINT = "Replacing an existing output on Windows needs a local NTFS volume. " +
            "On ReFS, a Dev Drive or a network share, choose unused output names or an NTFS folder.";

        private static FileSystemException failure(String operation, Path source, Path target) {
            int code = Native.getLastError();
            return new FileSystemException(source.toString(), target.toString(),
                operation + " failed during atomic output exchange (Win32 error " + code + "). " + hint(code));
        }

        // Windows has no single error for a volume without transactions, so other codes keep the volume hint.
        private static String hint(int code) {
            return switch (code) {
                case 5 -> "Windows denied access. Check the permissions of the file and its folder, " +
                    "and close any program that uses the file.";
                case 32, 33 -> "Another program is using the file. Close it there, or choose unused output names.";
                default -> VOLUME_HINT;
            };
        }
    }
}
