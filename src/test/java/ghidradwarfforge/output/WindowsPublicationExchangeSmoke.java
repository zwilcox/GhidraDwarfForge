package ghidradwarfforge.output;

import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import java.nio.file.FileSystemException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Check native call order and rollback-by-close when a Windows namespace transaction fails. */
final class WindowsPublicationExchangeSmoke {
    private static final Pointer HANDLE = Pointer.createConstant(41);
    private record Move(String source, String target) { }

    static void exercise(Path root) throws Exception {
        // Only path conversion is real here. Use a drive path even when the Windows test temp is a UNC share.
        if (java.io.File.separatorChar == '\\') root = Path.of("C:\\Forge test");
        // 6805: the remote share does not support transactions. 1 and 50: the volume does not support the request.
        for (int error : List.of(1, 5, 32, 33, 50, 6805)) {
            verify(root, null, 0, false, error);
            verify(root, Pointer.createConstant(-1L), 0, false, error);
            for (int failedMove = 1; failedMove <= 3; failedMove++) verify(root, HANDLE, failedMove, false, error);
            verify(root, HANDLE, 0, true, error);
            verify(root, HANDLE, 0, false, error);
        }
    }

    private static void verify(Path root, Pointer opened, int failedMove, boolean failCommit, int error) throws Exception {
        Path stage = root.resolve("symbols.stage").toAbsolutePath();
        Path target = root.resolve("image.dbg").toAbsolutePath();
        Path holding = stage.resolveSibling("symbols.stage.exchange");
        var nativeCalls = new Calls(opened, failedMove, failCommit, error);
        var exchange = new PublicationExchange.WindowsExchange(nativeCalls, nativeCalls);
        boolean created = HANDLE.equals(opened);
        boolean shouldCommit = created && failedMove == 0;
        try {
            exchange.exchange(stage, target);
            require(shouldCommit && !failCommit, "native failure reported as a successful exchange");
        }
        catch (FileSystemException failure) {
            String operation = !created ? "CreateTransaction" : failedMove != 0 ? "MoveFileTransactedW" : "CommitTransaction";
            Path source = switch (failedMove) { case 2 -> stage; case 3 -> holding; default -> target; };
            Path destination = switch (failedMove) { case 1 -> holding; case 2 -> target; default -> stage; };
            require(!shouldCommit || failCommit, "unexpected failure on successful transaction");
            require(failure.getFile().equals(source.toString()) && failure.getOtherFile().equals(destination.toString()) &&
                failure.getReason().contains(operation) && failure.getReason().contains("Win32 error " + error + ")"),
                "wrong failed operation or pathname: " + failure);
            // Moving to another volume does not help if a program holds the file or access is denied.
            String advice = switch (error) {
                case 5 -> "Windows denied access.";
                case 32, 33 -> "Another program is using the file.";
                default -> PublicationExchange.WindowsExchange.VOLUME_HINT;
            };
            require(failure.getReason().contains(advice) && failure.getReason().contains("NTFS") == (error != 5 && error != 32 && error != 33),
                "exchange failure gave the wrong advice: " + failure);
        }
        String prefix = "\\\\?\\";
        var expected = List.of(new Move(prefix + target, prefix + holding), new Move(prefix + stage, prefix + target),
            new Move(prefix + holding, prefix + stage));
        int moveCount = !created ? 0 : failedMove == 0 ? 3 : failedMove;
        require(nativeCalls.moves.equals(expected.subList(0, moveCount)), "incorrect native move sequence");
        require(nativeCalls.opens == 1 && nativeCalls.commits == (shouldCommit ? 1 : 0) &&
            nativeCalls.closes == (created ? 1 : 0), "invalid transaction lifetime");
    }

    private static final class Calls implements PublicationExchange.WindowsExchange.Transactions,
            PublicationExchange.WindowsExchange.Kernel {
        final List<Move> moves = new ArrayList<>();
        final Pointer opened;
        final int failedMove;
        final boolean failCommit;
        final int error;
        int opens, commits, closes;

        Calls(Pointer opened, int failedMove, boolean failCommit, int error) {
            this.opened = opened;
            this.failedMove = failedMove;
            this.failCommit = failCommit;
            this.error = error;
        }

        @Override
        public Pointer CreateTransaction(Pointer security, Pointer id, int options, int isolation,
                int flags, int timeout, WString description) {
            require(security == null && id == null && options == 0 && isolation == 0 && flags == 0 &&
                timeout == 0 && description == null, "unexpected CreateTransaction arguments");
            opens++;
            Native.setLastError(error);
            return opened;
        }

        @Override
        public int MoveFileTransactedW(WString from, WString to, Pointer callback, Pointer data,
                int flags, Pointer transaction) {
            require(HANDLE.equals(transaction) && closes == 0 && commits == 0 && callback == null &&
                data == null && flags == 0, "move escaped the open transaction");
            moves.add(new Move(from.toString(), to.toString()));
            Native.setLastError(error);
            return moves.size() == failedMove ? 0 : 1;
        }

        @Override
        public int CommitTransaction(Pointer transaction) {
            require(HANDLE.equals(transaction) && closes == 0 && moves.size() == 3, "premature commit");
            commits++;
            Native.setLastError(error);
            return failCommit ? 0 : 1;
        }

        @Override
        public int CloseHandle(Pointer transaction) {
            require(HANDLE.equals(transaction), "closed an invalid transaction handle");
            closes++;
            return 1;
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
