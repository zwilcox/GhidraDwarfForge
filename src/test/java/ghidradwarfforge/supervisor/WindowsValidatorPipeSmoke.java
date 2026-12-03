package ghidradwarfforge.supervisor;

import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Exercise the real Windows pipe and capture paths, including EOF between peek and read. */
public final class WindowsValidatorPipeSmoke {
    public static void main(String[] args) throws Exception {
        String python = Path.of(args[0]).toRealPath().toString();
        byte[] buffer = new byte[65536];
        try (var writer = WindowsValidatorProcess.start(List.of(python, "-c",
                """
                import ctypes, msvcrt
                from ctypes import wintypes
                write = ctypes.WinDLL('kernel32', use_last_error=True).WriteFile
                write.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                  ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
                payload = ctypes.create_string_buffer(b'q' * 65536)
                write(msvcrt.get_osfhandle(1), payload, 65536, ctypes.byref(wintypes.DWORD()), None)
                """), null)) {
            int pending = awaitOutput(writer);
            writer.terminate();
            long deadline = deadline();
            while (!writer.reap()) waitBounded(deadline);
            require(writer.readAfterPeek(true, buffer, pending) == -1 && writer.read(true, buffer) == -1,
                "terminated pending write did not become EOF");
        }

        try {
            WindowsValidatorProcess.readPipe(WindowsValidatorProcess.Kernel.K, Pointer.createConstant(-1), buffer, 1,
                new IntByReference());
            throw new AssertionError("invalid reader accepted");
        }
        catch (IOException error) { require(error.getMessage().contains("Windows error 6"), "wrong invalid reader error"); }

        Path dir = Files.createDirectory(Path.of(args[1]));
        for (int cap : List.of(64, 256)) {
            Path path = dir.resolve("capture-" + cap);
            try (var file = FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                    var writer = WindowsValidatorProcess.start(List.of(python, "-c", "import os; os.write(1, b'q' * 128)"), null)) {
                var capture = new ValidatorSupervisorMain.Capture(file, cap);
                long deadline = deadline();
                while (!capture.eof) {
                    int n = writer.read(true, buffer);
                    capture.accept(buffer, n);
                    if (n == 0) waitBounded(deadline);
                }
                while (!writer.reap()) waitBounded(deadline);
                require(writer.exitCode() == 0 && capture.observed == 128 && capture.retained == Math.min(128, cap)
                    && capture.exceeded() == (cap < 128), "byte counters or exit status changed");
            }
            byte[] expected = new byte[Math.min(cap, 128)];
            Arrays.fill(expected, (byte)'q');
            require(Arrays.equals(Files.readAllBytes(path), expected), "retained bytes changed");
        }
        FileChannel closed = FileChannel.open(dir.resolve("closed-log"), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        closed.close();
        var capture = new ValidatorSupervisorMain.Capture(closed, 4096);
        try {
            capture.accept(buffer, 128);
            throw new AssertionError("closed log accepted");
        }
        catch (java.nio.channels.ClosedChannelException expected) {
            require(capture.observed == 128 && capture.retained == 0 && !capture.eof, "failed log counters changed");
        }
        System.out.println("windows-supervisor-pipe=PASS cases=5");
    }

    private static int awaitOutput(WindowsValidatorProcess writer) throws Exception {
        long deadline = deadline();
        int n;
        while ((n = writer.outputAvailable(true)) == 0) waitBounded(deadline);
        require(n > 0, "no pending write observed");
        return n;
    }

    private static long deadline() { return System.nanoTime() + TimeUnit.SECONDS.toNanos(5); }

    private static void waitBounded(long deadline) throws InterruptedException {
        require(System.nanoTime() - deadline < 0, "Windows pipe test timed out");
        Thread.sleep(5);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
