package ghidradwarfforge.supervisor;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Entry point for the standalone validator process owner. */
public final class ValidatorSupervisorMain {
    private static final Set<StandardOpenOption> NEW_FILE = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    private static final long CHILD_EXIT_GRACE_NANOS = TimeUnit.SECONDS.toNanos(1);

    private ValidatorSupervisorMain() { }

    public static void main(String[] args) {
        int code;
        try {
            code = run(args);
        }
        catch (IllegalArgumentException invalid) {
            System.err.println("invalid validator supervisor arguments: " + invalid.getMessage());
            code = 64;
        }
        catch (IOException | LinkageError failure) {
            System.err.println("validator supervision failed: " + failure.getMessage());
            code = 70;
        }
        System.exit(code);
    }

    private static int run(String[] launchArguments) throws IOException {
        String[] args = WindowsJavaArguments.restore(launchArguments, System.getenv());
        boolean windows = System.getProperty("os.name").startsWith("Windows");
        if (!windows && !System.getProperty("os.name").equals("Linux")) throw new IOException("unsupported supervisor host");
        if (Arrays.equals(args, new String[]{"--version"})) {
            System.out.println("forge-validator-supervisor 1 " + (windows ? "windows-job" : "linux-subreaper"));
            return 0;
        }
        if (args.length < 7 || !"--".equals(args[5]) || !Path.of(args[6]).isAbsolute()) {
            throw new IllegalArgumentException("expected timeout-ms byte-cap status stdout stderr -- /absolute/tool [args...]");
        }
        long timeout = bound(args[0], 3_600_000);
        long cap = bound(args[1], 256 * 1024 * 1024);
        if (windows) WindowsValidatorProcess.requireControlPipe();
        else LinuxValidatorProcess.prepare();
        var stopping = new AtomicBoolean();
        var finished = new CountDownLatch(1);
        // On TERM/INT the JVM waits for this hook. Let the owner signal and
        // reap its children and flush the status before the VM terminates.
        Thread hook = new Thread(() -> {
            stopping.set(true);
            try { finished.await(); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        }, "validator-supervisor-shutdown");
        Runtime.getRuntime().addShutdownHook(hook);
        try (var status = newFile(args[2], windows); var out = newFile(args[3], windows); var err = newFile(args[4], windows)) {
            if (stopping.get()) return 20;
            var launch = CheckerArchiveLauncher.childCommand(List.of(args).subList(6, args.length));
            try (ValidatorProcess process = windows ? WindowsValidatorProcess.start(launch.command(), launch.directory()) :
                    LinuxValidatorProcess.start(launch.command(), launch.directory())) {
                return supervise(process, status, new Capture(out, cap), new Capture(err, cap), timeout, stopping);
            }
        }
        finally {
            finished.countDown();
        }
    }

    private static int supervise(ValidatorProcess process, FileChannel status, Capture out, Capture err,
            long timeoutMillis, AtomicBoolean stopping) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        long childExitDeadline = deadline;
        boolean observedRootExit = false;
        String reason = null;
        boolean complete;
        byte[] buffer = new byte[65536];
        for (;;) {
            boolean gone = process.reap();
            out.accept(buffer, process.read(true, buffer));
            err.accept(buffer, process.read(false, buffer));
            long now = System.nanoTime();
            if (reason == null) {
                if (process.rootExited() && !observedRootExit) {
                    observedRootExit = true;
                    // Finishing children and Windows job accounting may briefly outlive the root.
                    if (deadline - now > CHILD_EXIT_GRACE_NANOS) childExitDeadline = now + CHILD_EXIT_GRACE_NANOS;
                }
                if (out.exceeded() || err.exceeded()) reason = "output_limit";
                else if (stopping.get()) reason = "cancelled";
                else if (observedRootExit && !gone && now - childExitDeadline >= 0) reason = "descendants";
                else if (now - deadline >= 0) reason = "timeout";
                if (reason != null) deadline = now + TimeUnit.SECONDS.toNanos(5);
            }
            complete = gone && process.rootExited() && out.eof && err.eof;
            if (complete || (reason != null && now - deadline >= 0)) break;
            if (reason != null && !gone) process.terminate();
            if (process.waitForEvents(reason == null)) stopping.set(true);
        }
        out.file.force(true);
        err.file.force(true);
        if (reason == null) reason = process.exitCode() == 0 && complete ? "completed" : "tool_error";
        String record = "{\"schemaVersion\":1,\"reason\":\"" + reason + "\",\"exitCode\":" + process.exitCode()
            + ",\"exitSignal\":" + process.exitSignal() + ",\"cleanupComplete\":" + complete
            + ",\"stdoutObserved\":" + out.observed + ",\"stdoutRetained\":" + out.retained
            + ",\"stderrObserved\":" + err.observed + ",\"stderrRetained\":" + err.retained + "}\n";
        write(status, ByteBuffer.wrap(record.getBytes(StandardCharsets.US_ASCII)));
        status.force(true);
        return complete && reason.equals("completed") ? 0 : 20;
    }

    static final class Capture {
        final FileChannel file;
        final long cap;
        long observed;
        long retained;
        boolean eof;

        Capture(FileChannel file, long cap) {
            this.file = file;
            this.cap = cap;
        }

        void accept(byte[] bytes, int count) throws IOException {
            if (count < 0) {
                eof = true;
                return;
            }
            observed += count;
            int keep = (int)Math.min(count, cap - retained);
            if (keep > 0) write(file, ByteBuffer.wrap(bytes, 0, keep));
            retained += keep;
        }

        boolean exceeded() { return observed > cap; }
    }

    private static long bound(String value, long max) {
        if (value.isEmpty() || !value.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new IllegalArgumentException("invalid positive decimal integer");
        }
        long number = Long.parseLong(value);
        if (number < 1 || number > max) throw new IllegalArgumentException("number outside bounds");
        return number;
    }

    private static FileChannel newFile(String path, boolean windows) throws IOException {
        if (windows) {
            return FileChannel.open(Path.of(path), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
                com.sun.nio.file.ExtendedOpenOption.NOSHARE_READ, com.sun.nio.file.ExtendedOpenOption.NOSHARE_WRITE,
                com.sun.nio.file.ExtendedOpenOption.NOSHARE_DELETE);
        }
        return FileChannel.open(Path.of(path), NEW_FILE,
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    }

    private static void write(FileChannel channel, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) channel.write(buffer);
    }
}
