package ghidradwarfforge.supervisor;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/** Pipe ownership and event handling for a single supervised Linux validator. */
final class LinuxValidatorProcess implements ValidatorProcess {
    interface Pipes extends Library {
        Pipes C = Native.load("c", Pipes.class);
        int pipe2(int[] descriptors, int flags);
        int fcntl(int fd, int operation, int flags);
        long read(int fd, byte[] bytes, long size);
        int poll(Memory pollfds, long count, int millis);
        int close(int fd);
    }

    private static final int O_CLOEXEC = 0x80000, O_NONBLOCK = 0x800;
    private static final int EINTR = 4, EAGAIN = 11;
    private static final short POLLIN = 1;
    private final Pipes pipes;
    private final int[] stdout = {-1, -1};
    private final int[] stderr = {-1, -1};
    // Linux struct pollfd contains an int fd, short events and short revents.
    private final Memory pollfds = new Memory(3 * 8);
    private LinuxValidatorChildren children;
    private boolean reaped;

    private LinuxValidatorProcess(Pipes pipes) {
        this.pipes = pipes;
    }

    static void prepare() throws IOException {
        LinuxValidatorChildren.prepare();
        int mode = (int)Files.getAttribute(Path.of("/proc/self/fd/0"), "unix:mode");
        if ((mode & 0170000) != 0010000) throw new IOException("supervisor requires a cancellation pipe");
    }

    static LinuxValidatorProcess start(List<String> command, String directory) throws IOException {
        return start(command, directory, Pipes.C);
    }

    static LinuxValidatorProcess start(List<String> command, String directory, Pipes pipes) throws IOException {
        var process = new LinuxValidatorProcess(pipes);
        try {
            process.openPipe(process.stdout);
            process.openPipe(process.stderr);
            process.children = LinuxValidatorChildren.spawn(command, directory, process.stdout[1], process.stderr[1]);
            process.closeDescriptor(process.stdout, 1);
            process.closeDescriptor(process.stderr, 1);
            return process;
        }
        catch (Throwable failure) {
            try { process.close(); }
            catch (IOException cleanup) { failure.addSuppressed(cleanup); }
            throw failure;
        }
    }

    private void openPipe(int[] pipe) throws IOException {
        if (pipes.pipe2(pipe, O_CLOEXEC) != 0) throw failure("pipe2");
        // Set nonblocking on the read end only. The tool writes ordinary blocking streams.
        int flags = pipes.fcntl(pipe[0], 3 /* F_GETFL */, 0);
        if (flags < 0 || pipes.fcntl(pipe[0], 4 /* F_SETFL */, flags | O_NONBLOCK) < 0) throw failure("fcntl");
    }

    /** Returns -1 on EOF, 0 while idle, or the number of captured bytes. */
    @Override public int read(boolean fromStdout, byte[] buffer) throws IOException {
        int[] pipe = fromStdout ? stdout : stderr;
        if (pipe[0] < 0) return -1;
        long count = pipes.read(pipe[0], buffer, buffer.length);
        if (count == 0) {
            closeDescriptor(pipe, 0);
            return -1;
        }
        if (count < 0) {
            int error = Native.getLastError();
            if (error == EAGAIN || error == EINTR) return 0;
            throw new IOException("read failed with errno " + error);
        }
        return Math.toIntExact(count);
    }

    @Override public boolean waitForEvents(boolean monitorControl) throws IOException {
        pollEntry(0, monitorControl ? 0 : -1);
        pollEntry(8, stdout[0]);
        pollEntry(16, stderr[0]);
        int result = pipes.poll(pollfds, 3, 10);
        if (result < 0 && Native.getLastError() != EINTR) throw failure("poll");
        return result > 0 && pollfds.getShort(6) != 0;
    }

    private void pollEntry(int offset, int fd) {
        pollfds.setInt(offset, fd);
        pollfds.setShort(offset + 4, POLLIN);
        pollfds.setShort(offset + 6, (short)0);
    }

    @Override public boolean reap() throws IOException {
        if (!reaped) reaped = children.reap();
        return reaped;
    }

    @Override public boolean rootExited() { return children.rootExited(); }
    @Override public long exitCode() { return children.exitCode(); }
    @Override public int exitSignal() { return children.exitSignal(); }
    @Override public void terminate() throws IOException { children.killChildren(); }

    @Override
    public void close() throws IOException {
        try {
            if (children != null && !reaped) {
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (!reap()) {
                    terminate();
                    if (System.nanoTime() - until >= 0) throw new IOException("validator cleanup deadline expired");
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
                }
            }
        }
        finally {
            closeDescriptor(stdout, 0);
            closeDescriptor(stdout, 1);
            closeDescriptor(stderr, 0);
            closeDescriptor(stderr, 1);
            pollfds.close();
        }
    }

    private void closeDescriptor(int[] pipe, int end) {
        if (pipe[end] >= 0) {
            pipes.close(pipe[end]);
            pipe[end] = -1;
        }
    }

    private static IOException failure(String name) {
        return new IOException(name + " failed with errno " + Native.getLastError());
    }
}
