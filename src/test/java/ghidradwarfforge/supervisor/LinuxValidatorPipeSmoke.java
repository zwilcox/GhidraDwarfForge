package ghidradwarfforge.supervisor;

import com.sun.jna.Memory;
import com.sun.jna.Native;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Real pipes and child processes with a single selected call refused at the libc boundary. */
final class LinuxValidatorPipeSmoke {
    private static final int EINTR = 4, EIO = 5, EBADF = 9, EAGAIN = 11, EMFILE = 24;
    private enum Fault { NONE, PIPE, GET_FLAGS, SET_FLAGS, READ, POLL }

    static void check() throws Exception {
        for (Fault fault : List.of(Fault.PIPE, Fault.GET_FLAGS, Fault.SET_FLAGS)) {
            for (int occurrence : List.of(1, 2)) {
                var pipes = new TestPipes();
                int errno = fault == Fault.PIPE ? EMFILE : EIO;
                pipes.fail(fault, occurrence, errno);
                expectFailure(fault == Fault.PIPE ? "pipe2" : "fcntl", errno, () -> {
                    try (var child = LinuxValidatorProcess.start(List.of("/bin/true"), null, pipes)) {
                        throw new AssertionError("launched with incomplete capture pipes");
                    }
                });
                pipes.verifyClosed();
            }
        }

        var pipes = new TestPipes();
        try (var child = LinuxValidatorProcess.start(List.of("/bin/sh", "-c",
                "printf out; printf err >&2; exit 23"), null, pipes)) {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!child.reap()) {
                require(System.nanoTime() < deadline, "child exit timed out");
                Thread.sleep(5);
            }
            require(child.rootExited() && child.exitCode() == 23 && child.exitSignal() == 0, "exit status");
            pipes.fail(Fault.POLL, 1, EINTR);
            require(!child.waitForEvents(false), "interrupted poll reported cancellation");
            pipes.fail(Fault.POLL, 1, EBADF);
            expectFailure("poll", EBADF, () -> child.waitForEvents(false));
            require(!child.waitForEvents(false), "output readiness reported cancellation");

            var buffer = new byte[8];
            for (int errno : List.of(EINTR, EAGAIN)) {
                pipes.fail(Fault.READ, 1, errno);
                require(child.read(true, buffer) == 0, "transient error closed the pipe");
            }
            pipes.fail(Fault.READ, 1, EIO);
            expectFailure("read", EIO, () -> child.read(false, buffer));
            for (boolean stdout : List.of(true, false)) {
                int count = child.read(stdout, buffer);
                String expected = stdout ? "out" : "err";
                require(count == 3 && expected.equals(new String(buffer, 0, count, StandardCharsets.US_ASCII)),
                    "lost captured bytes after a failed I/O call");
                require(child.read(stdout, buffer) == -1 && child.read(stdout, buffer) == -1, "unstable EOF");
            }
        }
        pipes.verifyClosed();
        System.out.println("linux-validator-pipe-failures=PASS");
    }

    private static final class TestPipes implements LinuxValidatorProcess.Pipes {
        private final Set<Integer> open = new HashSet<>();
        private Fault selected = Fault.NONE;
        private int remaining, errno;

        void fail(Fault selected, int occurrence, int errno) {
            require(this.selected == Fault.NONE, "previous fault never reached");
            this.selected = selected;
            this.remaining = occurrence;
            this.errno = errno;
        }

        private boolean refused(Fault call) {
            if (selected != call || --remaining != 0) return false;
            selected = Fault.NONE;
            Native.setLastError(errno);
            return true;
        }

        @Override public int pipe2(int[] descriptors, int flags) {
            if (refused(Fault.PIPE)) return -1;
            int result = C.pipe2(descriptors, flags);
            if (result == 0) {
                for (int fd : descriptors) require(open.add(fd), "reused an open pipe");
            }
            return result;
        }

        @Override public int fcntl(int fd, int operation, int flags) {
            if (refused(operation == 3 ? Fault.GET_FLAGS : Fault.SET_FLAGS)) return -1;
            return C.fcntl(fd, operation, flags);
        }

        @Override public long read(int fd, byte[] bytes, long size) {
            return refused(Fault.READ) ? -1 : C.read(fd, bytes, size);
        }

        @Override public int poll(Memory pollfds, long count, int millis) {
            return refused(Fault.POLL) ? -1 : C.poll(pollfds, count, millis);
        }

        @Override public int close(int fd) {
            require(open.remove(fd), "closed an unowned descriptor");
            int result = C.close(fd);
            require(result == 0, "kernel refused closing pipe " + fd);
            return result;
        }

        void verifyClosed() {
            require(open.isEmpty() && selected == Fault.NONE, "leaked descriptor or missed injected failure");
        }
    }

    @FunctionalInterface
    private interface Operation { void run() throws IOException; }

    private static void expectFailure(String operation, int errno, Operation call) throws IOException {
        try {
            call.run();
            throw new AssertionError("expected failure from " + operation);
        }
        catch (IOException failure) {
            require(failure.getMessage().equals(operation + " failed with errno " + errno),
                "unexpected diagnostic: " + failure);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
