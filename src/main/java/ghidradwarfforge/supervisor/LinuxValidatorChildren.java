package ghidradwarfforge.supervisor;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Platform;
import com.sun.jna.Pointer;
import com.sun.jna.StringArray;
import com.sun.jna.ptr.IntByReference;

import java.io.IOException;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;

/** Owns the children of a dedicated, single-validator Linux helper JVM.
 * No ProcessBuilder or other waitpid caller may reap its children. */
final class LinuxValidatorChildren {
    interface LibC extends Library {
        LibC C = Native.load("c", LibC.class);
        int setenv(String name, String value, int overwrite);
        int prctl(int option, long arg, long arg3, long arg4, long arg5);
        Pointer signal(int number, Pointer handler);
        int setrlimit(int resource, Pointer limits);
        int posix_spawn_file_actions_init(Pointer actions);
        int posix_spawn_file_actions_addchdir_np(Pointer actions, String path);
        int posix_spawn_file_actions_addopen(Pointer actions, int fd, String path, int flags, int mode);
        int posix_spawn_file_actions_adddup2(Pointer actions, int fd, int target);
        int posix_spawn_file_actions_addclosefrom_np(Pointer actions, int low);
        int posix_spawn_file_actions_destroy(Pointer actions);
        int posix_spawn(IntByReference pid, String path, Pointer actions, Pointer attrs,
            Pointer argv, Pointer envp);
        int waitpid(int pid, IntByReference status, int options);
        int kill(int pid, int signal);
    }

    private static final int EINTR = 4, ECHILD = 10, ESRCH = 3, SIGKILL = 9;
    private static final Path TASKS = Path.of("/proc/self/task");
    private final int root;
    private boolean rootExited;
    private int rootStatus;

    private LinuxValidatorChildren(int root) {
        this.root = root;
    }

    static void prepare() throws IOException {
        if (!Platform.isLinux() || !(Platform.isIntel() || Platform.ARCH.equals("aarch64")) ||
                Native.LONG_SIZE != 8 || Native.POINTER_SIZE != 8 ||
                ByteOrder.nativeOrder() != ByteOrder.LITTLE_ENDIAN) {
            throw new IOException("Linux validator supervision requires x86-64 or little-endian AArch64 LP64");
        }
        configureProcess(LibC.C);
        if (!Files.isReadable(Path.of("/proc/thread-self/children")) &&
                !(Files.isReadable(Path.of("/proc")) && Files.isReadable(Path.of("/proc/self/stat")))) {
            throw new IOException("validator supervision requires readable Linux process accounting in /proc");
        }
    }

    static void configureProcess(LibC libc) throws IOException {
        for (String name : List.of("LANG", "LANGUAGE")) {
            if (libc.setenv(name, "C", 1) != 0) throw lastError("setenv");
        }
        // Set the default SIGCHLD disposition so exited children retain their PID until waitpid.
        if (Pointer.nativeValue(libc.signal(17, null)) == -1) throw lastError("signal(SIGCHLD)");
        if (libc.prctl(36 /* PR_SET_CHILD_SUBREAPER */, 1, 0, 0, 0) != 0) throw lastError("prctl");
        try (var limits = new Memory(2L * Native.LONG_SIZE)) {
            limits.clear();
            if (libc.setrlimit(4 /* RLIMIT_CORE */, limits) != 0) throw lastError("setrlimit");
        }
    }

    static LinuxValidatorChildren spawn(List<String> command, String directory, int stdout, int stderr) throws IOException {
        // The packaged checker JVM decodes argv using the native locale, including
        // its own classpath. External validators retain their C diagnostic grammar.
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        String locale = Files.isSameFile(java, Path.of(command.getFirst())) ? "C.UTF-8" : "C";
        if (LibC.C.setenv("LC_ALL", locale, 1) != 0) throw lastError("setenv");
        // glibc posix_spawn_file_actions_t on both supported LP64 hosts.
        try (var actions = new Memory(2L * 4 + Native.POINTER_SIZE + 16L * 4);
                var argv = new StringArray(command.toArray(String[]::new), StandardCharsets.UTF_8.name())) {
            check(LibC.C.posix_spawn_file_actions_init(actions), "file_actions_init");
            try {
                if (directory != null) check(LibC.C.posix_spawn_file_actions_addchdir_np(actions, directory), "validator cwd");
                check(LibC.C.posix_spawn_file_actions_addopen(actions, 0, "/dev/null", 0, 0), "redirect stdin");
                check(LibC.C.posix_spawn_file_actions_adddup2(actions, stdout, 1), "redirect stdout");
                check(LibC.C.posix_spawn_file_actions_adddup2(actions, stderr, 2), "redirect stderr");
                check(LibC.C.posix_spawn_file_actions_addclosefrom_np(actions, 3), "close inherited descriptors");
                var pid = new IntByReference();
                var env = NativeLibrary.getInstance("c").getGlobalVariableAddress("environ").getPointer(0);
                check(LibC.C.posix_spawn(pid, command.getFirst(), actions, null, argv, env), "posix_spawn");
                return new LinuxValidatorChildren(pid.getValue());
            }
            finally {
                LibC.C.posix_spawn_file_actions_destroy(actions);
            }
        }
    }

    /** Reap every available child. True means the kernel confirmed ECHILD. */
    boolean reap() throws IOException {
        var status = new IntByReference();
        for (;;) {
            int pid = LibC.C.waitpid(-1, status, 1 /* WNOHANG */);
            if (pid == 0) return false;
            if (pid < 0) {
                int error = Native.getLastError();
                if (error == ECHILD) return true;
                if (error == EINTR) continue;
                throw new IOException("waitpid failed with errno " + error);
            }
            if (pid == root) {
                rootExited = true;
                rootStatus = status.getValue();
            }
        }
    }

    boolean rootExited() {
        return rootExited;
    }

    int exitSignal() {
        return rootExited ? rootStatus & 0x7f : 0;
    }

    int exitCode() {
        return rootExited && exitSignal() == 0 ? (rootStatus >>> 8) & 0xff : -1;
    }

    /** Only this thread signals and reaps. Each PID remains owned until the next reap. */
    void killChildren() throws IOException {
        killChildren(TASKS);
    }

    void killChildren(Path taskDirectory) throws IOException {
        // Linux attributes direct children to individual threads. The Java main
        // thread can own the validator while another thread adopts its orphans.
        ProcessHandle self = ProcessHandle.current();
        if (!Files.isReadable(taskDirectory.resolve(Long.toString(self.pid())).resolve("children"))) {
            // Some kernels omit the per-task children files. The JDK enumerates processes
            // by parent PID on Linux. Adopted orphans are now direct children of this JVM.
            try (var children = self.children()) {
                for (ProcessHandle child : children.toList()) signalChild(Math.toIntExact(child.pid()));
            }
            return;
        }
        try (var tasks = Files.newDirectoryStream(taskDirectory)) {
            for (Path task : tasks) {
                String children;
                try {
                    children = Files.readString(task.resolve("children")).strip();
                }
                catch (NoSuchFileException retiredThread) {
                    continue;
                }
                if (children.isEmpty()) continue;
                for (String child : children.split("\\s+")) {
                    signalChild(Integer.parseInt(child));
                }
            }
        }
    }

    private static void signalChild(int pid) throws IOException {
        if (pid <= 0) throw new IOException("invalid child PID");
        if (LibC.C.kill(pid, SIGKILL) < 0 && Native.getLastError() != ESRCH) throw lastError("kill");
    }

    private static void check(int error, String operation) throws IOException {
        if (error != 0) throw new IOException(operation + " failed with errno " + error);
    }

    private static IOException lastError(String operation) {
        return new IOException(operation + " failed with errno " + Native.getLastError());
    }
}
