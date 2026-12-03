package ghidradwarfforge.supervisor;

import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;

import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/** Real Win32 jobs, processes and pipes with selected API failure replies. */
public final class WindowsValidatorJobSmoke {
    private static final List<String> COMMAND = List.of(
        Path.of(System.getProperty("java.home"), "bin", "java.exe").toString(), "-cp",
        System.getProperty("java.class.path"), Child.class.getName());

    public static final class Child {
        public static void main(String[] args) {
            System.out.print("owned validator output");
            System.exit(23);
        }
    }
    private static final WindowsValidatorProcess.Kernel REAL = WindowsValidatorProcess.Kernel.K;

    private interface Observer extends StdCallLibrary {
        Observer API = Native.load("kernel32", Observer.class);
        Pointer OpenProcess(int access, int inherit, int pid);
    }

    @FunctionalInterface
    private interface Reply { Object apply(Object[] args); }

    @FunctionalInterface
    private interface Operation { void run() throws IOException; }

    private record Rule(Reply reply, boolean afterReal) { }

    private static Reply refused(Object value) {
        return args -> {
            Native.setLastError(5);
            return value;
        };
    }

    private static Reply invalidSize(long size) {
        return args -> {
            ((LongByReference)args[3]).setValue(size);
            Native.setLastError(122);
            return 0;
        };
    }

    private static final class Calls implements InvocationHandler, AutoCloseable {
        private final WindowsValidatorProcess.Kernel api = (WindowsValidatorProcess.Kernel)Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{WindowsValidatorProcess.Kernel.class}, this);
        private final Map<String, ArrayDeque<Rule>> replies = new HashMap<>();
        private final Set<Pointer> owned = new HashSet<>();
        private Pointer observer;
        private int attributes;

        private void reply(String name, Reply reply, boolean after) {
            replies.computeIfAbsent(name, key -> new ArrayDeque<>()).addLast(new Rule(reply, after));
        }

        @Override public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            var queue = replies.get(name);
            Rule rule = queue == null ? null : queue.pollFirst();
            if (rule != null && !rule.afterReal()) return rule.reply().apply(args);
            Object value;
            try { value = method.invoke(REAL, args); }
            catch (InvocationTargetException failed) { throw failed.getCause(); }
            int error = Native.getLastError();
            switch (name) {
                case "CreateFileW", "CreateJobObjectW" -> {
                    if (value != null && Pointer.nativeValue((Pointer)value) != -1) own((Pointer)value);
                }
                case "CreatePipe" -> {
                    if ((int)value != 0) {
                        own(((PointerByReference)args[0]).getValue());
                        own(((PointerByReference)args[1]).getValue());
                    }
                }
                case "CreateProcessW" -> {
                    if ((int)value != 0) {
                        Pointer info = (Pointer)args[9];
                        own(info.getPointer(0));
                        own(info.getPointer(8));
                        observer = Observer.API.OpenProcess(0x100001, 0, info.getInt(16));
                        require(observer != null, "could not independently observe the child");
                    }
                }
                case "InitializeProcThreadAttributeList" -> {
                    if (args[0] != null && (int)value != 0) attributes++;
                }
                case "DeleteProcThreadAttributeList" -> {
                    require(--attributes == 0, "deleted an unowned attribute list");
                }
                case "CloseHandle" -> {
                    require((int)value != 0 && owned.remove((Pointer)args[0]), "closed invalid or unowned handle");
                }
                default -> { }
            }
            Native.setLastError(error);
            return rule == null ? value : rule.reply().apply(args);
        }

        private void own(Pointer handle) {
            require(handle != null && owned.add(handle), "allocated a duplicate or null handle");
        }

        private void verify() {
            require(replies.values().stream().allMatch(ArrayDeque::isEmpty), "missed a selected failure");
            require(owned.isEmpty() && attributes == 0, "validator handles or attribute list leaked");
            if (observer != null) require(REAL.WaitForSingleObject(observer, 5000) == 0, "validator survived cleanup");
        }

        @Override public void close() {
            if (observer != null) {
                if (REAL.WaitForSingleObject(observer, 0) == 258) {
                    REAL.TerminateProcess(observer, 125);
                    REAL.WaitForSingleObject(observer, 5000);
                }
                REAL.CloseHandle(observer);
            }
            for (Pointer handle : owned) REAL.CloseHandle(handle);
        }
    }

    private static IOException expect(String text, Operation operation) throws IOException {
        try { operation.run(); }
        catch (IOException failure) {
            require(failure.getMessage().contains(text), "expected " + text + ", got " + failure);
            return failure;
        }
        throw new AssertionError("accepted failure in " + text);
    }

    private static IOException startupFailure(Calls calls, String diagnostic) throws IOException {
        return expect(diagnostic, () -> {
            try (var child = WindowsValidatorProcess.start(COMMAND, null, calls.api)) {
                throw new AssertionError("unexpectedly launched the validator");
            }
        });
    }

    private static void startup(String call, String diagnostic, Reply reply) throws IOException {
        try (var calls = new Calls()) {
            calls.reply(call, reply, false);
            startupFailure(calls, diagnostic);
            calls.verify();
        }
    }

    private static void partialStartup() throws IOException {
        startup("CreatePipe", "CreatePipe", refused(0));
        startup("SetHandleInformation", "clear read-handle inheritance", refused(0));
        startup("CreateFileW", "open NUL", refused(null));
        startup("CreateFileW", "open NUL", refused(Pointer.createConstant(-1L)));
        startup("CreateJobObjectW", "CreateJobObjectW", refused(null));
        startup("SetInformationJobObject", "set job limits", refused(0));
        String sizing = "InitializeProcThreadAttributeList";
        startup(sizing, "size process attribute list", refused(1));
        startup(sizing, "size process attribute list", refused(0));
        startup(sizing, "size process attribute list", invalidSize(0));
        startup(sizing, "size process attribute list", invalidSize(65537));
        startup("UpdateProcThreadAttribute", "restrict inherited handles", refused(0));
        startup("CreateProcessW", "CreateProcessW", refused(0));
        startup("AssignProcessToJobObject", "AssignProcessToJobObject", refused(0));
        startup("ResumeThread", "ResumeThread", refused(-1));
        try (var calls = new Calls()) {
            calls.reply("AssignProcessToJobObject", refused(0), false);
            // Observe a wait error after the real suspended child is terminated.
            calls.reply("WaitForSingleObject", refused(-1), true);
            IOException primary = startupFailure(calls, "AssignProcessToJobObject");
            require(primary.getSuppressed().length == 1 && primary.getSuppressed()[0].getMessage()
                .contains("wait for unassigned validator"), "cleanup replaced the assignment error");
            calls.verify();
        }
    }

    private static void runtimeFailures() throws IOException {
        try (var calls = new Calls()) {
            try (var child = WindowsValidatorProcess.start(COMMAND, null, calls.api)) {
                calls.reply("WaitForSingleObject", refused(-1), false);
                expect("wait for validator", child::reap);
                calls.reply("QueryInformationJobObject", refused(0), false);
                expect("query job membership", child::reap);
                calls.reply("PeekNamedPipe", refused(0), false);
                expect("PeekNamedPipe", () -> child.outputAvailable(true));
                calls.reply("ReadFile", refused(0), false);
                expect("ReadFile", () -> child.readAfterPeek(false, new byte[8], 1));
                calls.reply("TerminateJobObject", refused(0), false);
                expect("terminate job", child::terminate);
            }
            calls.verify();
        }
        try (var calls = new Calls()) {
            var child = WindowsValidatorProcess.start(COMMAND, null, calls.api);
            try {
                require(REAL.WaitForSingleObject(calls.observer, 5000) == 0, "child did not exit");
                calls.reply("GetExitCodeProcess", refused(0), false);
                expect("GetExitCodeProcess", child::reap);
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (!child.reap()) {
                    require(System.nanoTime() < deadline, "job membership failed to drain");
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
                }
                require(child.exitCode() == 23, "lost exit code on retry: " + child.exitCode());
            }
            finally {
                // Each real close succeeds before the selected reply reports failure.
                calls.reply("CloseHandle", refused(0), true);
                calls.reply("CloseHandle", refused(0), true);
                IOException first = expect("CloseHandle", child::close);
                require(first.getSuppressed().length == 1 && first.getSuppressed()[0].getMessage()
                    .contains("CloseHandle"), "lost second cleanup error");
            }
            calls.verify();
        }
    }

    public static void main(String[] args) throws IOException {
        partialStartup();
        runtimeFailures();
        System.out.println("windows-validator-job-failures=PASS");
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
