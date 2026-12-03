package ghidradwarfforge.supervisor;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/** Owns the validator in a Windows x64 kill-on-close job for the lifetime of this helper. */
final class WindowsValidatorProcess implements ValidatorProcess {
    private interface Kernel extends StdCallLibrary {
        Kernel K = Native.load("kernel32", Kernel.class);
        Pointer GetStdHandle(int which);
        int GetFileType(Pointer handle);
        int CreatePipe(PointerByReference read, PointerByReference write, Pointer attributes, int size);
        int SetHandleInformation(Pointer handle, int mask, int flags);
        Pointer CreateFileW(WString name, int access, int sharing, Pointer attributes, int creation, int flags, Pointer template);
        Pointer CreateJobObjectW(Pointer attributes, Pointer name);
        int SetInformationJobObject(Pointer job, int kind, Pointer info, int size);
        int QueryInformationJobObject(Pointer job, int kind, Pointer info, int size, Pointer returned);
        int InitializeProcThreadAttributeList(Pointer list, int count, int flags, LongByReference size);
        int UpdateProcThreadAttribute(Pointer list, int flags, long attribute, Pointer value, long size, Pointer previous, Pointer returned);
        void DeleteProcThreadAttributeList(Pointer list);
        int CreateProcessW(WString name, Pointer command, Pointer processAttributes, Pointer threadAttributes,
            int inherit, int flags, Pointer environment, WString directory, Pointer startup, Pointer process);
        int AssignProcessToJobObject(Pointer job, Pointer process);
        int ResumeThread(Pointer thread);
        int WaitForSingleObject(Pointer handle, int timeout);
        int GetExitCodeProcess(Pointer process, IntByReference code);
        int TerminateJobObject(Pointer job, int code);
        int TerminateProcess(Pointer process, int code);
        int PeekNamedPipe(Pointer pipe, Pointer buffer, int size, Pointer read, IntByReference available, Pointer left);
        int ReadFile(Pointer handle, byte[] bytes, int size, IntByReference read, Pointer overlapped);
        int CloseHandle(Pointer handle);
    }

    private static final int ERROR_BROKEN_PIPE = 109;
    private static final int ERROR_INSUFFICIENT_BUFFER = 122;
    private static final int WAIT_TIMEOUT = 258;
    private static final int CREATE_SUSPENDED = 4, EXTENDED_STARTUPINFO_PRESENT = 0x80000, CREATE_NO_WINDOW = 0x8000000;
    private final Pointer control = Kernel.K.GetStdHandle(-10);
    private final Pointer[] reads = new Pointer[2], writes = new Pointer[2];
    private final Memory accounting = new Memory(48);
    private final IntByReference count = new IntByReference();
    private Pointer input, job, root, thread;
    private boolean assigned, done, allGone, drainedBytes;
    private long code = -1;
    private long rootPid;

    static void requireControlPipe() throws IOException {
        if (!"amd64".equals(System.getProperty("os.arch")) || Native.POINTER_SIZE != 8 || Native.WCHAR_SIZE != 2) {
            throw new IOException("validator supervision requires x86-64 Windows");
        }
        if (Kernel.K.GetFileType(Kernel.K.GetStdHandle(-10)) != 3) throw new IOException("supervisor requires a cancellation pipe");
    }

    static WindowsValidatorProcess start(List<String> argv, String directory) throws IOException {
        String commandLine = quoteCommand(argv);
        var owner = new WindowsValidatorProcess();
        try {
            owner.create(commandLine, argv.getFirst(), directory);
            return owner;
        }
        catch (Throwable failure) {
            try { owner.close(); }
            catch (IOException cleanup) { failure.addSuppressed(cleanup); }
            throw failure;
        }
    }

    private void create(String commandLine, String executable, String directory) throws IOException {
        // SECURITY_ATTRIBUTES (24 bytes on Win64), and JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
        try (var inherited = zeroed(24); var limits = zeroed(144)) {
            inherited.setInt(0, 24);
            inherited.setInt(16, 1);
            for (int i = 0; i < reads.length; i++) {
                var read = new PointerByReference();
                var write = new PointerByReference();
                success(Kernel.K.CreatePipe(read, write, inherited, 0), "CreatePipe");
                reads[i] = read.getValue();
                writes[i] = write.getValue();
                success(Kernel.K.SetHandleInformation(reads[i], 1, 0), "clear read-handle inheritance");
            }
            input = Kernel.K.CreateFileW(new WString("NUL"), 0x80000000, 3, inherited, 3, 0x80, null);
            if (input == null || Pointer.nativeValue(input) == -1) throw error("open NUL");
            job = Kernel.K.CreateJobObjectW(null, null);
            if (job == null) throw error("CreateJobObjectW");
            limits.setInt(16, 0x2000); // BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            success(Kernel.K.SetInformationJobObject(job, 9, limits, 144), "set job limits");
        }
        startSuspended(commandLine, executable, directory);
        success(Kernel.K.AssignProcessToJobObject(job, root), "AssignProcessToJobObject");
        assigned = true;
        if (Kernel.K.ResumeThread(thread) == -1) throw error("ResumeThread");
        closeHandle(thread);
        thread = null;
        closeHandle(input);
        input = null;
        for (int i = 0; i < writes.length; i++) {
            closeHandle(writes[i]);
            writes[i] = null;
        }
    }

    private void startSuspended(String commandLine, String executable, String directory) throws IOException {
        var size = new LongByReference();
        if (Kernel.K.InitializeProcThreadAttributeList(null, 1, 0, size) != 0 ||
                Native.getLastError() != ERROR_INSUFFICIENT_BUFFER || size.getValue() <= 0 || size.getValue() > 65536) {
            throw error("size process attribute list");
        }
        try (var attributes = new Memory(size.getValue()); var handles = new Memory(24); var startup = zeroed(112);
                var process = zeroed(24); var command = new Memory(2L * (commandLine.length() + 1))) {
            success(Kernel.K.InitializeProcThreadAttributeList(attributes, 1, 0, size), "initialize process attributes");
            try {
                handles.setPointer(0, input);
                handles.setPointer(8, writes[0]);
                handles.setPointer(16, writes[1]);
                success(Kernel.K.UpdateProcThreadAttribute(attributes, 0, 0x20002 /* HANDLE_LIST */,
                    handles, 24, null, null), "restrict inherited handles");
                // STARTUPINFOEXW includes STARTUPINFOW and the attribute-list pointer.
                startup.setInt(0, 112);
                startup.setInt(60, 0x100 /* STARTF_USESTDHANDLES */);
                startup.setPointer(80, input);
                startup.setPointer(88, writes[0]);
                startup.setPointer(96, writes[1]);
                startup.setPointer(104, attributes);
                command.setWideString(0, commandLine);
                success(Kernel.K.CreateProcessW(new WString(executable), command, null, null, 1,
                    CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                    null, directory == null ? null : new WString(directory), startup, process), "CreateProcessW");
                root = process.getPointer(0);
                rootPid = Integer.toUnsignedLong(process.getInt(16));
                thread = process.getPointer(8);
            }
            finally {
                Kernel.K.DeleteProcThreadAttributeList(attributes);
            }
        }
    }

    /** The Windows CRT decodes backslashes specially immediately before a quote. */
    static String quoteCommand(List<String> args) throws IOException {
        var result = new StringBuilder();
        for (String arg : args) {
            if (!result.isEmpty()) result.append(' ');
            result.append('"');
            int slashes = 0;
            for (int i = 0; i < arg.length(); i++) {
                char c = arg.charAt(i);
                if (c == '\\') slashes++;
                else {
                    int escaped = c == '"' ? slashes * 2 + 1 : slashes;
                    result.append("\\".repeat(escaped)).append(c);
                    slashes = 0;
                }
            }
            result.append("\\".repeat(slashes * 2)).append('"');
            if (result.length() >= 32767) throw new IOException("validator command exceeds the Windows command-line bound");
        }
        return result.toString();
    }

    @Override public boolean reap() throws IOException {
        if (!done) {
            int waited = Kernel.K.WaitForSingleObject(root, 0);
            if (waited == 0) {
                success(Kernel.K.GetExitCodeProcess(root, count), "GetExitCodeProcess");
                code = Integer.toUnsignedLong(count.getValue());
                closeHandle(root);
                root = null;
                done = true;
            }
            else if (waited != WAIT_TIMEOUT) throw error("wait for validator");
        }
        success(Kernel.K.QueryInformationJobObject(job, 1 /* BasicAccountingInformation */, accounting, 48, null),
            "query job membership");
        allGone = done && accounting.getInt(40) == 0;
        return allGone;
    }

    @Override public boolean hasRemainingDescendants() throws IOException {
        // A signaled root can remain in job accounting briefly. A different job member
        // establishes a surviving descendant even when it closed both output pipes.
        try (var members = new Memory(16)) { // two DWORD counts and one Win64 ULONG_PTR
            if (Kernel.K.QueryInformationJobObject(job, 3 /* JobObjectBasicProcessIdList */,
                    members, (int)members.size(), null) == 0) {
                if (Native.getLastError() == 234 /* ERROR_MORE_DATA */) return true;
                throw error("query remaining job processes");
            }
            return members.getInt(0) > 1 || (members.getInt(4) == 1 && members.getLong(8) != rootPid);
        }
    }

    @Override public boolean rootExited() { return done; }
    @Override public long exitCode() { return code; }
    @Override public int exitSignal() { return 0; }
    @Override public void terminate() throws IOException { success(Kernel.K.TerminateJobObject(job, 125), "terminate job"); }

    private int available(Pointer pipe) throws IOException {
        if (Kernel.K.PeekNamedPipe(pipe, null, 0, null, count, null) != 0) return count.getValue();
        if (Native.getLastError() == ERROR_BROKEN_PIPE) return -1;
        throw error("PeekNamedPipe");
    }

    int outputAvailable(boolean stdout) throws IOException {
        Pointer pipe = reads[stdout ? 0 : 1];
        return pipe == null ? -1 : available(pipe);
    }

    @Override public int read(boolean stdout, byte[] buffer) throws IOException {
        return readAfterPeek(stdout, buffer, outputAvailable(stdout));
    }

    int readAfterPeek(boolean stdout, byte[] buffer, int pending) throws IOException {
        int index = stdout ? 0 : 1;
        if (pending > 0) {
            int n = readPipe(reads[index], buffer, pending, count);
            if (n >= 0) {
                drainedBytes |= n > 0;
                return n;
            }
        }
        else if (pending == 0) return 0;
        closeHandle(reads[index]);
        reads[index] = null;
        return -1;
    }

    static int readPipe(Pointer handle, byte[] buffer, int pending, IntByReference count) throws IOException {
        if (Kernel.K.ReadFile(handle, buffer, Math.min(pending, buffer.length), count, null) != 0) return count.getValue();
        // A pending write can disappear after PeekNamedPipe when the writer is killed.
        if (Native.getLastError() == ERROR_BROKEN_PIPE) return -1;
        throw error("ReadFile");
    }

    @Override public boolean waitForEvents(boolean monitorControl) throws IOException {
        if (monitorControl && available(control) != 0) return true;
        if (!drainedBytes) LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
        drainedBytes = false;
        return false;
    }

    @Override public void close() throws IOException {
        try {
            if (assigned && !allGone) {
                terminate();
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (!reap()) {
                    if (System.nanoTime() - deadline >= 0) throw new IOException("Windows job cleanup deadline expired");
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
                }
            }
            else if (!assigned && root != null) {
                // The root is still suspended if assignment failed.
                success(Kernel.K.TerminateProcess(root, 125), "terminate unassigned validator");
                if (Kernel.K.WaitForSingleObject(root, 5000) != 0) throw error("wait for unassigned validator");
            }
        }
        finally {
            // Always close the last job handle, including after failed termination or accounting.
            try {
                IOException failed = null;
                for (Pointer handle : new Pointer[]{job, thread, root, input, reads[0], reads[1], writes[0], writes[1]}) {
                    try { closeHandle(handle); }
                    catch (IOException failure) {
                        if (failed == null) failed = failure;
                        else failed.addSuppressed(failure);
                    }
                }
                if (failed != null) throw failed;
            }
            finally { accounting.close(); }
        }
    }

    private static Memory zeroed(int size) {
        var memory = new Memory(size);
        memory.clear();
        return memory;
    }

    private static void closeHandle(Pointer handle) throws IOException {
        if (handle != null && Pointer.nativeValue(handle) != -1) success(Kernel.K.CloseHandle(handle), "CloseHandle");
    }

    private static void success(int result, String operation) throws IOException {
        if (result == 0) throw error(operation);
    }

    private static IOException error(String operation) {
        return new IOException(operation + " failed with Windows error " + Native.getLastError());
    }
}
