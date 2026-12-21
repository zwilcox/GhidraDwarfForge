package ghidradwarfforge;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.ClangBreak;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileProcess;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.data.ProgramBasedDataTypeManagerDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.LongDoubleDataType;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.source.SyntheticSourceFile.RelativeLine;
import ghidradwarfforge.targets.I386ParameterAllocation;
import ghidradwarfforge.model.FunctionSymbol;

public final class ParallelDecompilationSmoke {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        checkCpuLimit();
        checkCleanupFailures();
        checkProgram("x86:LE:64:default", "b807000000c3");
        checkProgram("x86:LE:32:default", "d9e8c3");
        checkProgram("AARCH64:LE:64:v8A", "e0008052c0035fd6");
        checkProgram("MIPS:BE:32:default", "2402000703e0000800000000");
        System.out.println("parallel-decompilation-smoke=PASS");
    }

    private static void checkCpuLimit() {
        String oldLimit = System.getProperty("cpu.core.limit");
        try {
            System.setProperty("cpu.core.limit", "16");
            require(GhidraSyntheticSource.workerCount(999) == 1, "small export started extra decompilers");
            require(GhidraSyntheticSource.workerCount(1000) <= 4, "large export exceeded process bound");
            System.setProperty("cpu.core.limit", "1");
            require(GhidraSyntheticSource.workerCount(1501) == 1, "ignored headless -max-cpu 1");
        }
        finally {
            if (oldLimit == null) System.clearProperty("cpu.core.limit");
            else System.setProperty("cpu.core.limit", oldLimit);
        }
    }

    private static void checkProgram(String languageId, String instructions) throws Exception {
        Object owner = new Object();
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageId));
        boolean extendedReturn = languageId.equals("x86:LE:32:default");
        var spec = extendedReturn ? language.getCompilerSpecByID(new CompilerSpecID("gcc")) : language.getDefaultCompilerSpec();
        var program = new ProgramDB("worker-controls", language, spec, owner);
        try {
            checkSourceTokenIdentity(program);
            var symbols = new ArrayList<FunctionSymbol>();
            int tx = program.startTransaction("create eight return functions");
            try {
                var start = language.getDefaultSpace().getAddress(0x1000);
                var code = HexFormat.of().parseHex(instructions);
                program.getMemory().createInitializedBlock(".text", start, 0x100, (byte) 0,
                    TaskMonitor.DUMMY, false).setExecute(true);
                for (int i = 0; i < 8; i++) {
                    var entry = start.add(i * 16);
                    var body = new AddressSet(entry, entry.add(code.length - 1));
                    program.getMemory().setBytes(entry, code);
                    require(new DisassembleCommand(entry, body, true).applyTo(program, TaskMonitor.DUMMY), "disassembly");
                    var function = program.getFunctionManager().createFunction("item" + i, entry, body, SourceType.USER_DEFINED);
                    if (extendedReturn) {
                        var type = new LongDoubleDataType(program.getDataTypeManager());
                        function.updateFunction("__cdecl", new ReturnParameterImpl(type, program), List.of(),
                            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
                    }
                    symbols.add(new FunctionSymbol(function.getName(), entry.getOffset(), code.length));
                }
            }
            finally {
                program.endTransaction(tx, true);
            }
            if (languageId.equals("x86:LE:64:default")) {
                checkSkippedResult(program);
                checkUnresponsiveWorker(program);
            }
            var serial = mixed(program, symbols, 1);
            var parallel = mixed(program, symbols, 3);
            require(Arrays.equals(serial.source().utf8(), parallel.source().utf8()), "changed synthetic C");
            require(serial.source().functions().equals(parallel.source().functions()) &&
                serial.source().mappedLines().equals(parallel.source().mappedLines()), "changed line information");
            require(serial.recoveredReturns().equals(parallel.recoveredReturns()) &&
                serial.recoveredParameters().equals(parallel.recoveredParameters()) &&
                serial.recoveredStatics().equals(parallel.recoveredStatics()), "changed type evidence");
            if (extendedReturn) {
                checkTimeout(program, symbols.subList(0, 2));
                checkUnmappableEntries(program, symbols);
                checkCorrectedAllocation(program, symbols);
            }
            cancel(program, symbols, true);
            cancel(program, symbols, false);
            if (languageId.equals("x86:LE:64:default")) checkSharedReads(program);
        }
        finally {
            program.release(owner);
        }
    }

    /** Concurrent setting reads, as decompiler workers make them, after a parallel pool opens. */
    private static void checkSharedReads(ProgramDB program) throws Exception {
        Data data;
        int transaction = program.startTransaction("volatile data setting");
        try {
            var address = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x10c0);
            data = program.getListing().createData(address, DWordDataType.dataType);
            MutabilitySettingsDefinition.DEF.setChoice(data, MutabilitySettingsDefinition.VOLATILE);
        }
        finally {
            program.endTransaction(transaction, true);
        }
        var manager = (ProgramBasedDataTypeManagerDB) program.getDataTypeManager();
        manager.invalidateCache();
        require(Long.valueOf(MutabilitySettingsDefinition.VOLATILE).equals(
            manager.getLongSettingsValue(data, MutabilitySettingsDefinition.MUTABILITY)), "single setting read failed");
        var failures = ConcurrentHashMap.<Throwable>newKeySet();
        for (int round = 0; round < 30; round++) {
            // As after an undo: the setting-name maps are rebuilt on the next read.
            manager.invalidateCache();
            // Opening a parallel pool prepares the shared reads before its workers start.
            new GhidraDecompilerPool(2, program, TaskMonitor.DUMMY, GhidraParameterAllocation.UNCHANGED,
                ignored -> { }, (owner, current, timeout, task) -> null).close();
            var start = new CountDownLatch(1);
            var readers = new ArrayList<Thread>();
            for (int i = 0; i < 8; i++) {
                readers.add(Thread.ofPlatform().start(() -> {
                    try {
                        await(start);
                        Long value = manager.getLongSettingsValue(data, MutabilitySettingsDefinition.MUTABILITY);
                        if (value == null || value != MutabilitySettingsDefinition.VOLATILE) {
                            failures.add(new AssertionError("read mutability " + value));
                        }
                    }
                    catch (Throwable failure) {
                        failures.add(failure);
                    }
                }));
            }
            start.countDown();
            for (var reader : readers) reader.join();
        }
        require(failures.isEmpty(), "concurrent setting reads failed after preparation: " + failures);
    }

    private static void checkSourceTokenIdentity(ProgramDB program) throws Exception {
        int transaction = program.startTransaction("source token address spaces");
        try {
            Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
            var overlay = program.getMemory().createInitializedBlock("token_overlay", entry, 8,
                (byte) 0, TaskMonitor.DUMMY, true).getStart();
            require(!entry.equals(overlay) && entry.getOffset() == overlay.getOffset(), "distinct overlay at same offset");
            var body = new AddressSet(entry, entry.add(7));
            long delta = -0x100000;
            long linked = GhidraImageBase.toElfAddress(entry, delta);
            var symbol = new FunctionSymbol("token_function", linked, 8);
            var markup = new ClangTokenGroup(null);
            addToken(markup, "valid", entry);
            markup.AddTokenGroup(new ClangBreak(markup, 0));
            addToken(markup, "overlay", overlay);
            var expected = List.of(new RelativeLine(1, List.of(linked)));
            require(GhidraSyntheticSource.mapTokens(markup, "valid\noverlay", symbol, body, delta).equals(expected),
                "overlay token acquired an executable source line at a matching numeric address");
            var narrow = new GenericAddressSpace("token_other", 16, AddressSpace.TYPE_RAM, 42);
            markup.AddTokenGroup(new ClangBreak(markup, 0));
            addToken(markup, "unmapped", narrow.getAddress(0x1000));
            require(GhidraSyntheticSource.mapTokens(markup, "valid\noverlay\nunmapped", symbol, body, delta).equals(expected),
                "unmapped token lost valid source lines");
        }
        finally { program.endTransaction(transaction, false); }
    }

    private static void addToken(ClangTokenGroup group, String text, Address address) {
        group.AddTokenGroup(new ClangToken(group, text) {
            @Override public Address getMinAddress() { return address; }
        });
    }

    private static void checkSkippedResult(ProgramDB program) throws CancelledException {
        var started = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var completed = new CountDownLatch(1);
        var monitor = new TaskMonitorAdapter(true) {
            @Override public void checkCancelled() throws CancelledException {
                super.checkCancelled();
                // Once the worker is running, its owner must wait for it before calling the receiver.
                if (started.getCount() == 0) release.countDown();
            }
        };
        var function = program.getFunctionManager().getFunctions(true).next();
        try (var pool = new GhidraDecompilerPool(2, program, monitor, GhidraParameterAllocation.UNCHANGED,
                ignored -> { }, (owner, current, timeout, task) -> {
                    started.countDown();
                    await(release);
                    completed.countDown();
                    return null;
                })) {
            pool.submit(function, 5, (owner, unused) ->
                require(completed.getCount() == 0, "receiver acquired an active decompiler"));
            await(started);
            try { pool.finish(); }
            finally { release.countDown(); }
        }
    }

    private static void checkUnresponsiveWorker(ProgramDB program) throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var workers = ConcurrentHashMap.<Thread>newKeySet();
        var messages = new ArrayList<String>();
        var previousOwners = List.copyOf(program.getConsumerList());
        var function = program.getFunctionManager().getFunctions(true).next();
        var pool = new GhidraDecompilerPool(2, program, new TaskMonitorAdapter(true),
            GhidraParameterAllocation.UNCHANGED, messages::add, (owner, current, timeout, task) -> {
                workers.add(Thread.currentThread());
                entered.countDown();
                while (release.getCount() != 0) {
                    try { release.await(); }
                    catch (InterruptedException ignored) { /* Simulate a stuck Ghidra call. */ }
                }
                return null;
            });
        pool.submit(function, 5, (owner, result) -> { throw new AssertionError("cancelled result delivered"); });
        await(entered);
        var closed = new FutureTask<Void>(() -> { pool.close(); return null; });
        Thread.ofPlatform().daemon(true).start(closed);
        try {
            closed.get(10, TimeUnit.SECONDS);
            require(messages.stream().anyMatch(s -> s.contains("still running")), "no delayed shutdown diagnostic");
            var remaining = new ArrayList<>(program.getConsumerList());
            remaining.removeAll(previousOwners);
            require(remaining.size() == 1, "unresponsive worker must retain its program, idle worker must release it");
        }
        finally {
            release.countDown();
            requireStopped(workers);
            closed.get(10, TimeUnit.SECONDS);
        }
        require(previousOwners.equals(program.getConsumerList()), "worker retained the program after returning");
    }

    private static void checkCleanupFailures() {
        var first = new IllegalStateException("first dispose failed");
        var second = new AssertionError("second dispose failed");
        var visited = new ArrayList<Integer>();
        try {
            GhidraDecompilerPool.cleanupEach(List.of(0, 1, 2), worker -> {
                visited.add(worker);
                if (worker == 0) throw first;
                if (worker == 1) throw second;
            });
            throw new AssertionError("lost first cleanup failure");
        }
        catch (IllegalStateException failure) {
            require(failure == first && Arrays.equals(failure.getSuppressed(), new Throwable[] {second}),
                "lost primary or suppressed cleanup failure");
            require(visited.equals(List.of(0, 1, 2)), "skipped a resource after a cleanup failure");
        }
    }

    private static void checkTimeout(ProgramDB program, List<FunctionSymbol> symbols) throws CancelledException {
        require(GhidraSyntheticSource.timeoutSeconds(null) == 60 &&
            GhidraSyntheticSource.timeoutSeconds("2147483") == 2147483, "default and maximum timeout");
        for (String invalid : List.of("", "0", "-1", "01", "2147484", "999999999999")) {
            try {
                GhidraSyntheticSource.timeoutSeconds(invalid);
                throw new AssertionError("accepted invalid timeout " + invalid);
            }
            catch (IllegalArgumentException expected) {
                require(expected.getMessage().contains("--decompile-timeout"), "missing option name");
            }
        }
        for (int workers : List.of(1, 2)) {
            var result = GhidraSyntheticSource.decompileDetailed(program, symbols, 0, TaskMonitor.DUMMY,
                (decompiler, function, timeout, monitor) -> {
                    require(timeout == 37, "wrong timeout passed to decompiler");
                    if (function.getName().equals(symbols.getFirst().name())) {
                        return new DecompileResults(function, program.getLanguage(), program.getCompilerSpec(),
                            null, "", null, DecompileProcess.DisposeState.DISPOSED_ON_TIMEOUT);
                    }
                    return decompiler.decompileFunction(function, timeout, monitor);
                }, GhidraParameterAllocation.UNCHANGED, message -> { }, (f, r, m) -> { }, workers, 37);
            var rows = result.source().functions();
            require(!rows.getFirst().decompiled() && rows.getFirst().failureDiagnostic().contains("timed out after 37 seconds") &&
                rows.getLast().decompiled(), "timed out function lost its diagnostic or prevented the next export");
        }
    }

    private static void checkUnmappableEntries(ProgramDB program, List<FunctionSymbol> symbols)
            throws CancelledException {
        var messages = new ArrayList<String>();
        var result = GhidraSyntheticSource.decompileDetailed(program, symbols, 1L << 32, TaskMonitor.DUMMY,
            (owner, function, timeout, monitor) -> { throw new AssertionError("decompiled an unmappable entry"); },
            GhidraParameterAllocation.UNCHANGED, messages::add, (function, value, monitor) -> { }, 1, 60);
        require(messages.size() == symbols.size(), "missing address translation diagnostics");
        var rows = result.source().functions();
        require(rows.size() == symbols.size() && result.source().mappedLines().isEmpty(), "lost symbol-only fallback");
        for (int i = 0; i < symbols.size(); i++) {
            var symbol = symbols.get(i);
            var row = rows.get(i);
            require(messages.get(i).contains(symbol.name()) && messages.get(i).contains("target width") &&
                row.name().equals(symbol.name()) && row.address() == symbol.address() && !row.decompiled() &&
                row.failureDiagnostic().contains("was not found"), "wrong source fallback for " + symbol.name());
        }
    }

    private static void checkCorrectedAllocation(ProgramDB program, List<FunctionSymbol> symbols) throws Exception {
        var elf = Files.createTempFile("forge-parallel-i386-", ".elf");
        try {
            Files.write(elf, I386ParameterAllocationSmoke.header(0, 0));
            var allocation = I386ParameterAllocation.forProgram(program, ElfImage.read(elf), TaskMonitor.DUMMY, message -> { });
            require(allocation.hasReturnCorrections(), "missing i386 allocation profile");
            var serialMessages = new ArrayList<String>();
            var parallelMessages = new ArrayList<String>();
            var caller = Thread.currentThread();
            var serial = GhidraSyntheticSource.decompileDetailed(program, symbols, 0, TaskMonitor.DUMMY,
                allocation, serialMessages::add);
            var parallel = GhidraSyntheticSource.decompileDetailed(program, symbols, 0, TaskMonitor.DUMMY,
                DecompInterface::decompileFunction, allocation, message -> {
                    require(Thread.currentThread() == caller, "diagnostic escaped the calling thread");
                    parallelMessages.add(message);
                }, (f, r, m) -> { }, 3, 60);
            require(serialMessages.size() >= symbols.size() && parallelMessages.equals(serialMessages),
                "missing or reordered i386 corrections: " + parallelMessages);
            require(parallel.source().functions().stream().allMatch(row -> row.decompiled()) &&
                Arrays.equals(serial.source().utf8(), parallel.source().utf8()), "corrected i386 source changed");
        }
        finally {
            Files.deleteIfExists(elf);
        }
    }

    private static GhidraSyntheticSource.Decompilation mixed(ProgramDB program, List<FunctionSymbol> symbols, int width)
            throws Exception {
        var observerThread = Thread.currentThread();
        var secondFinished = new CountDownLatch(1);
        var order = new ArrayList<String>();
        var used = ConcurrentHashMap.<Thread>newKeySet();
        var result = GhidraSyntheticSource.decompileDetailed(program, symbols, 0, TaskMonitor.DUMMY,
            (decompiler, function, timeout, monitor) -> {
                used.add(Thread.currentThread());
                String name = function.getName();
                if (width > 1 && name.equals("item0")) await(secondFinished);
                if (name.equals("item2")) return null;
                if (name.equals("item3")) throw new IllegalArgumentException("worker failure control");
                if (name.equals("item5")) {
                    var savedOptions = decompiler.getOptions();
                    var limit = new DecompileOptions();
                    limit.setMaxInstructions(1);
                    require(decompiler.setOptions(limit), "Ghidra rejected instruction limit");
                    try {
                        var failed = decompiler.decompileFunction(function, timeout, monitor);
                        require(failed != null && !failed.decompileCompleted() &&
                            !failed.getErrorMessage().isBlank(), "expected Ghidra instruction-limit failure");
                        return failed;
                    }
                    finally {
                        require(decompiler.setOptions(savedOptions), "failed to restore decompiler options");
                    }
                }
                var value = decompiler.decompileFunction(function, timeout, monitor);
                if (name.equals("item1")) secondFinished.countDown();
                return value;
            }, GhidraParameterAllocation.UNCHANGED, message -> { }, (function, value, monitor) -> {
                require(Thread.currentThread() == observerThread, "shared observer called from a worker");
                order.add(function.getName());
                if (function.getName().equals("item4")) throw new IllegalStateException("observer failure control");
            }, width, 60);
        require(order.equals(List.of("item0", "item1", "item2", "item4", "item5", "item6", "item7")),
            "observer order " + order);
        require(width == 1 ? used.equals(Set.of(observerThread)) : used.size() > 1 &&
            !used.contains(observerThread), "worker ownership");
        if (width > 1) requireStopped(used);
        var rows = result.source().functions();
        require(rows.size() == 8, "lost a function");
        require(rows.get(2).failureDiagnostic().equals("no decompiler result"), "null result");
        require(rows.get(3).failureDiagnostic().contains("worker failure control"), "worker exception");
        require(rows.get(4).failureDiagnostic().contains("observer failure control"), "observer exception");
        require(rows.get(5).failureDiagnostic() != null, "lost real decompiler failure");
        require(rows.stream().filter(row -> row.decompiled()).count() == 4 &&
            rows.get(6).decompiled() && rows.get(7).decompiled(), "failed function affected later functions");
        return result;
    }

    private static void cancel(ProgramDB program, List<FunctionSymbol> symbols, boolean cancelParent) throws Exception {
        var parent = new TaskMonitorAdapter(true);
        var started = new CountDownLatch(3);
        var workers = ConcurrentHashMap.<Thread>newKeySet();
        var processes = new ArrayList<ProcessHandle>();
        // These calls deliberately stay in flight until their worker monitor is cancelled.
        try {
            GhidraSyntheticSource.decompileDetailed(program, symbols, 0, parent, (decompiler, function, timeout, child) -> {
                workers.add(Thread.currentThread());
                started.countDown();
                await(started);
                if (function.getName().equals(cancelParent ? "item0" : "item2")) {
                    ProcessHandle.current().children().filter(handle -> handle.info().command().map(command -> {
                        String filename = Path.of(command).getFileName().toString();
                        return filename.equals("decompile") || filename.equalsIgnoreCase("decompile.exe");
                    }).orElse(false)).forEach(processes::add);
                    if (cancelParent) parent.cancel();
                    else throw new CancelledException();
                }
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (!child.isCancelled()) {
                    require(System.nanoTime() < deadline, "abandoned worker");
                    java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
                }
                child.checkCancelled();
                throw new AssertionError("worker ignored cancellation");
            }, GhidraParameterAllocation.UNCHANGED, ignored -> { }, (function, value, task) -> {
                throw new AssertionError("observed a cancelled function");
            }, 3, 60);
            throw new AssertionError("export ignored cancellation");
        }
        catch (CancelledException expected) {
            require(parent.isCancelled() == cancelParent, "changed caller cancellation state");
            require(workers.size() == 3, "missing active workers");
            requireStopped(workers);
            require(processes.size() >= 3, "failed to observe the active Ghidra decompiler processes");
            for (ProcessHandle handle : processes) handle.onExit().get(10, TimeUnit.SECONDS);
        }
    }

    private static void requireStopped(Set<Thread> workers) throws InterruptedException {
        for (Thread worker : workers) {
            require(worker.join(Duration.ofSeconds(2)), "worker survived export: " + worker.getName());
        }
    }

    private static void await(CountDownLatch latch) throws CancelledException {
        try {
            require(latch.await(10, TimeUnit.SECONDS), "workers failed to rendezvous");
        }
        catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new CancelledException();
        }
    }

    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
