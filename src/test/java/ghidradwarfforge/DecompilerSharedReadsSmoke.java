package ghidradwarfforge;

import java.io.File;
import java.util.ArrayList;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.data.ProgramBasedDataTypeManagerDB;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Data;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;

/**
 * Concurrent data-setting reads, as decompiler workers make them, after a parallel pool opens.
 * It is separate from ParallelDecompilationSmoke so that its mutation rows run only this check
 * within the mutation harness's per-run time limit.
 */
public final class DecompilerSharedReadsSmoke {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        Object owner = new Object();
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        var program = new ProgramDB("shared-reads", language, language.getDefaultCompilerSpec(), owner);
        try {
            System.out.println("decompiler-shared-reads=PASS rounds=" + check(program));
        }
        finally {
            program.release(owner);
        }
    }

    private static int check(ProgramDB program) throws Exception {
        Data data;
        int transaction = program.startTransaction("volatile data setting");
        try {
            var start = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
            program.getMemory().createInitializedBlock(".data", start, 0x100, (byte) 0, TaskMonitor.DUMMY, false);
            data = program.getListing().createData(start.add(0xc0), DWordDataType.dataType);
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
        int rounds = 30;
        for (int round = 0; round < rounds; round++) {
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
                        require(start.await(10, TimeUnit.SECONDS), "readers failed to rendezvous");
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
        return rounds;
    }

    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
