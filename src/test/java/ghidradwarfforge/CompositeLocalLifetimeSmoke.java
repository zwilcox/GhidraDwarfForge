package ghidradwarfforge;

import java.util.HexFormat;
import java.util.Set;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.PeLoader;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.LocalVariable;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;

/** Proves a saved two-register object only after both pieces exist and until either register changes. */
final class CompositeLocalLifetimeSmoke {
    static void run() throws Exception {
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        var owner = new Object();
        var program = new ProgramDB("joined-local", language, language.getCompilerSpecByID(new CompilerSpecID("windows")), owner);
        try {
            int transaction = program.startTransaction("saved joined register declaration");
            try {
                program.setExecutableFormat(PeLoader.PE_NAME);
                // lea r9d, [rcx+3]; lea r10d, [r8-2]; nop; xor r9d, r9d; nop; ret.
                byte[] code = HexFormat.of().parseHex("448d4903458d50fe904531c990c3");
                var entry = language.getDefaultSpace().getAddress(0x1000);
                var body = new AddressSet(entry, entry.add(code.length - 1));
                var block = program.getMemory().createInitializedBlock("code", entry, code.length, (byte) 0, TaskMonitor.DUMMY, false);
                block.setExecute(true);
                program.getMemory().setBytes(entry, code);
                require(new DisassembleCommand(entry, body, true).applyTo(program, TaskMonitor.DUMMY), "decode joined fixture");
                var function = program.getFunctionManager().createFunction("joined", entry, body, SourceType.USER_DEFINED);
                var low = program.getRegister("R9D");
                var high = program.getRegister("R10D");
                var joined = new VariableStorage(program, new Varnode(high.getAddress(), 4), new Varnode(low.getAddress(), 4));
                var local = (LocalVariable)function.addLocalVariable(new LocalVariableImpl("pair", 4, LongLongDataType.dataType,
                    joined, false, program, SourceType.USER_DEFINED), SourceType.USER_DEFINED);
                var registers = new TargetRegisterMap("pe-x86_64", "decoded fixture", Set.of("R9", "R10"))
                    .withLanguage(language.getLanguageID().toString());
                var rejected = GhidraVariableStorage.stableLocal(program, function, local, registers, TaskMonitor.DUMMY);
                var intervals = GhidraVariableStorage.localPrefix(program, function, local, registers, rejected, TaskMonitor.DUMMY);
                require(intervals.size() == 3, "expected unavailable, joined and overwritten intervals: " + intervals);
                require(!intervals.getFirst().storage().available() && !intervals.getLast().storage().available(), "unavailable boundaries");
                var available = intervals.get(1);
                require(available.start() == 0x1008 && available.end() == 0x100c, "instruction-accurate joined range");
                var pieces = ((CompositeStorage)available.storage()).pieces();
                require(pieces.size() == 2 && pieces.get(0).bitSize() == 32 && pieces.get(1).bitSize() == 32 &&
                    ((RegisterStorage)pieces.get(0).storage()).register().ghidraName().equals("R9") &&
                    ((RegisterStorage)pieces.get(1).storage()).register().ghidraName().equals("R10"), "original object-piece order");
                program.setExecutableFormat(ElfLoader.ELF_NAME);
                var elfRegisters = ElfRegisterProfile.forTarget("x86_64");
                var elfStorage = GhidraVariableStorage.stableLocal(program, function, local, elfRegisters, TaskMonitor.DUMMY);
                require(GhidraVariableStorage.localPrefix(program, function, local, elfRegisters, elfStorage,
                    TaskMonitor.DUMMY).isEmpty(), "ELF retains its previous handling of a saved joined local");
                program.setExecutableFormat(PeLoader.PE_NAME);
                local.setFirstUseOffset(8);
                require(GhidraVariableStorage.localPrefix(program, function, local, registers, rejected, TaskMonitor.DUMMY).isEmpty(),
                    "a saved NOP cannot define the joined value");
                local.setFirstUseOffset(4);
                var missingHigh = new TargetRegisterMap("pe-x86_64", "no high mapping", Set.of("R9"));
                require(GhidraVariableStorage.localPrefix(program, function, local, missingHigh, rejected, TaskMonitor.DUMMY).isEmpty(),
                    "a missing carrier invalidates the full aggregate");
                program.getListing().clearCodeUnits(entry, entry.add(3), false);
                program.getMemory().setBytes(entry, HexFormat.of().parseHex("41b10190")); // mov r9b, 1; nop
                require(new DisassembleCommand(entry, body, true).applyTo(program, TaskMonitor.DUMMY), "decode partial definition");
                require(GhidraVariableStorage.localPrefix(program, function, local, registers, rejected, TaskMonitor.DUMMY).isEmpty(),
                    "an 8-bit assignment cannot establish the 32-bit first piece");
            }
            finally {
                program.endTransaction(transaction, false);
            }
        }
        finally {
            program.release(owner);
        }
    }

    private static void require(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
    }
}
