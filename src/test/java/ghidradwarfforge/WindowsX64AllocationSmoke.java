package ghidradwarfforge;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.targets.WindowsX64CallingConvention;

/** Exercise both supported Windows compiler specs using the production PE reader and allocator. */
public final class WindowsX64AllocationSmoke {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        var file = Files.createTempFile("forge-win64-abi-", ".exe");
        try {
            var header = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN);
            header.putShort(0, (short) 0x5a4d).putInt(60, 64);
            header.putInt(64, 0x4550).putShort(68, (short) 0x8664).putShort(84, (short) 112);
            header.putShort(88, (short) 0x20b).putLong(112, 0x140000000L);
            header.putInt(144, 4096).putInt(148, header.capacity());
            Files.write(file, header.array());
            var image = PeImage.read(file, () -> false);
            var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
            for (String compiler : List.of("windows", "clangwindows", "gcc")) {
                Object owner = new Object();
                var program = new ProgramDB("win64-fixture", language,
                    language.getCompilerSpecByID(new CompilerSpecID(compiler)), owner);
                try {
                    var profile = WindowsX64CallingConvention.forProgram(program, image);
                    require(profile.isPresent() == !compiler.equals("gcc"), compiler + " profile selection");
                    if (profile.isPresent()) {
                        int transaction = program.startTransaction("Windows ABI fixture");
                        try {
                            checkSlots(program, profile.get());
                            checkUnions(program, profile.get());
                            checkUnknownConventionDecompiles(program, profile.get());
                        }
                        finally { program.endTransaction(transaction, false); }
                    }
                }
                finally { program.release(owner); }
            }
        }
        finally { Files.deleteIfExists(file); }
        System.out.println("windows-x64-allocation-smoke=PASS");
    }

    private static void checkSlots(Program program, WindowsX64CallingConvention profile) throws Exception {
        var manager = program.getDataTypeManager();
        var integer = new IntegerDataType(manager);
        var real = new DoubleDataType(manager);
        var args = List.<DataType>of(integer, real, integer, real, real);
        for (boolean varargs : List.of(false, true)) {
            var slots = profile.layout(integer, args, varargs).inputs();
            require(slots.size() == 5, "five formal arguments");
            for (int i = 0; i < 4; i++) {
                var slot = slots.get(i);
                var full = program.getRegister(List.of("RCX", "XMM1", "R8", "XMM3").get(i));
                var primary = slot.primary().getRegister();
                require(full.equals(primary) || full.contains(primary), "positional register " + i);
                require(slot.reservedHomeOffset().orElse(-1) == (i + 1) * 8, "home offset " + i);
                String mirror = varargs && i % 2 == 1 ? (i == 1 ? "RDX" : "R9") : "";
                require(slot.variadicCopy().map(r -> r.getName()).orElse("").equals(mirror), "vararg copy " + i);
            }
            var stack = slots.get(4);
            require(stack.primary().getStackOffset() == 40 && stack.reservedHomeOffset().isEmpty() &&
                stack.variadicCopy().isEmpty(), "fifth argument on stack");
        }
        var names = profile.registers(TaskMonitor.DUMMY).registerNames();
        require(names.containsAll(List.of("XMM0", "XMM15")), "logical SIMD aliases");
    }

    private static void checkUnions(Program program, WindowsX64CallingConvention profile) throws Exception {
        var manager = program.getDataTypeManager();
        var integer = new IntegerDataType(manager);
        for (int width : List.of(1, 2, 3, 4, 5, 6, 7, 8)) {
            var union = new UnionDataType(CategoryPath.ROOT, "Bytes" + width, manager);
            union.setPackingEnabled(true);
            union.add(new ArrayDataType(new UnsignedCharDataType(manager), width, 1, manager), "bytes", null);
            var alias = new TypedefDataType(CategoryPath.ROOT, "Alias" + width, union, manager);
            var formals = profile.layout(alias, List.of(alias, integer), false);
            boolean indirect = (width & (width - 1)) != 0;
            require(formals.result().isForcedIndirect() == indirect, "union return width " + width);
            require(formals.inputs().size() == (indirect ? 3 : 2), "hidden union return width " + width);
            if (!indirect) continue;
            require(formals.inputs().get(0).primary().getAutoParameterType() == AutoParameterType.RETURN_STORAGE_PTR,
                "hidden result for " + width);
            var input = formals.inputs().get(1).primary();
            require(input.isForcedIndirect() && input.getRegister().equals(program.getRegister("RDX")), "indirect input");
            checkUnionFunction(program, profile, alias, integer, 0x1000 + width, "__fastcall");
            checkUnionFunction(program, profile, alias, integer, 0x2000 + width, Function.UNKNOWN_CALLING_CONVENTION_STRING);
        }
    }

    private static void checkUnionFunction(Program program, WindowsX64CallingConvention profile,
            DataType alias, DataType integer, long offset, String callingConvention) throws Exception {
        var entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        var function = program.getFunctionManager().createFunction("odd_" + Long.toHexString(offset),
            entry, new AddressSet(entry, entry), SourceType.USER_DEFINED);
        function.updateFunction(callingConvention, new ReturnParameterImpl(alias, program),
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
            new ParameterImpl("input", alias, program), new ParameterImpl("increment", integer, program));
        require(callingConvention.equals(function.getCallingConventionName()), "saved calling convention");
        require((function.getCallingConvention() == null) == callingConvention.equals(Function.UNKNOWN_CALLING_CONVENTION_STRING),
            "calling convention model for " + callingConvention);
        var resolution = profile.resolve(function, TaskMonitor.DUMMY, ignored -> { });
        require(resolution.addedReturnPointer() != null && resolution.addedReturnPointer().getRegister().getName().equals("RCX"),
            "corrected hidden return for " + callingConvention);
        require(resolution.returnStorage() != null && resolution.returnStorage().isForcedIndirect(), "corrected return type");
        require(resolution.storage().get(0).isForcedIndirect() && resolution.storage().get(1).getRegister().getName().equals("R8D"),
            "shifted formal parameter registers");
        require(function.getParameterCount() == 2 && function.getReturn().getFormalDataType().isEquivalent(alias),
            "preserved analyst signature");
        function.setCustomVariableStorage(true);
        var explicit = profile.resolve(function, TaskMonitor.DUMMY, ignored -> { });
        require(explicit.addedReturnPointer() == null && explicit.returnStorage() == null && explicit.storage().isEmpty(),
            "preserved custom storage");
    }

    private static void checkUnknownConventionDecompiles(Program program, WindowsX64CallingConvention profile)
            throws Exception {
        var entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x4000);
        // Copy a three-byte union from RDX to RCX, adding R8D to its first byte, and return RCX.
        var code = HexFormat.of().parseHex("0fb6024401c088010fb74201668941014889c831d2c3");
        var body = new AddressSet(entry, entry.add(code.length - 1));
        program.getMemory().createInitializedBlock(".text", entry, code.length, (byte) 0,
            TaskMonitor.DUMMY, false).setExecute(true);
        program.getMemory().setBytes(entry, code);
        require(new DisassembleCommand(entry, body, true).applyTo(program, TaskMonitor.DUMMY), "union disassembly");
        var function = program.getFunctionManager().createFunction("copy_union", entry, body, SourceType.USER_DEFINED);
        var manager = program.getDataTypeManager();
        var union = new UnionDataType(CategoryPath.ROOT, "CopyBytes", manager);
        union.setPackingEnabled(true);
        union.add(new ArrayDataType(new UnsignedCharDataType(manager), 3, 1, manager), "bytes", null);
        function.updateFunction(Function.UNKNOWN_CALLING_CONVENTION_STRING, new ReturnParameterImpl(union, program),
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
            new ParameterImpl("input", union, program), new ParameterImpl("increment", new IntegerDataType(manager), program));
        var input = function.getParameters()[0];
        var corrected = profile.resolve(function, TaskMonitor.DUMMY, ignored -> { }).storage().get(input.getOrdinal());
        var intervals = StackValueFlow.proveIndirect(program, function, input, corrected, profile.registers(TaskMonitor.DUMMY),
            profile.hasCorrectedIndirectCarriers(), TaskMonitor.DUMMY);
        var available = intervals.stream().filter(interval -> interval.storage().available()).toList();
        require(!available.isEmpty() && available.getFirst().start() == entry.getOffset(), "incoming indirect union carrier");
        for (var interval : available) {
            require(interval.storage() instanceof RegisterRelativeStorage location &&
                location.register().ghidraName().equals("RDX") && location.byteOffset() == 0,
                "the live object is addressed directly by RDX");
            require(interval.end() <= entry.add(code.length - 1).getOffset(), "the clobbered pointer is not reused at ret");
        }
        var diagnostics = new ArrayList<String>();
        var decompiler = new GhidraAllocationDecompiler(profile, TaskMonitor.DUMMY, diagnostics::add);
        try {
            require(decompiler.openProgram(program), "open union decompiler: " + decompiler.getLastMessage());
            var result = decompiler.decompileFunction(function, 30, TaskMonitor.DUMMY);
            require(result.decompileCompleted() && result.getHighFunction() != null && result.getDecompiledFunction() != null,
                "decompile unassigned calling convention: " + result.getErrorMessage());
            require(diagnostics.stream().anyMatch(message -> message.startsWith(
                "Applied validated allocation to read-only decompiler input for copy_union")),
                "decompiler consumed the corrected union signature");
            require(function.getCallingConvention() == null && !function.hasCustomVariableStorage() &&
                function.getParameterCount() == 2 && function.getReturn().getFormalDataType().isEquivalent(union),
                "decompilation preserved the unassigned convention and saved signature");
        }
        finally {
            decompiler.dispose();
        }
    }

    private static void require(boolean value, String description) {
        if (!value) throw new AssertionError(description);
    }
}
