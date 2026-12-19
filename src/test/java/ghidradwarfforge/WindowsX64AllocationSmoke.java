package ghidradwarfforge;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.targets.WindowsX64CallingConvention;

/** Exercise both supported Windows compiler specs using the production PE reader and allocator. */
public final class WindowsX64AllocationSmoke {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        var file = Files.createTempFile("forge-win64-abi-", ".exe");
        try {
            var image = readImage(file, 0x8664, true);
            var arm64 = readImage(file, 0xaa64, true);
            var wrongWidth = readImage(file, 0x8664, false);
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
                            checkProfileBoundaries(program, image, arm64, wrongWidth);
                            checkSlots(program, profile.get());
                            checkUnions(program, profile.get());
                            checkExistingHiddenReturn(program, profile.get());
                            checkUnknownConventionDecompiles(program, profile.get());
                            checkIndirectLocations(program, profile.get());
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

    private static PeImage readImage(Path file, int machine, boolean wide) throws Exception {
        var header = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN);
        header.putShort(0, (short) 0x5a4d).putInt(60, 64);
        header.putInt(64, 0x4550).putShort(68, (short) machine).putShort(84, (short) 112);
        header.putShort(88, (short) (wide ? 0x20b : 0x10b));
        if (wide) header.putLong(112, 0x140000000L);
        else header.putInt(116, 0x400000);
        header.putInt(144, 4096).putInt(148, header.capacity());
        Files.write(file, header.array());
        return PeImage.read(file, () -> false);
    }

    private static void checkProfileBoundaries(Program program, PeImage image, PeImage arm64, PeImage wrongWidth) {
        require(WindowsX64CallingConvention.forProgram(program, arm64).isEmpty(), "ARM64 is not a Windows x64 image");
        require(WindowsX64CallingConvention.forProgram(program, wrongWidth).isEmpty(), "Windows x64 requires PE32+");
        var foreign = override(Program.class, program, "getLanguageID", new LanguageID("AARCH64:LE:64:v8A"));
        require(WindowsX64CallingConvention.forProgram(foreign, image).isEmpty(), "reject a foreign Ghidra language");
        var spec = program.getCompilerSpec();
        var noDefault = override(CompilerSpec.class, spec, "getDefaultCallingConvention", null);
        var otherDefault = override(CompilerSpec.class, spec, "getDefaultCallingConvention",
            spec.getCallingConvention("__thiscall"));
        require(spec.getCallingConvention("__thiscall") != null, "alternate Windows convention fixture");
        for (var incomplete : List.of(noDefault, otherDefault)) {
            var unsupported = override(Program.class, program, "getCompilerSpec", incomplete);
            require(WindowsX64CallingConvention.forProgram(unsupported, image).isEmpty(),
                "reject a missing or unsupported default convention");
        }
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

    private static void checkExistingHiddenReturn(Program program, WindowsX64CallingConvention profile) throws Exception {
        var manager = program.getDataTypeManager();
        var bytes = new ArrayDataType(new UnsignedCharDataType(manager), 3, 1, manager);
        var result = new StructureDataType("AlreadyIndirect", 0, manager);
        result.setPackingEnabled(true);
        result.add(bytes, "bytes", null);
        var input = new UnionDataType(CategoryPath.ROOT, "NeedsIndirect", manager);
        input.setPackingEnabled(true);
        input.add(bytes, "bytes", null);
        var entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x3000);
        var function = program.getFunctionManager().createFunction("existing_hidden_return", entry,
            new AddressSet(entry, entry), SourceType.USER_DEFINED);
        function.updateFunction("__fastcall", new ReturnParameterImpl(result, program),
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
            new ParameterImpl("input", input, program), new ParameterImpl("increment", new IntegerDataType(manager), program));
        var saved = function.getParameters();
        require(saved.length == 3 && saved[0].getAutoParameterType() == AutoParameterType.RETURN_STORAGE_PTR,
            "Ghidra retains the existing automatic return parameter");
        var diagnostics = new ArrayList<String>();
        var resolution = profile.resolve(function, TaskMonitor.DUMMY, diagnostics::add);
        require(resolution.addedReturnPointer() == null && resolution.returnStorage().isForcedIndirect(),
            "no second hidden return pointer");
        require(resolution.storage().keySet().equals(java.util.Set.of(saved[1].getOrdinal())) &&
                resolution.storage().get(saved[1].getOrdinal()).isForcedIndirect(),
            "only the union argument needs new storage");
        require(profile.corrections(function, TaskMonitor.DUMMY, ignored -> { }).equals(resolution.storage()),
            "the parameter correction entry point retains the same union storage");
        require(diagnostics.size() == 1 && function.getParameters().length == saved.length,
            "diagnostic and unchanged saved signature");
        checkInconsistentStorage(program, profile, function, saved);
    }

    private static void checkInconsistentStorage(Program program, WindowsX64CallingConvention profile,
            Function function, Parameter[] saved) throws Exception {
        var foreign = override(Program.class, program, "getName", "foreign program");
        var alternate = program.getCompilerSpec().getCallingConvention("__thiscall");
        var wrongReturn = override(Parameter.class, function.getReturn(), "getVariableStorage",
            VariableStorage.UNASSIGNED_STORAGE);
        var wrongArgument = saved.clone();
        wrongArgument[1] = override(Parameter.class, wrongArgument[1], "getVariableStorage",
            VariableStorage.UNASSIGNED_STORAGE);
        var unexpectedAutomatic = saved.clone();
        unexpectedAutomatic[0] = override(Parameter.class, unexpectedAutomatic[0], "getAutoParameterType",
            AutoParameterType.THIS);
        for (var unsupported : List.of(
                override(Function.class, function, "getProgram", foreign),
                override(Function.class, function, "getCallingConvention", alternate),
                override(Function.class, function, "getReturn", wrongReturn),
                override(Function.class, function, "getParameters", Arrays.copyOfRange(saved, 1, saved.length)),
                override(Function.class, function, "getParameters", wrongArgument),
                override(Function.class, function, "getParameters", unexpectedAutomatic))) {
            var diagnostics = new ArrayList<String>();
            var decision = profile.resolve(unsupported, TaskMonitor.DUMMY, diagnostics::add);
            require(decision.storage().isEmpty() && decision.returnStorage() == null &&
                decision.addedReturnPointer() == null && diagnostics.isEmpty(),
                "decline foreign or inconsistent saved storage without applying a correction");
        }
    }

    private static <T> T override(Class<T> type, T original, String name, Object result) {
        // Exercise an inconsistent or unsupported Ghidra result while retaining all other fixture evidence.
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            if (method.getName().equals(name) && method.getParameterCount() == 0) return result;
            try {
                return method.invoke(original, args);
            }
            catch (InvocationTargetException exception) {
                throw exception.getCause();
            }
        }));
    }

    private static void checkUnknownConventionDecompiles(Program program, WindowsX64CallingConvention profile)
            throws Exception {
        var entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x4000);
        // Copy a three-byte union from RDX to RCX, adding R8D to its first byte, and return RCX.
        var code = HexFormat.of().parseHex("0fb6024401c088010fb74201668941014889c8c3");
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

    /**
     * Microsoft x64 passes a 3, 5, 6 or 7-byte aggregate by reference. A leaf that reads the first
     * byte keeps the pointer in RCX, so the formal object is at [RCX] for the whole body. Ghidra's own
     * specification already passes the structure by reference; the union gets that storage only from
     * the profile's correction. Both must reach the same location.
     */
    private static void checkIndirectLocations(Program program, WindowsX64CallingConvention profile) throws Exception {
        var manager = program.getDataTypeManager();
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var code = HexFormat.of().parseHex("0fb601c3");
        var base = space.getAddress(0x5000);
        program.getMemory().createInitializedBlock(".locations", base, 0x100, (byte) 0xcc, TaskMonitor.DUMMY, false)
            .setExecute(true);
        var registers = profile.registers(TaskMonitor.DUMMY);
        long next = 0x5000;
        for (int width : List.of(3, 5, 6, 7)) {
            var shapes = new ArrayList<List<Object>>();
            for (String shape : List.of("struct", "union", "alias")) {
                var entry = space.getAddress(next);
                next += 0x10;
                program.getMemory().setBytes(entry, code);
                var body = new AddressSet(entry, entry.add(code.length - 1));
                require(new DisassembleCommand(entry, body, true).applyTo(program, TaskMonitor.DUMMY), "location fixture disassembly");
                var function = program.getFunctionManager().createFunction("first_" + shape + width, entry, body,
                    SourceType.USER_DEFINED);
                Composite aggregate = shape.equals("struct") ? new StructureDataType(CategoryPath.ROOT, "LocationStruct" + width, 0, manager)
                    : new UnionDataType(CategoryPath.ROOT, "Location" + shape + width, manager);
                aggregate.setPackingEnabled(true);
                aggregate.add(new ArrayDataType(new UnsignedCharDataType(manager), width, 1, manager), "bytes", null);
                DataType formal = shape.equals("alias") ? new TypedefDataType(CategoryPath.ROOT, "LocationAlias" + width,
                    aggregate, manager) : aggregate;
                function.updateFunction("__fastcall", new ReturnParameterImpl(new IntegerDataType(manager), program),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                    new ParameterImpl("value", formal, program));
                var parameter = function.getParameter(0);
                require(parameter.isForcedIndirect() == shape.equals("struct"), "Ghidra's own " + shape + width + " storage");
                var storage = profile.corrections(function, TaskMonitor.DUMMY, ignored -> { })
                    .getOrDefault(parameter.getOrdinal(), parameter.getVariableStorage());
                require(storage.isForcedIndirect() && storage.getRegister().getName().equals("RCX"),
                    "corrected " + shape + width + " storage: " + storage);
                var intervals = StackValueFlow.proveIndirect(program, function, parameter, storage, registers, TaskMonitor.DUMMY);
                var offsets = new ArrayList<Object>();
                for (var interval : intervals) {
                    offsets.add(List.of(interval.start() - entry.getOffset(), interval.end() - entry.getOffset(), interval.storage()));
                }
                shapes.add(offsets);
            }
            require(!shapes.get(0).isEmpty() && ((List<?>) shapes.get(0).getFirst()).get(0).equals(0L) &&
                ((List<?>) shapes.get(0).getFirst()).get(2) instanceof ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage relative &&
                relative.byteOffset() == 0, "structure " + width + " location at entry: " + shapes.get(0));
            require(shapes.get(1).equals(shapes.get(0)) && shapes.get(2).equals(shapes.get(0)),
                "union " + width + " location differs from the same-width structure: " + shapes);
        }
    }

    private static void require(boolean value, String description) {
        if (!value) throw new AssertionError(description);
    }
}
