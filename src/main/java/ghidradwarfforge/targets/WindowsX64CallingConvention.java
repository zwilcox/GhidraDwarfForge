package ghidradwarfforge.targets;

import java.util.ArrayList;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.TreeSet;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.AutoParameterType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.GhidraParameterAllocation;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.pe.PeImage;

/** Microsoft x64 positional argument slots for the Ghidra Windows compiler specification. */
public final class WindowsX64CallingConvention implements GhidraParameterAllocation {
    private static final List<String> INTEGER_SLOTS = List.of("RCX", "RDX", "R8", "R9");
    private static final List<String> FLOAT_SLOTS = List.of("XMM0", "XMM1", "XMM2", "XMM3");
    private final Program program;
    private final PrototypeModel convention;
    private final int slotBytes;

    private WindowsX64CallingConvention(Program program, PrototypeModel convention) {
        this.program = program;
        this.convention = convention;
        slotBytes = program.getDataTypeManager().getDataOrganization().getPointerSize();
    }

    public static Optional<WindowsX64CallingConvention> forProgram(Program program, PeImage image) {
        var spec = program.getCompilerSpec();
        var model = spec.getDefaultCallingConvention();
        String compiler = spec.getCompilerSpecID().getIdAsString();
        if (image.machine() != 0x8664 || !image.is64Bit() ||
                !program.getLanguageID().getIdAsString().equals("x86:LE:64:default") ||
                !(compiler.equals("windows") || compiler.equals("clangwindows")) ||
                model == null || !model.getName().equals("__fastcall")) return Optional.empty();
        return Optional.of(new WindowsX64CallingConvention(program, model));
    }

    /** ABI entry storage, including a hidden result pointer when returned by the compiler model. */
    public record Argument(VariableStorage primary, OptionalInt reservedHomeOffset, Optional<Register> variadicCopy) { }
    public record Layout(VariableStorage result, List<Argument> inputs) {
        public Layout { inputs = List.copyOf(inputs); }
    }

    /**
     * Allocate a concrete list of argument types after language-level default promotions.
     * A reserved home slot has no implied value. A variadic floating copy describes the call
     * boundary only. Neither establishes a debugger location over the body of a function.
     */
    public Layout layout(DataType resultType, List<DataType> argumentTypes, boolean variadic) {
        var types = new ArrayList<DataType>(argumentTypes.size() + 1);
        types.add(allocationType(resultType));
        for (var type : argumentTypes) types.add(allocationType(type));
        var assigned = convention.getStorageLocations(program, types.toArray(DataType[]::new), true, variadic);
        var inputs = new ArrayList<Argument>(assigned.length - 1);
        for (int i = 1; i < assigned.length; i++) {
            var primary = assigned[i];
            var home = OptionalInt.empty();
            var copy = Optional.<Register>empty();
            if (i <= INTEGER_SLOTS.size()) {
                home = OptionalInt.of(i * slotBytes);
                var floating = program.getRegister(FLOAT_SLOTS.get(i - 1));
                if (variadic && floating != null && primary.isRegisterStorage() &&
                        (floating.equals(primary.getRegister()) || floating.contains(primary.getRegister()))) {
                    copy = Optional.ofNullable(program.getRegister(INTEGER_SLOTS.get(i - 1)));
                }
            }
            inputs.add(new Argument(primary, home, copy));
        }
        return new Layout(assigned[0], inputs);
    }

    // The 12.2 cspec applies its 3/5/6/7-byte indirect rule only to structures.
    // A same-width union follows that rule in Microsoft x64 as well. Only the allocator sees the stand-in.
    private DataType allocationType(DataType formal) {
        DataType type = formal;
        while (type instanceof TypeDef alias) type = alias.getBaseDataType();
        if (type instanceof Union && switch (type.getLength()) { case 3, 5, 6, 7 -> true; default -> false; }) {
            return new StructureDataType("Win64AggregateStorage", type.getLength(), program.getDataTypeManager());
        }
        return formal;
    }

    @Override
    public boolean hasReturnCorrections() { return true; }

    @Override
    public boolean hasCorrectedIndirectCarriers() { return true; }

    @Override
    public Map<Integer, VariableStorage> corrections(Function function, TaskMonitor task, Consumer<String> diagnostic)
            throws CancelledException {
        return resolve(function, task, diagnostic).storage();
    }

    @Override
    public Resolution resolve(Function function, TaskMonitor task, Consumer<String> diagnostic) throws CancelledException {
        task.checkCancelled();
        var unchanged = new Resolution(Map.of(), Set.of());
        if (function.getProgram() != program || function.hasCustomVariableStorage()) return unchanged;
        var model = GhidraParameterAllocation.effectiveCallingConvention(function);
        if (model != convention) return unchanged;
        var resultType = function.getReturn().getFormalDataType();
        boolean affected = allocationType(resultType) != resultType;
        var arguments = new ArrayList<DataType>();
        var parameters = function.getParameters();
        for (var parameter : parameters) {
            task.checkCancelled();
            if (parameter.isAutoParameter()) {
                if (parameter.getAutoParameterType() == AutoParameterType.RETURN_STORAGE_PTR) continue;
                return unchanged;
            }
            var formal = parameter.getFormalDataType();
            arguments.add(formal);
            affected |= allocationType(formal) != formal;
        }
        if (!affected) return unchanged;
        var observedTypes = new ArrayList<DataType>();
        observedTypes.add(resultType);
        observedTypes.addAll(arguments);
        var observed = convention.getStorageLocations(program, observedTypes.toArray(DataType[]::new), true, function.hasVarArgs());
        if (observed.length != parameters.length + 1 || !same(observed[0], function.getReturn().getVariableStorage())) {
            return unchanged;
        }
        var revised = layout(resultType, arguments, function.hasVarArgs());
        int shift = revised.inputs().size() - parameters.length;
        if (shift != 0 && shift != 1) throw new IllegalStateException("Unexpected Windows aggregate allocation");
        var extra = shift == 1 ? revised.inputs().getFirst().primary() : null;
        if (extra != null && (!extra.isAutoStorage() || extra.getAutoParameterType() != AutoParameterType.RETURN_STORAGE_PTR)) {
            throw new IllegalStateException("Missing Windows hidden result pointer");
        }
        var changes = new LinkedHashMap<Integer, VariableStorage>();
        for (int i = 0; i < parameters.length; i++) {
            task.checkCancelled();
            var saved = parameters[i].getVariableStorage();
            if (!same(observed[i + 1], saved)) return unchanged;
            var corrected = revised.inputs().get(i + shift).primary();
            if (!same(saved, corrected)) changes.put(parameters[i].getOrdinal(), corrected);
        }
        if (changes.isEmpty() && extra == null && same(revised.result(), observed[0])) return unchanged;
        diagnostic.accept("Corrected Windows x64 indirect union storage for " + function.getName());
        return new Resolution(changes, Set.of(), revised.result(), extra);
    }

    private static boolean same(VariableStorage first, VariableStorage second) {
        return first.equals(second) && first.isForcedIndirect() == second.isForcedIndirect() &&
            first.getAutoParameterType() == second.getAutoParameterType();
    }

    /** The neutral register map needs the scalar XMM container even when its language parent is a wider vector. */
    public TargetRegisterMap registers(TaskMonitor monitor) throws CancelledException {
        var names = new TreeSet<String>();
        for (var register : program.getLanguage().getRegisters()) {
            monitor.checkCancelled();
            if (register.isBaseRegister()) names.add(register.getName());
        }
        for (int i = 0; i < 16; i++) {
            var register = program.getRegister("XMM" + i);
            if (register != null && register.getBitLength() == 128) names.add(register.getName());
        }
        return new TargetRegisterMap("pe-x86_64", "Windows x64 compiler specification " + convention.getName(), names)
            .withLanguage(program.getLanguageID().getIdAsString());
    }
}
