// Recreate the analyst's types in the saved fixture using the original's independently linked addresses.
//@category Tests
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.targets.WindowsX64CallingConvention;

public class ApplyWindowsTypes extends GhidraScript {
    private final CategoryPath category = new CategoryPath("/WindowsFixture");
    private JsonObject facts;
    private DataTypeManager manager;

    private StructureDataType structure(String name) {
        var value = new StructureDataType(category, name, 0, manager);
        value.setPackingEnabled(true);
        return value;
    }

    private ArrayDataType bytes(int count) {
        var element = new UnsignedCharDataType(manager);
        return new ArrayDataType(element, count, element.getLength(), manager);
    }

    private void signature(String name, DataType result, boolean varargs, ParameterDefinition... arguments)
            throws Exception {
        long rva = facts.getAsJsonObject("functions").getAsJsonObject(name).get("rva").getAsLong();
        var address = currentProgram.getImageBase().addNoWrap(rva);
        var function = getFunctionAt(address);
        if (function == null) throw new IllegalStateException("Missing analyzed function " + name + " at " + address);
        var params = new ParameterImpl[arguments.length];
        for (int i = 0; i < arguments.length; i++) {
            params[i] = new ParameterImpl(arguments[i].getName(), arguments[i].getDataType(), currentProgram);
        }
        function.setName("curated_" + name, SourceType.USER_DEFINED);
        function.updateFunction(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName(),
            new ReturnParameterImpl(result, currentProgram), Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
            true, SourceType.USER_DEFINED, params);
        function.setVarArgs(varargs);
        if (function.getParameterCount() - function.getAutoParameterCount() != arguments.length ||
                function.hasVarArgs() != varargs) throw new IllegalStateException("Incorrect saved signature for " + name);
    }

    private ParameterDefinition arg(String name, DataType type) {
        return new ParameterDefinitionImpl(name, type, null);
    }

    @Override
    protected void run() throws Exception {
        facts = JsonParser.parseString(Files.readString(Path.of(getScriptArgs()[0]))).getAsJsonObject();
        manager = currentProgram.getDataTypeManager();
        if (!currentProgram.getName().equals("types.exe") ||
                currentProgram.getImageBase().getOffset() != facts.get("preferredBase").getAsLong()) {
            throw new IllegalArgumentException("Expected the x64 Windows type fixture at its preferred image base");
        }
        var integer = new IntegerDataType(manager);
        var uint = new UnsignedIntegerDataType(manager);
        var ushort = new UnsignedShortDataType(manager);
        var wide = new LongLongDataType(manager);
        var color = new EnumDataType(category, "Color", ushort.getLength(), manager);
        color.add("Red", 3);
        color.add("Blue", 11);
        var word = new UnionDataType(category, "Word", manager);
        word.setPackingEnabled(true);
        word.add(uint, "whole", null);
        word.add(bytes(4), "bytes", null);
        var flags = structure("Flags");
        flags.addBitField(uint, 1, "enabled", null);
        flags.addBitField(uint, 3, "mode", null);
        flags.addBitField(uint, 12, "count", null);
        var chain = structure("Chain");
        chain.add(new LongDataType(manager), "value", null);
        chain.add(new WideCharDataType(manager), "wide", null);
        chain.add(color, "color", null);
        chain.add(flags, "flags", null);
        chain.add(word, "word", null);
        chain.add(bytes(3), "bytes", null);
        var node = new PointerDataType(chain, manager);
        chain.add(node, "next", null);
        var callback = new FunctionDefinitionDataType(category, "ScoreSignature", manager);
        callback.setReturnType(integer);
        callback.setArguments(arg("node", node), arg("extra", ushort));
        chain.add(new TypedefDataType(category, "Callback", new PointerDataType(callback, manager), manager), "callback", null);
        DataType savedChain = manager.resolve(chain, DataTypeConflictHandler.REPLACE_HANDLER);
        var address = currentProgram.getImageBase().addNoWrap(facts.getAsJsonObject("globals").get("chain").getAsLong());
        DataUtilities.createData(currentProgram, address, savedChain, savedChain.getLength(),
            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        currentProgram.getSymbolTable().createLabel(address, "curated_chain", SourceType.USER_DEFINED).setPrimary();
        var pair = structure("Pair");
        pair.add(wide, "first", null);
        pair.add(wide, "second", null);
        var triple = structure("Triple");
        triple.add(bytes(3), "raw", null);
        var small = structure("Small");
        small.add(uint, "value", null);
        var oddUnion = new UnionDataType(category, "OddUnion", manager);
        oddUnion.setPackingEnabled(true);
        oddUnion.add(bytes(3), "raw", null);
        var boxed = structure("FloatBox");
        boxed.add(new FloatDataType(manager), "value", null);
        var savedNode = new PointerDataType(savedChain, manager);
        signature("score", integer, false, arg("node", savedNode), arg("extra", ushort));
        signature("mixed", wide, false, arg("first", integer), arg("second", new DoubleDataType(manager)),
            arg("third", savedNode), arg("fourth", new FloatDataType(manager)), arg("fifth", wide));
        signature("transform", pair, false, arg("input", pair), arg("increment", integer));
        signature("aggregate_arguments", uint, false, arg("word", small), arg("bytes", triple), arg("add", integer));
        signature("variadic_probe", integer, true, arg("count", integer));
        signature("entry", integer, false);
        signature("copy_odd", oddUnion, false, arg("input", oddUnion), arg("increment", integer));
        signature("box_float", boxed, false, arg("input", boxed), arg("increment", new FloatDataType(manager)));
        var pe = PeImage.read(Path.of(currentProgram.getExecutablePath()), monitor::isCancelled);
        var convention = WindowsX64CallingConvention.forProgram(currentProgram, pe).orElseThrow();
        var real = new DoubleDataType(manager);
        var floating = new FloatDataType(manager);
        var mixed = convention.layout(wide, List.of(integer, real, savedNode, floating, wide), false);
        if (mixed.inputs().get(4).primary().getStackOffset() != 40 ||
                mixed.inputs().get(4).reservedHomeOffset().isPresent()) {
            throw new IllegalStateException("Incorrect first stack argument");
        }
        for (int index = 0; index < 4; index++) {
            var slot = mixed.inputs().get(index);
            if (slot.reservedHomeOffset().orElseThrow() != (1 + index) * manager.getDataOrganization().getPointerSize() ||
                    slot.variadicCopy().isPresent()) throw new IllegalStateException("Incorrect fixed entry slot");
        }
        var varargs = convention.layout(integer, List.of(integer, real, integer), true);
        var copy = varargs.inputs().get(1).variadicCopy().orElseThrow();
        if (!copy.equals(currentProgram.getRegister("RDX")) ||
                varargs.inputs().get(0).variadicCopy().isPresent() || varargs.inputs().get(2).variadicCopy().isPresent()) {
            throw new IllegalStateException("Incorrect register copy for the variadic floating argument");
        }
        var returned = convention.layout(pair, List.of(pair, integer), false);
        if (returned.inputs().size() != 3 || !returned.inputs().get(0).primary().isAutoStorage() ||
                !returned.inputs().get(1).primary().isForcedIndirect()) {
            throw new IllegalStateException("Incorrect hidden-result or by-reference parameter for Pair");
        }
        var odd = convention.layout(oddUnion, List.of(oddUnion, integer), false);
        if (odd.inputs().size() != 3 || !odd.result().isForcedIndirect() ||
                !odd.inputs().get(0).primary().isAutoStorage() || !odd.inputs().get(1).primary().isForcedIndirect() ||
                !odd.inputs().get(1).primary().getRegister().equals(currentProgram.getRegister("RDX"))) {
            throw new IllegalStateException("Incorrect three-byte union return pointer or by-reference parameter");
        }
        var unionFunction = getFunctionAt(currentProgram.getImageBase().add(
            facts.getAsJsonObject("functions").getAsJsonObject("copy_odd").get("rva").getAsLong()));
        var correction = convention.resolve(unionFunction, monitor, this::println);
        if (correction.addedReturnPointer() == null || correction.storage().size() != 2) {
            throw new IllegalStateException("Computed union correction missing from the saved-function path");
        }
        unionFunction.setCustomVariableStorage(true);
        var explicit = convention.resolve(unionFunction, monitor, this::println);
        if (explicit.addedReturnPointer() != null || !explicit.storage().isEmpty()) {
            throw new IllegalStateException("An explicit analyst storage mapping was replaced");
        }
        unionFunction.setCustomVariableStorage(false);
        if (!convention.registers(monitor).registerNames().contains("XMM1")) {
            throw new IllegalStateException("Missing logical SIMD register");
        }
        println("Saved the typed x64 fixture and eight analyst signatures");
    }
}
