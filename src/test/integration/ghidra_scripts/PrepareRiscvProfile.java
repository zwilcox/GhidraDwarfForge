// Curates the RISC-V profile fixture from independent compiler symbol addresses.
// Signatures use Ghidra's dynamic storage; the script then requires that the
// selected compiler specification agrees with the RISC-V psABI registers.
// @category DWARF.Tests

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.GhidraImageBase;

public class PrepareRiscvProfile extends GhidraScript {
    private final Map<String, Long> labels = new LinkedHashMap<>();
    private final List<String> storage = new ArrayList<>();

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("expected labels-file");
        }
        String language = currentProgram.getLanguageID().getIdAsString();
        String compiler = currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString();
        int pointerBytes = currentProgram.getDefaultPointerSize();
        String expectedLanguage = "RISCV:LE:" + (pointerBytes * 8) + ":default";
        if (!expectedLanguage.equals(language) || !"gcc".equals(compiler)) {
            throw new IllegalStateException("unexpected RISC-V profile " + language + "/" + compiler);
        }
        long delta = AddressNormalizer.rebaseDelta(currentProgram.getImageBase().getOffset(),
            GhidraImageBase.originalImageBase(currentProgram));
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] parts = line.trim().split(" ");
            if (parts.length == 2) {
                labels.put(parts[0], Math.addExact(Long.decode(parts[1]), delta));
            }
        }
        var manager = currentProgram.getDataTypeManager();
        DataType intType = new IntegerDataType(manager);
        DataType floatType = new FloatDataType(manager);
        DataType doubleType = new DoubleDataType(manager);
        var pair = new StructureDataType("rv_pair", 0, manager);
        pair.add(intType, "left", null);
        pair.add(intType, "right", null);
        DataType pairType = manager.addDataType(pair, null);
        DataType pairPointer = new PointerDataType(pairType, pointerBytes, manager);

        function("rv_combine", intType, new String[] { "left", "right" },
            new DataType[] { intType, intType }, new String[] { "a0", "a1" });
        function("rv_scale", doubleType, new String[] { "value", "factor" },
            new DataType[] { doubleType, floatType }, new String[] { "fa0", "fa1" });
        function("rv_average", floatType, new String[] { "pair" },
            new DataType[] { pairPointer }, new String[] { "a0" });
        function("rv_count_down", intType, new String[] { "start" },
            new DataType[] { intType }, new String[] { "a0" });
        function("main", intType, new String[0], new DataType[0], new String[0]);

        global("rv_int_sink", intType);
        global("rv_float_sink", floatType);
        global("rv_double_sink", doubleType);
        global("rv_pair_global", pairType);
        println("riscv-profile-curation=PASS language=" + language + " compiler=" + compiler +
            " functions=5 globals=4 storage=" + String.join(",", storage));
    }

    private Address labeled(String name) {
        Long offset = labels.get(name);
        if (offset == null) {
            throw new IllegalStateException("missing compiler label " + name);
        }
        return toAddr(offset);
    }

    private void function(String name, DataType returnType, String[] names, DataType[] types,
            String[] expectedRegisters) throws Exception {
        Address entry = labeled(name);
        Function function = getFunctionAt(entry);
        if (function == null) {
            function = createFunction(entry, name);
        }
        if (function == null) {
            throw new IllegalStateException("Ghidra did not create " + name);
        }
        function.setName(name, SourceType.USER_DEFINED);
        function.setCallingConvention(Function.DEFAULT_CALLING_CONVENTION_STRING);
        ParameterImpl[] parameters = new ParameterImpl[names.length];
        for (int index = 0; index < names.length; index++) {
            parameters[index] = new ParameterImpl(names[index], types[index], currentProgram,
                SourceType.USER_DEFINED);
        }
        function.updateFunction(Function.DEFAULT_CALLING_CONVENTION_STRING,
            new ReturnParameterImpl(returnType, currentProgram),
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
            parameters);
        var actual = function.getParameters();
        if (actual.length != expectedRegisters.length || function.hasCustomVariableStorage()) {
            throw new AssertionError(name + " parameter storage was not assigned dynamically");
        }
        for (int index = 0; index < actual.length; index++) {
            var register = actual[index].getRegister();
            if (register == null || !register.getName().equals(expectedRegisters[index]) ||
                    actual[index].getVariableStorage().getVarnodeCount() != 1) {
                throw new AssertionError(name + "::" + names[index] + " storage " +
                    actual[index].getVariableStorage() + " disagrees with psABI register " +
                    expectedRegisters[index]);
            }
            storage.add(name + "::" + names[index] + "=" + actual[index].getVariableStorage());
        }
        println("riscv-profile-function=" + name + " body=" + function.getBody());
    }

    private void global(String name, DataType type) throws Exception {
        Address address = labeled(name);
        DataUtilities.createData(currentProgram, address, type, type.getLength(),
            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        currentProgram.getSymbolTable().createLabel(address, name, SourceType.USER_DEFINED).setPrimary();
    }
}
