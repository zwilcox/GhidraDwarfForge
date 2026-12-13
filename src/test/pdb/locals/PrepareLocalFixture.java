// Save the declarations an analyst can identify from the linked fixture's instructions.
// @category DWARF.Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariable;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class PrepareLocalFixture extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 || !List.of("curate", "observe").contains(args[0])) {
            throw new IllegalArgumentException("Expected curate or observe and the linked instruction listing");
        }
        var facts = JsonParser.parseString(Files.readString(Path.of(args[1]))).getAsJsonObject();
        var base = currentProgram.getImageBase();
        long rva = facts.getAsJsonObject("rva").get("track_values").getAsLong();
        var entry = base.addNoWrap(rva);
        Function function = getFunctionAt(entry);
        var body = new AddressSet(entry, base.addNoWrap(facts.get("end").getAsLong() - 1));
        if (function == null || !function.getBody().hasSameAddresses(body)) {
            throw new IllegalStateException("Analyzed function disagrees with the contiguous original instructions");
        }
        for (var value : facts.getAsJsonArray("instructions")) {
            monitor.checkCancelled();
            var instruction = value.getAsJsonObject();
            var address = base.addNoWrap(instruction.get("rva").getAsLong());
            var decoded = getInstructionAt(address);
            if (decoded == null || !HexFormat.of().formatHex(decoded.getBytes()).equals(instruction.get("bytes").getAsString())) {
                throw new IllegalStateException("Instruction changed at " + address);
            }
        }
        int stackStart = Math.toIntExact(facts.get("stackDefinition").getAsLong() - rva);
        int stackOffset = facts.get("stackOffset").getAsInt();
        var update = base.addNoWrap(facts.get("stackUpdate").getAsLong());
        var references = currentProgram.getReferenceManager();
        int registerStart = Math.toIntExact(facts.get("changingDefinition").getAsLong() - rva);
        int registerMove = Math.toIntExact(facts.get("changingMove").getAsLong() - rva);
        int splitStart = Math.toIntExact(Math.max(facts.get("lowDefinition").getAsLong(), facts.get("highDefinition").getAsLong()) - rva);
        var low = currentProgram.getRegister(facts.get("lowRegister").getAsString());
        var high = currentProgram.getRegister(facts.get("highRegister").getAsString());
        if (low == null || high == null || high == low || low.getBitLength() != 32 || high.getBitLength() != 32) {
            throw new IllegalStateException("Expected two distinct 32-bit registers");
        }
        var pair = new VariableStorage(currentProgram, new Varnode(high.getAddress(), 4), new Varnode(low.getAddress(), 4));
        if (args[0].equals("curate")) {
            var manager = currentProgram.getDataTypeManager();
            var integer = new IntegerDataType(manager);
            var words = new StructureDataType(new CategoryPath("/Fixture"), "words", 0, manager);
            words.add(integer, "low", null);
            words.add(integer, "high", null);
            var type = manager.resolve(words, DataTypeConflictHandler.REPLACE_HANDLER);
            var source = SourceType.USER_DEFINED;
            function.setName("track_values", source);
            function.updateFunction(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName(),
                new ReturnParameterImpl(integer, currentProgram), Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                true, source, new ParameterImpl("incoming", integer, currentProgram), new ParameterImpl("increment", integer, currentProgram));
            for (var variable : function.getLocalVariables()) function.removeVariable(variable);
            var stack = (LocalVariable) function.addLocalVariable(
                new LocalVariableImpl("stack_value", integer, stackOffset, currentProgram, source), source);
            stack.setFirstUseOffset(stackStart);
            var write = references.addStackReference(update, 0, stackOffset, RefType.READ_WRITE, source);
            references.setPrimary(write, true);
            function.addLocalVariable(new LocalVariableImpl("changing", registerStart, integer,
                currentProgram.getRegister("EAX"), currentProgram, source), source);
            function.addLocalVariable(new LocalVariableImpl("changing$1", registerMove, integer,
                currentProgram.getRegister("EDX"), currentProgram, source), source);
            function.addLocalVariable(new LocalVariableImpl("split_value", splitStart, type, pair, false, currentProgram, source), source);
        }
        var locals = Arrays.stream(function.getLocalVariables()).collect(java.util.stream.Collectors.toMap(v -> v.getName(), v -> v));
        var updateReference = references.getPrimaryReferenceFrom(update, 0);
        if (updateReference == null || updateReference.getSource() != SourceType.USER_DEFINED ||
                updateReference.getReferenceType() != RefType.READ_WRITE ||
                references.getReferencedVariable(updateReference) != locals.get("stack_value")) {
            throw new IllegalStateException("Saved write does not refer to the curated stack local");
        }
        if (!function.getName().equals("track_values") || function.getParameterCount() != 2 ||
                !function.getParameter(0).getName().equals("incoming") || !function.getParameter(1).getName().equals("increment") ||
                locals.size() != 4 || locals.get("stack_value").getStackOffset() != stackOffset ||
                locals.get("stack_value").getFirstUseOffset() != stackStart ||
                locals.get("changing").getFirstUseOffset() != registerStart || locals.get("changing$1").getFirstUseOffset() != registerMove ||
                !locals.get("changing").getRegister().equals(currentProgram.getRegister("EAX")) ||
                !locals.get("changing$1").getRegister().equals(currentProgram.getRegister("EDX")) ||
                !locals.get("split_value").getVariableStorage().equals(pair) || locals.get("split_value").getFirstUseOffset() != splitStart ||
                !locals.get("split_value").getDataType().getName().equals("words") ||
                locals.values().stream().anyMatch(v -> v.getSource() != SourceType.USER_DEFINED)) {
            throw new IllegalStateException("Saved variable declarations or physical storage differ from the fixture");
        }
        println("Verified the five saved variables and all original instruction boundaries");
    }
}
