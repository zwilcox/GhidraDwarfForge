// Preserve the linked hot and cold fragments as one curated function.
//@category Tests
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class PrepareSplitBody extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var anchors = JsonParser.parseString(Files.readString(Path.of(getScriptArgs()[0]))).getAsJsonObject();
        var base = currentProgram.getImageBase();
        var hot = base.addNoWrap(anchors.get("split_body").getAsLong());
        var hotEnd = base.addNoWrap(anchors.get("hot_end").getAsLong());
        var cold = base.addNoWrap(anchors.get("cold_start").getAsLong());
        var coldEnd = base.addNoWrap(anchors.get("cold_end").getAsLong());
        var gap = base.addNoWrap(anchors.get("gap_control").getAsLong());
        if (!(hot.compareTo(hotEnd) < 0 && hotEnd.compareTo(gap) <= 0 && gap.compareTo(cold) < 0
                && cold.compareTo(coldEnd) < 0)) {
            throw new AssertionError("The original PE must contain two ordered fragments and a function between them");
        }
        for (Address entry : List.of(hot, gap, cold)) {
            disassemble(entry);
        }
        var body = new AddressSet(hot, hotEnd.previous());
        body.add(cold, coldEnd.previous());
        var manager = currentProgram.getFunctionManager();
        var overlaps = manager.getFunctionsOverlapping(body);
        var interior = new ArrayList<Address>();
        while (overlaps.hasNext()) {
            var other = overlaps.next();
            if (other.getEntryPoint().equals(hot)) {
                continue;
            }
            if (!other.getEntryPoint().equals(cold) || !body.contains(other.getBody())) {
                throw new AssertionError("Unexpected overlapping function: " + other);
            }
            interior.add(other.getEntryPoint());
        }
        for (Address entry : interior) {
            manager.removeFunction(entry);
        }
        var branch = getInstructionAt(base.addNoWrap(anchors.get("jump").getAsLong()));
        if (branch == null) {
            throw new AssertionError("Expected the linked direct jump in the hot fragment");
        }
        // The analyzer can classify an unconditional jump to a discovered entry as a tail call.
        branch.setFlowOverride(FlowOverride.NONE);
        if (!branch.getFlowType().isJump() || !List.of(branch.getFlows()).equals(List.of(cold))) {
            throw new AssertionError("The saved branch does not reach the independently linked cold fragment");
        }
        var function = getFunctionAt(hot);
        if (function == null) {
            function = createFunction(hot, "split_body");
        }
        var control = getFunctionAt(gap);
        if (control == null) {
            control = createFunction(gap, "gap_control");
        }
        if (function == null || control == null) {
            throw new AssertionError("Missing fixture procedure or gap control");
        }
        function.setBody(body);
        function.setName("curated_split_body", SourceType.USER_DEFINED);
        var types = currentProgram.getDataTypeManager();
        var integer = new IntegerDataType(types);
        var pointer = PointerDataType.getPointer(integer, types);
        function.updateFunction("__fastcall", new ReturnParameterImpl(integer, currentProgram),
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
            new ParameterImpl("values", pointer, currentProgram));
        if (function.getBody().getNumAddressRanges() != 2 || function.getBody().contains(gap)) {
            throw new AssertionError("Fixture lost its separated code or included its gap");
        }
        println("Saved two independently addressed fragments for curated_split_body");
    }
}
