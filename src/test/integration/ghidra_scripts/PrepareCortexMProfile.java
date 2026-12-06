// Analyst curation for one raw Cortex-M profile fixture: compiler-derived names,
// bodies, signatures, data and one architecturally read-only MMIO register.
// @category DWARF.Tests
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnionDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;

public class PrepareCortexMProfile extends HeadlessScript {
    @Override
    protected void run() throws Exception {
        if (getScriptArgs().length != 3) {
            throw new IllegalArgumentException("curation.json receipt.json mmio-selection.json");
        }
        var manifest = new Gson().fromJson(Files.readString(Path.of(getScriptArgs()[0])), JsonObject.class);
        if (!currentProgram.getLanguageID().toString().equals(manifest.get("language").getAsString()) ||
                !currentProgram.getCompilerSpec().getCompilerSpecID().toString().equals("default")) {
            throw new IllegalArgumentException("program language or compiler spec differs from the fixture profile");
        }
        // Analysis has finished; keep later propagation from replacing curated bodies.
        enableHeadlessAnalysis(false);
        var manager = currentProgram.getFunctionManager();
        var listing = currentProgram.getListing();
        var rows = new LinkedHashMap<Address, JsonObject>();
        for (var element : manifest.getAsJsonArray("functions")) {
            var row = element.getAsJsonObject();
            rows.put(toAddr(row.get("entry").getAsLong()), row);
        }
        // Remove functions analysis created at addresses the analyst did not identify.
        var extra = new ArrayList<Address>();
        for (var function : manager.getFunctions(true)) {
            if (!rows.containsKey(function.getEntryPoint())) extra.add(function.getEntryPoint());
        }
        for (var entry : extra) manager.removeFunction(entry);
        // The compiler's Thumb mapping bounds each function. Its body is the
        // code reachable from the entry inside that bound, as Ghidra's own
        // function bodies are; unreachable alignment padding is not code.
        var code = new AddressSet();
        var bodies = new HashMap<Address, AddressSet>();
        int padding = 0;
        for (var entry : rows.keySet()) {
            var bound = new AddressSet();
            for (var item : rows.get(entry).getAsJsonArray("ranges")) {
                var range = item.getAsJsonArray();
                bound.add(toAddr(range.get(0).getAsLong()), toAddr(range.get(1).getAsLong() - 1));
            }
            var body = flowBody(entry, bound);
            padding += requirePadding(bound.subtract(body));
            bodies.put(entry, body);
            code.add(body);
        }
        // Decoded bytes outside the reachable compiler code are not code.
        int cleared = 0;
        for (var instruction : listing.getInstructions(true)) {
            if (!code.contains(instruction.getMinAddress(), instruction.getMaxAddress())) cleared++;
        }
        for (var range : currentProgram.getMemory().getLoadedAndInitializedAddressSet().subtract(code)) {
            listing.clearCodeUnits(range.getMinAddress(), range.getMaxAddress(), false);
        }
        var mode = currentProgram.getRegister("TMode");
        for (var instruction : listing.getInstructions(code, true)) {
            if (!BigInteger.ONE.equals(currentProgram.getProgramContext().getValue(mode,
                    instruction.getAddress(), false))) {
                throw new AssertionError("non-Thumb instruction at " + instruction.getAddress());
            }
        }
        var covered = new AddressSet();
        for (var instruction : listing.getInstructions(code, true)) {
            covered.add(instruction.getMinAddress(), instruction.getMaxAddress());
        }
        if (!covered.equals(code)) throw new AssertionError("reachable code is not fully decoded");
        for (var entry : rows.keySet()) {
            var function = manager.getFunctionAt(entry);
            if (function == null) throw new AssertionError("missing function " + rows.get(entry).get("name"));
            function.setBody(bodies.get(entry));
            function.setThunkedFunction(null);
        }
        var types = currentProgram.getDataTypeManager();
        var category = new CategoryPath("/CortexMProfile");
        var unsigned = types.resolve(new UnsignedIntegerDataType(types), DataTypeConflictHandler.REPLACE_HANDLER);
        var pairLayout = new StructureDataType(category, "profile_pair", 0, types);
        pairLayout.add(IntegerDataType.dataType, "left", null);
        pairLayout.add(IntegerDataType.dataType, "right", null);
        var pair = types.resolve(pairLayout, DataTypeConflictHandler.REPLACE_HANDLER);
        Map<String, DataType> named = Map.of("void", DataType.VOID, "int", IntegerDataType.dataType,
            "uint", unsigned, "float", FloatDataType.dataType, "double", DoubleDataType.dataType,
            "pair", pair, "pair*", new PointerDataType(pair, types));
        var records = new ArrayList<Map<String, Object>>();
        for (var entry : rows.keySet()) {
            var row = rows.get(entry);
            String name = row.get("name").getAsString();
            var function = manager.getFunctionAt(entry);
            function.setName(name, SourceType.USER_DEFINED);
            var parameters = new ArrayList<Parameter>();
            for (var element : row.getAsJsonArray("parameters")) {
                var parameter = element.getAsJsonObject();
                parameters.add(new ParameterImpl(parameter.get("name").getAsString(),
                    named.get(parameter.get("type").getAsString()), currentProgram));
            }
            function.updateFunction(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName(),
                new ReturnParameterImpl(named.get(row.get("returnType").getAsString()), currentProgram),
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                parameters.toArray(Parameter[]::new));
            function.setNoReturn(row.get("noReturn").getAsBoolean());
            if (!function.getBody().equals(bodies.get(entry))) throw new AssertionError("body changed: " + name);
            // Ghidra's default ARM prototype must assign the AAPCS32 registers
            // the compiler used; the fixture's storage is not overridden.
            var storage = new ArrayList<String>();
            for (var parameter : function.getParameters()) storage.add(parameter.getVariableStorage().toString());
            var expected = new ArrayList<String>();
            row.getAsJsonArray("storage").forEach(item -> expected.add(item.getAsString()));
            if (!storage.equals(expected)) throw new AssertionError(name + " storage " + storage + " != " + expected);
            String returned = function.getReturn().getVariableStorage().toString();
            if (!returned.equals(row.get("returnStorage").getAsString())) {
                throw new AssertionError(name + " return storage " + returned);
            }
            records.add(Map.of("name", name, "entry", entry.getOffset(), "storage", storage,
                "returnStorage", returned, "signature", function.getSignature().getPrototypeString()));
        }
        for (var element : manifest.getAsJsonArray("literalPools")) {
            var range = element.getAsJsonArray();
            long start = range.get(0).getAsLong();
            long end = range.get(1).getAsLong();
            if ((start & 3) != 0 || (end - start) % 4 != 0 || end <= start) {
                throw new AssertionError("invalid fixture literal pool");
            }
            createData(toAddr(start), new ArrayDataType(unsigned, Math.toIntExact((end - start) / 4), 4));
        }
        var vectors = manifest.getAsJsonObject("vectors");
        var table = toAddr(vectors.get("address").getAsLong());
        int count = vectors.get("count").getAsInt();
        listing.clearCodeUnits(table, table.add(count * 4L - 1), false);
        createData(table, new ArrayDataType(unsigned, count, 4));
        createLabel(table, "profile_vectors", true, SourceType.USER_DEFINED);
        for (var element : manifest.getAsJsonArray("objects")) {
            var row = element.getAsJsonObject();
            var type = named.get(row.get("type").getAsString());
            if (type.getLength() != row.get("size").getAsInt()) throw new AssertionError("object size: " + row);
            var address = toAddr(row.get("address").getAsLong());
            DataUtilities.createData(currentProgram, address, type, type.getLength(),
                DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
            currentProgram.getSymbolTable().createLabel(address, row.get("name").getAsString(),
                SourceType.USER_DEFINED).setPrimary();
        }
        String selection = mmio(manifest.getAsJsonObject("mmio"), category, unsigned);
        Files.writeString(Path.of(getScriptArgs()[2]), selection);
        runScript("GhidraDwarfForgeMmioProfile.java", new String[] {getScriptArgs()[2]});
        Files.writeString(Path.of(getScriptArgs()[1]), new GsonBuilder().setPrettyPrinting().create().toJson(Map.of(
            "status", "PASS_CURATED_CORTEX_M_PROFILE", "language", currentProgram.getLanguageID().toString(),
            "functions", records, "removedFunctions", extra.size(), "clearedInstructions", cleared,
            "paddingBytes", padding)) + "\n");
        println("cortex-m-profile-curation=PASS functions=" + records.size() + " removed=" + extra.size() +
            " cleared=" + cleared + " padding=" + padding);
    }

    /** Thumb instructions reachable from the entry; every non-call successor must stay in the bound. */
    private AddressSet flowBody(Address entry, AddressSet bound) throws Exception {
        var listing = currentProgram.getListing();
        var body = new AddressSet();
        var pending = new ArrayDeque<Address>();
        pending.push(entry);
        while (!pending.isEmpty()) {
            var at = pending.pop();
            if (body.contains(at)) continue;
            if (!bound.contains(at)) throw new AssertionError("flow leaves the compiler Thumb mapping at " + at);
            var instruction = listing.getInstructionAt(at);
            if (instruction == null) {
                new DisassembleCommand(at, bound, false).applyTo(currentProgram, monitor);
                instruction = listing.getInstructionAt(at);
            }
            if (instruction == null || !bound.contains(instruction.getMinAddress(), instruction.getMaxAddress())) {
                throw new AssertionError("undecodable compiler Thumb mapping at " + at);
            }
            body.add(instruction.getMinAddress(), instruction.getMaxAddress());
            if (instruction.hasFallthrough()) pending.push(instruction.getFallThrough());
            if (!instruction.getFlowType().isCall()) {
                for (var target : instruction.getFlows()) pending.push(target);
            }
        }
        return body;
    }

    /** Excluded compiler code bytes must be Thumb NOP padding (BF00, or 46C0 MOV R8,R8). */
    private int requirePadding(AddressSet excluded) throws Exception {
        int bytes = 0;
        for (var range : excluded) {
            if (range.getLength() % 2 != 0) throw new AssertionError("odd unreachable code range " + range);
            for (var at = range.getMinAddress(); range.contains(at); at = at.add(2)) {
                int halfword = Short.toUnsignedInt(currentProgram.getMemory().getShort(at));
                if (halfword != 0xbf00 && halfword != 0x46c0) {
                    throw new AssertionError("unreachable compiler code at " + at + " is not alignment padding");
                }
                bytes += 2;
                if (at.equals(range.getMaxAddress().subtract(1))) break;
            }
        }
        return bytes;
    }

    /** SCB CPUID is read-only and has no read side effects in ARMv6-M, ARMv7-M and ARMv8-M. */
    private String mmio(JsonObject request, CategoryPath category, DataType unsigned) throws Exception {
        var types = currentProgram.getDataTypeManager();
        var address = toAddr(request.get("address").getAsLong());
        var block = currentProgram.getMemory().createUninitializedBlock("system-control-cpuid", address, 4, false);
        block.setPermissions(true, false, false);
        block.setVolatile(true);
        var fields = new StructureDataType(category, "CpuidBits", 0, types);
        fields.setPackingEnabled(true);
        fields.addBitField(unsigned, 4, "revision", null);
        fields.addBitField(unsigned, 12, "partno", null);
        fields.addBitField(unsigned, 4, "architecture", null);
        fields.addBitField(unsigned, 4, "variant", null);
        fields.addBitField(unsigned, 8, "implementer", null);
        var union = new UnionDataType(category, "CpuidRegister", types);
        union.add(unsigned, "raw", null);
        union.add(fields, "bits", null);
        var type = types.resolve(union, DataTypeConflictHandler.REPLACE_HANDLER);
        if (type.getLength() != 4) throw new AssertionError("unexpected CPUID register layout");
        DataUtilities.createData(currentProgram, address, type, 4, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        currentProgram.getSymbolTable().createLabel(address, "scb_cpuid", SourceType.USER_DEFINED).setPrimary();
        var selection = Map.of("schema", 1, "language", currentProgram.getLanguageID().getIdAsString(),
            "architecture", request.get("architecture").getAsString(),
            "transport", Map.of("id", request.get("transport").getAsString(),
                "evidence", request.get("evidence").getAsString()),
            "registers", List.of(Map.of("name", "cpuid", "address", address.toString(true),
                "runtime_address", "0x" + Long.toHexString(address.getOffset()), "width", 4, "read_effect", "none",
                "views", List.of(
                    Map.of("name", "register", "datatype", type.getPathName(), "offset", 0,
                        "qualifiers", List.of("const", "volatile")),
                    Map.of("name", "scalar", "datatype", unsigned.getPathName(), "offset", 0,
                        "qualifiers", List.of("volatile"))))));
        if (block.isInitialized()) throw new AssertionError("peripheral contents must remain unknown");
        return new Gson().toJson(selection);
    }
}
