package ghidradwarfforge;

import java.io.File;
import java.util.Arrays;
import java.util.List;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.util.DefaultLanguageService;

/** Check the recovered input storage of the Windows compiler specification against the compiled call. */
public final class WindowsArm64ParameterSmoke {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("AARCH64:LE:64:v8A"));
        var spec = language.getCompilerSpecByID(new CompilerSpecID("windows"));
        Object owner = new Object();
        var program = new ProgramDB("Windows ARM64 parameter evidence", language, spec, owner);
        try {
            var types = program.getDataTypeManager();
            var integer = new IntegerDataType(types);
            var floating = new DoubleDataType(types);
            var pair = new StructureDataType(new CategoryPath("/fixture"), "FloatPair", 0, types);
            var component = new FloatDataType(types);
            pair.setPackingEnabled(true);
            pair.add(component, "low", null);
            pair.add(component, "high", null);
            var signature = new DataType[] { integer, integer, floating, pair, integer, integer, integer,
                integer, integer, integer, integer, integer };
            var convention = spec.getDefaultCallingConvention();
            var fixed = convention.getStorageLocations(program, signature, true, false);
            if (fixed.length != signature.length) throw new AssertionError("Unexpected ARM64 hidden parameter");
            requireRegister(program, fixed[0], "w0");
            requireRegister(program, fixed[1], "w0");
            requireRegister(program, fixed[2], "d0");
            var pieces = Arrays.stream(fixed[3].getVarnodes()).map(node ->
                program.getLanguage().getRegister(node.getAddress(),node.getSize())).toList();
            if (!pieces.equals(List.of(program.getRegister("s2"), program.getRegister("s1")))) {
                throw new AssertionError("Unexpected HFA locations in most-significant-first storage order: " + pieces);
            }
            for (int index = 4; index <= 10; index++) requireRegister(program, fixed[index], "w" + (index - 3));
            if (!fixed[11].isStackStorage() || fixed[11].getStackOffset() != 0 || fixed[11].size() != 4) {
                throw new AssertionError("Expected the ninth integer at entry SP+0, got " + fixed[11]);
            }
            var variadic = convention.getStorageLocations(program,
                new DataType[] {integer, integer, floating, pair}, true, true);
            requireRegister(program, variadic[1], "w0");
            requireRegister(program, variadic[2], "x1");
            requireRegister(program, variadic[3], "x2");
        }
        finally { program.release(owner); }
        System.out.println("windows-arm64-parameters=PASS");
    }

    private static void requireRegister(ProgramDB program, VariableStorage value, String name) {
        var expected = program.getRegister(name);
        if (expected == null || !value.isRegisterStorage() || !expected.equals(value.getRegister()) ||
                expected.getMinimumByteSize() != value.size()) {
            throw new AssertionError("Expected " + name + ", got " + value);
        }
    }
}
