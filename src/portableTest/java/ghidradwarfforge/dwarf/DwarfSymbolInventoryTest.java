package ghidradwarfforge.dwarf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.CancellationException;
import org.junit.jupiter.api.Test;

import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;

final class DwarfSymbolInventoryTest {
    @Test
    void reportsActualDeclarationsAndTheirMissingFields() {
        var symbol = new FunctionSymbol("real", 100, 4);
        var failed = new FunctionSymbol("failed", 200, 8);
        var source = SyntheticSourceFile.build("module", "test", List.of(
            new SyntheticSourceFile.FunctionText("real", 100, "void real() {}", null),
            new SyntheticSourceFile.FunctionText("failed", 200, null, "decompiler timeout")));
        var lines = Dwarf5LineTable.buildWithPlan("unit.c", ".", 8, ByteOrder.LITTLE_ENDIAN,
            List.of(symbol, failed), source.mappedLines());
        var types = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        var type = new TypeGraph.TypeRef("int");
        var missing = new ExportEmission.NoLocation("UNASSIGNED", "no proven register or stack location");
        var param = new ExportEmission.VariableEmission(ExportEmission.Kind.PARAMETER, 0, "", "", "",
            type, false, false, missing);
        var local = new ExportEmission.VariableEmission(ExportEmission.Kind.LOCAL, -1, "block.temp", "temp", "block",
            type, false, false, missing);
        var actual = new ExportEmission(types, Map.of("int", List.of()), lines, List.of(
            new ExportEmission.FunctionEmission(symbol, null, List.of(param, local)),
            new ExportEmission.FunctionEmission(failed, null, List.of())));
        var retained = new ProgramTypeModel(types, List.of(), List.of(
            new ProgramTypeModel.GlobalVariable("global", 0x2000, 4, type, false, "USER_DEFINED")));
        var inventory = DwarfSymbolInventory.from(actual, retained, source, new ExportControl(() -> false, ignored -> { }));
        assertEquals(2, inventory.functions());
        assertEquals(1, inventory.globals());
        assertEquals(1, inventory.parameters());
        assertEquals(1, inventory.locals());
        assertEquals(0, inventory.functionStatics());
        assertEquals(List.of(
            new ExportInventory.Omission("parameter[0]", OptionalLong.of(100), "location", "UNASSIGNED", missing.diagnostic()),
            new ExportInventory.Omission("block.temp", OptionalLong.of(100), "location", "UNASSIGNED", missing.diagnostic()),
            new ExportInventory.Omission("failed", OptionalLong.of(200), "source", "DECOMPILATION_FAILED", "decompiler timeout")),
            inventory.omissions());
        assertThrows(CancellationException.class, () -> DwarfSymbolInventory.from(actual, retained, source,
            new ExportControl(() -> true, ignored -> { })));
    }
}
