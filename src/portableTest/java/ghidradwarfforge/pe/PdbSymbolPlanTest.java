package ghidradwarfforge.pe;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.concurrent.CancellationException;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.export.ExportRequest.PublicName;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ProgramTypeModel.GlobalVariable;
import ghidradwarfforge.types.TypeGraph;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

final class PdbSymbolPlanTest {
    private static final long BASE = 0x140000000L;
    private static final long CODE = BASE + 0x1000;
    private static final long DATA = BASE + 0x3000;
    private static final long ENTRY = CODE + 0x14;

    private PeImage.Section section(int index, int rva, int flags) {
        var header = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(8, 128).putInt(12, rva).putInt(36, flags);
        return new PeImage.Section(index, header.array());
    }

    private PeWriterContext context() {
        var id = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 19, 3, new byte[0]);
        return new PeWriterContext(0x8664, BASE, id,
            List.of(section(1, 0x3000, 0xc0000040), section(2, 0x1000, 0x60000020)),
            "fixture", "fixture.obj", List.of());
    }

    private ExportModel model() {
        var integer = new TypeGraph.TypeRef("int");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        var globals = List.of(new GlobalVariable("value", DATA, 4, integer, false, "analyst", List.of("data")),
            new GlobalVariable("external", 0, 4, integer, true, "analyst"),
            new GlobalVariable("crosses_boundary", DATA + 126, 4, integer, false, "analyst"));
        var types = new ProgramTypeModel(graph, List.of(), globals);
        var function = new FunctionSymbol("entry", ENTRY, List.of(new FunctionRange(CODE + 0x10, 16),
            new FunctionRange(CODE + 0x40, 8)), List.of("code"));
        var aliases = List.of(new PublicName("exported_entry", ENTRY, true), new PublicName("exported_entry", ENTRY, true),
            new PublicName("datum", DATA, false), new PublicName("invalid_code", DATA, true));
        var program = new ExportRequest(List.of(new FunctionSymbol("bad_entry", DATA, 8), function),
            null, types, "fixture.pdb.c", null, aliases);
        return new ExportModel(PeTarget.forMachine(0x8664).describe(BASE), "x86:LE:64:default", "windows",
            ExportModel.Language.CXX, program);
    }

    @Test
    void mapsNamesUsingTheOriginalSectionOrderAndOnlyTheDefensibleEntryRange() {
        var context = context();
        var plan = PdbSymbolPlan.build(context, model(), new ExportControl(() -> false, ignored -> { }));
        var payload = plan.content();
        var module = payload.modules().getFirst();
        assertEquals(PdbContent.Language.CXX, module.language());
        assertEquals(List.of(new PdbContent.Procedure("code::entry", true, ENTRY, 12)), module.procedures());
        assertEquals(List.of(new PdbContent.Data("data::value", true, DATA)), module.data());
        assertEquals(List.of(new PdbContent.Public("exported_entry", ENTRY, true),
            new PdbContent.Public("datum", DATA, false)), payload.publics());
        assertArrayEquals(context.sections().getFirst().headerBytes(), payload.sections().getFirst().header());
        assertArrayEquals(context.sections().getLast().headerBytes(), payload.sections().getLast().header());
        assertEquals(1, plan.inventory().functions());
        assertEquals(1, plan.inventory().globals());
        var omissions = plan.inventory().omissions().stream().map(o -> o.name() + "/" + o.reason()).sorted().toList();
        assertEquals(List.of("bad_entry/UNMAPPED_PROCEDURE", "code::entry/SEPARATE_CODE_RANGE",
            "code::entry/SEPARATE_CODE_RANGE", "crosses_boundary/UNMAPPED_GLOBAL", "external/DECLARATION_ONLY",
            "int/NAMES_ONLY_PDB", "invalid_code/UNMAPPED_PUBLIC_ADDRESS"), omissions);
    }

    @Test
    void cancellationAbandonsAnIncompletePlan() {
        int[] visits = {0};
        assertThrows(CancellationException.class, () -> PdbSymbolPlan.build(context(), model(),
            new ExportControl(() -> ++visits[0] == 4, ignored -> { })));
    }
}
