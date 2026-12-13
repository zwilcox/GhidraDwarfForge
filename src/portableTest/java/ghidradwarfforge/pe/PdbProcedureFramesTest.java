package ghidradwarfforge.pe;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.export.FunctionFrameEvidence;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

final class PdbProcedureFramesTest {
    @Test
    void emitsOnlyExactProcedureExtentsAndPreservesBothKindsOfCallerFrame() {
        long base = 0x400000L;
        long entry = base + 0x1010;
        var header = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(8, 0x1000).putInt(12, 0x1000).putInt(36, 0x60000020);
        var identity = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 0, 1, new byte[0]);
        var context = new PeWriterContext(0x14c, base, identity, List.of(new PeImage.Section(1, header.array())),
            "program", "program.obj", List.of());
        var source = new ExportRequest(List.of(new FunctionSymbol("target", entry, 20)), null, null, "program.pdb.c", null);
        var saved = new FunctionFrameEvidence.Saved("ESI", -8);
        var rows = List.of(new FunctionFrameEvidence.Row(entry, 4, false, 0, List.of()),
            new FunctionFrameEvidence.Row(entry + 3, 16, true, 4, List.of(saved)),
            new FunctionFrameEvidence.Row(entry + 9, 12, false, 4, List.of(saved)));
        var valid = new FunctionFrameEvidence(entry, 20, 8, entry + 2, "ESP", rows);
        var wrongSize = new FunctionFrameEvidence(entry, 19, 8, entry + 2, "ESP", rows);
        var wrongEntry = new FunctionFrameEvidence(entry + 1, 20, 8, entry + 2, "ESP", rows);
        var model = new ExportModel(PeTarget.forMachine(0x14c).describe(base), "x86:LE:32:default", "windows",
            ExportModel.Language.C, source, "__cdecl", List.of(wrongSize, valid, wrongEntry));
        var content = assertDoesNotThrow(() -> PdbSymbolPlan.build(context, model,
            new ExportControl(() -> false, ignored -> {})).content());
        var esp = new PdbContent.Register("ESP", 0, 32);
        var esi = new PdbContent.SavedRegister(new PdbContent.Register("ESI", 0, 32), -8);
        assertEquals(List.of(new PdbContent.FrameData(entry, 20, 8, entry + 2, List.of(
            new PdbContent.FrameRow(entry, esp, 4, List.of(), 0, null),
            new PdbContent.FrameRow(entry + 3, null, 0, List.of(esi), 4, null),
            new PdbContent.FrameRow(entry + 9, esp, 12, List.of(esi), 4, null)))), content.frames());
    }
}
