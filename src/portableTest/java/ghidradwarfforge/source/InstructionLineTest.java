package ghidradwarfforge.source;

import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;

import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class InstructionLineTest {
    private static final long BASE = 0xffff_ffff_8000_1000L;
    private static final FunctionSymbol OWNER = new FunctionSymbol("recovered", BASE,
        List.of(new FunctionRange(BASE, 12), new FunctionRange(BASE + 32, 8)));
    private static final FunctionSymbol FAILED = new FunctionSymbol("failed", BASE + 64, 8);

    private SyntheticSourceFile input() {
        return SyntheticSourceFile.build("fixture", "x86:LE:64:default", List.of(
            new SyntheticSourceFile.FunctionText(OWNER.name(), BASE,
                "int recovered(void) {\n    int first = observed;\n    return first + observed;\n}", null, List.of(
                    new SyntheticSourceFile.RelativeLine(2, List.of(BASE + 2, BASE + 7, BASE + 11, BASE + 16)),
                    new SyntheticSourceFile.RelativeLine(3, List.of(BASE + 2, BASE + 6, BASE + 33)))),
            new SyntheticSourceFile.FunctionText(FAILED.name(), FAILED.address(), null, "no decompiler result")));
    }

    @Test
    void retainsOnlyDecodedTokenIntervalsInsideTheirOriginalBodyRange() {
        var source = input();
        int first = source.functions().getFirst().startLine();
        assertTrue(source.mappedLines().stream().anyMatch(line -> line.addresses().contains(BASE)));
        var rows = InstructionLine.fromTokens(source, List.of(OWNER, FAILED), address -> switch ((int)(address - BASE)) {
            case 2, 11, 16 -> 3;
            case 6, 33 -> 2;
            default -> 0;
        }, () -> false);
        assertEquals(List.of(new InstructionLine(OWNER, BASE + 2, 3, first + 1),
            new InstructionLine(OWNER, BASE + 6, 2, first + 2),
            new InstructionLine(OWNER, BASE + 33, 2, first + 2)), rows);
        assertThrows(UnsupportedOperationException.class, rows::clear);
        // A failed function may have a diagnostic comment but can never own a mapped instruction.
        var failed = source.functions().getLast();
        var invalid = new SyntheticSourceFile(source.utf8(), source.functions(), source.mappedLines(),
            List.of(new SyntheticSourceFile.FunctionTokens("failed", FAILED.address(),
                List.of(new SyntheticSourceFile.SourceLine(failed.startLine(), List.of(FAILED.address()))))));
        assertTrue(InstructionLine.fromTokens(invalid, List.of(FAILED), address -> 1, () -> false).isEmpty());
    }

    @Test
    void refusesOverlappingListingEvidenceAndHonorsCancellation() {
        var source = input();
        assertThrows(IllegalArgumentException.class, () -> InstructionLine.fromTokens(source, List.of(OWNER),
            address -> address == BASE + 2 ? 7 : 1, () -> false));
        assertThrows(CancellationException.class, () -> InstructionLine.fromTokens(source, List.of(OWNER),
            address -> 1, () -> true));
        assertThrows(IllegalArgumentException.class, () -> new InstructionLine(OWNER, -1L, 1, 1));
    }

    @Test
    void refusesMalformedInstructionCoordinatesAndOwnership() {
        assertThrows(IllegalArgumentException.class, () -> new InstructionLine(OWNER, BASE, 0, 1));
        assertThrows(IllegalArgumentException.class, () -> new InstructionLine(OWNER, BASE, 1, 0));
        assertThrows(IllegalArgumentException.class, () -> new InstructionLine(null, BASE, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new InstructionLine(OWNER, BASE + 12, 1, 1));
    }

    @Test
    void refusesDuplicateOwnersAndContradictoryInstructionSizes() {
        var source = input();
        var duplicate = assertThrows(IllegalArgumentException.class, () ->
            InstructionLine.fromTokens(source, List.of(OWNER, OWNER), address -> 1, () -> false));
        assertEquals("Duplicate function in instruction line input", duplicate.getMessage());

        var decodedSize = new AtomicInteger(2);
        var inconsistent = assertThrows(IllegalArgumentException.class, () ->
            InstructionLine.fromTokens(source, List.of(OWNER),
                address -> address == BASE + 2 ? decodedSize.getAndIncrement() : 0, () -> false));
        assertEquals("Inconsistent decoded instruction size", inconsistent.getMessage());
    }
}
