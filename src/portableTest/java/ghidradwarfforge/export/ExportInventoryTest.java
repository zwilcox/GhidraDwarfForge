package ghidradwarfforge.export;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;

import org.junit.jupiter.api.Test;

class ExportInventoryTest {
    @Test
    void everySymbolCountMustBeNonNegative() {
        for (int index = 0; index < 5; index++) {
            int[] counts = {0, 0, 0, 0, 0};
            counts[index] = -1;
            assertThrows(IllegalArgumentException.class, () -> new ExportInventory(
                counts[0], counts[1], counts[2], counts[3], counts[4], List.of()));
        }
    }

    @Test
    void eachOmissionMustDescribeTheMissingEvidence() {
        for (String invalid : new String[] {null, " "}) {
            for (int index = 0; index < 4; index++) {
                String[] row = {"number", "location", "NO_STORAGE", "No reliable location"};
                row[index] = invalid;
                assertThrows(IllegalArgumentException.class, () -> new ExportInventory.Omission(row[0],
                    OptionalLong.of(0x140001000L), row[1], row[2], row[3]));
            }
        }
        var omission = new ExportInventory.Omission("number", OptionalLong.of(0x140001000L),
            "location", "NO_STORAGE", "No reliable location");
        var input = new ArrayList<>(List.of(omission));
        var result = new ExportInventory(1, 0, 1, 0, 0, input);
        input.clear();
        assertEquals(List.of(omission), result.omissions());
        assertThrows(UnsupportedOperationException.class, () -> result.omissions().clear());
    }

    @Test
    void parameterOrdinalDistinguishesUnnamedArguments() {
        assertEquals("parameter[0]", ExportInventory.parameterIdentity(0, ""));
        assertEquals("parameter[1]", ExportInventory.parameterIdentity(1, ""));
        assertEquals("parameter[2] count", ExportInventory.parameterIdentity(2, "count"));
        assertThrows(IllegalArgumentException.class, () -> ExportInventory.parameterIdentity(-1, "count"));
        assertThrows(IllegalArgumentException.class, () -> ExportInventory.parameterIdentity(0, null));
    }
}
