package ghidradwarfforge.validation;

import java.io.IOException;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

public final class DwarfDieReaderSmoke {
    private static DwarfInput input(String section, int... bytes) {
        var data = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) data[i] = (byte)bytes[i];
        return new DwarfInput(section, data, ByteOrder.LITTLE_ENDIAN);
    }

    private static void read(DwarfInput abbreviations, DwarfInput entries, DwarfDieReader.Visitor visitor)
            throws IOException {
        var unit = new DwarfUnitHeader(0, 5, 1, 8, 4, 0, 0, -1, entries);
        DwarfDieReader.read(unit, new DwarfAbbreviations(abbreviations), visitor);
    }

    private static void rejects(int[] declarations, int[] entries, String reason) throws IOException {
        try {
            read(input("abbrev", declarations), input("info", entries), (offset, depth, tag, values) -> {});
            throw new AssertionError("accepted invalid DIE tree: " + reason);
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains(reason)) throw expected;
        }
    }

    public static void main(String[] args) throws IOException {
        int[] tree = {1, 0x11, 1, 0, 0, 2, 0x48, 1, 0, 0, 3, 0x49, 0, 0, 0, 0};
        var actual = new ArrayList<Integer>();
        read(input("abbrev", tree), input("info", 1, 2, 3, 0, 0), (offset, depth, tag, values) -> {
            if (offset != actual.size()) throw new AssertionError("incorrect section offset");
            actual.add(tag);
        });
        if (!actual.equals(List.of(0x11, 0x48, 0x49, 0, 0))) throw new AssertionError(actual);
        rejects(tree, new int[]{}, "missing root");
        rejects(tree, new int[]{1, 2, 3, 0}, "unterminated");
        rejects(tree, new int[]{1, 3, 0}, "outside call site");
        rejects(tree, new int[]{1, 0, 0}, "unexpected null");
        rejects(tree, new int[]{1, 0, 1, 0}, "invalid root");
        rejects(tree, new int[]{2, 0}, "invalid root");
        rejects(tree, new int[]{4}, "unknown abbreviation");
        rejects(new int[]{1, 0x11, 2}, new int[]{1}, "children flag");
        rejects(new int[]{1, 0x11, 0, 0, 1}, new int[]{1}, "incomplete abbreviation");
        rejects(new int[]{1, 0x11, 0, 3, 8, 3, 8}, new int[]{1}, "duplicate DW_AT");
        rejects(new int[]{1, 0x11, 0, 0, 0, 1, 0x11, 0, 0, 0}, new int[]{1}, "duplicate abbreviation");
        rejects(new int[]{1, 0x11, 0, 3, 8, 0, 0, 0}, new int[]{1, 65}, "unexpected end");
        rejects(new int[]{1, 0x11, 0, 2, 0x18, 0, 0, 0}, new int[]{1, 3, 4, 5}, "exceeds available bytes");
        rejects(new int[]{1, 0x11, 0, 3, 0x16, 0, 0, 0}, new int[]{1, 0x70}, "unknown DW_FORM");
        System.out.println("java-dwarf-die-reader=PASS");
    }
}
