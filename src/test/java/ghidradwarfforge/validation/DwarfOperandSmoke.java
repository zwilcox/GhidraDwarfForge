package ghidradwarfforge.validation;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;

public final class DwarfOperandSmoke {
    @FunctionalInterface
    private interface Check { void run() throws IOException; }

    private static void rejected(String diagnostic, Check check) throws IOException {
        try { check.run(); }
        catch (IOException expected) {
            if (!expected.getMessage().contains(diagnostic)) throw expected;
            return;
        }
        throw new AssertionError("expected " + diagnostic);
    }

    private static void require(boolean result, String label) {
        if (!result) throw new AssertionError(label);
    }

    private static DwarfInput input(int... bytes) {
        var result = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) result[i] = (byte)bytes[i];
        return new DwarfInput("operands", result, ByteOrder.LITTLE_ENDIAN);
    }

    private static DwarfUnitHeader unit(int version, int width, int offsetWidth) {
        return new DwarfUnitHeader(0, version, 1, width, offsetWidth, 0, 0, -1, input());
    }

    public static void main(String[] args) throws IOException {
        var unit = unit(5, 8, 4);
        // The nested expression contains another entry value. The implicit value is opaque data.
        require(DwarfExpressions.verify(input(0xa3, 3, 0xf3, 1, 0x50, 0x9e, 1, 0xff), unit) == 3, "nested entry values");
        rejected("unexpected", () -> DwarfExpressions.verify(input(0xa3, 1, 0x90, 0x30), unit));
        rejected("unknown DWARF expression", () -> DwarfExpressions.verify(input(0xaf), unit));
        rejected("register number", () -> DwarfExpressions.verify(input(0x92, 0x80, 0x80, 4, 0), unit));
        rejected("DW_OP_piece", () -> DwarfExpressions.verify(input(0x93, 128, 128, 128, 128, 128, 128, 128, 128, 32), unit));
        rejected("WASM", () -> DwarfExpressions.verify(input(0xed, 4), unit));
        rejected("WASM", () -> DwarfExpressions.verify(input(0xed, 0, 0x80, 0x80, 0x80, 0x80, 0x10), unit));
        require(DwarfExpressions.verify(input(0xed, 3, 0, 0, 0, 0), unit) == 1, "fixed-width WASM index");
        // DWARF 2 GNU_implicit_pointer uses an address, while DWARF 3+ uses a section offset.
        var pointer = input(0xf2, 1, 2, 3, 4, 0);
        require(DwarfExpressions.verify(pointer.at(0), unit) == 1, "DWARF 5 implicit pointer");
        rejected("truncated", () -> DwarfExpressions.verify(pointer.at(0), unit(2, 8, 4)));
        for (var order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
            for (int offsetWidth : List.of(4, 8)) testStrings(order, offsetWidth);
            testAddresses(order);
        }
        for (int machine : List.of(2, 18, 43)) windowInstruction(machine, 8, 34, 0x2d, 0x2d);
        windowInstruction(183, 0x2d);
        rejected("return-address signing", () -> windowInstruction(183, 8, 34, 0x2d));
        rejected("return-address signing", () -> windowInstruction(3, 0x2d));
        System.out.println("java-dwarf-operands=PASS expressions=true indexed-tables=true");
    }

    private static void windowInstruction(int machine, int... bytes) throws IOException {
        DwarfFrameInstructions.read(input(bytes), machine == 2 || machine == 18 || machine == 3 ? 4 : 8, 4, 1, 1,
            0, new DwarfFrames.Bases(null, null, null), machine, null, java.math.BigInteger.ZERO, null);
    }

    private static void testStrings(ByteOrder order, int width) throws IOException {
        int header = width == 4 ? 8 : 16;
        var bytes = ByteBuffer.allocate(2 * (header + width)).order(order);
        for (int i = 0; i < 2; i++) {
            if (width == 4) bytes.putInt(4 + width);
            else bytes.putInt(-1).putLong(4 + width);
            bytes.putShort((short)5).putShort((short)0);
            if (width == 4) bytes.putInt(i * 2); else bytes.putLong(i * 2);
        }
        var strings = Map.of(".debug_str_offsets", new DwarfInput("offsets", bytes.array(), order), ".debug_str", input('a', 0, 'b', 0));
        var tables = new DwarfIndexedTables(strings);
        var unit = unit(5, 8, width);
        var first = new DwarfValue(DwarfValue.STRX, 0, null);
        tables.string(unit, first, header);
        tables.string(unit, first, 2L * header + width);
        rejected("index outside", () -> tables.string(unit, new DwarfValue(DwarfValue.STRX, 1, null), header));
        rejected("index outside", () -> tables.string(unit, new DwarfValue(DwarfValue.STRX, -1, null), header));
        rejected("contribution", () -> tables.string(unit, first, header + 1));
        rejected("outside section", () -> tables.string(unit, new DwarfValue(DwarfValue.STRP, 10, null), 0));
        rejected("missing .debug_line_str", () -> tables.string(unit, new DwarfValue(DwarfValue.LINE_STRP, 0, null), 0));
    }

    private static void testAddresses(ByteOrder order) throws IOException {
        var buffer = ByteBuffer.allocate(16).order(order);
        buffer.putInt(12).putShort((short)5).put((byte)8).put((byte)0).putLong(Long.MIN_VALUE);
        var tables = new DwarfIndexedTables(Map.of(".debug_addr", new DwarfInput("addr", buffer.array(), order)));
        var first = new DwarfValue(DwarfValue.ADDRX, 0, null);
        require(tables.address(unit(5, 8, 4), first, 8).offset().longValue() == Long.MIN_VALUE, "upper-half indexed address");
        rejected("entry width", () -> tables.address(unit(5, 4, 4), first, 8));
        var legacy = new DwarfIndexedTables(Map.of(".debug_addr", input(8, 6, 4, 2)));
        require(legacy.address(unit(4, 2, 4), new DwarfValue(DwarfValue.GNU_ADDR_INDEX, 1, null), 0).offset().intValueExact() == 0x0204,
            "legacy headerless address table");
    }
}
