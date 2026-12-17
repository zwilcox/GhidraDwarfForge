package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfValidationSections.Relocation;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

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
            for (int offsetWidth : List.of(4, 8)) {
                testStrings(order, offsetWidth);
                testLegacyOffsets(order, offsetWidth);
                testVariableLengthRelocation(order, offsetWidth);
            }
            testAddresses(order);
            testIndexForms(order);
        }
        testImplicitConstants();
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

    private static void testLegacyOffsets(ByteOrder order, int width) throws IOException {
        var encoded = ByteBuffer.allocate(width + 1).order(order);
        if (width == 4) encoded.putInt(17);
        else encoded.putLong(17);
        encoded.put((byte)99);
        int form = width == 4 ? DwarfValue.DATA4 : DwarfValue.DATA8;
        var input = new DwarfInput(".debug_info", encoded.array(), order, new TreeMap<>(Map.of(0, new Relocation(97, 0, width))));
        for (int version : List.of(2, 3, 4)) {
            for (int format : List.of(4, 8)) {
                // DW_AT_stmt_list can be a relocated section offset. DW_AT_byte_size is a
                // scalar. DW_AT_data_member_location lost the location-list class after v3.
                for (int name : List.of(0x10, 0x0b, 0x38)) {
                    if (name == 0x10 && (version >= 4 || format != width)) continue;
                    long expected = format == width && (name == 0x10 || (name == 0x38 && version <= 3)) ? 97 : 17;
                    var cursor = input.at(0);
                    var value = DwarfValue.read(cursor, new DwarfAbbreviations.Attribute(name, form, 0), version, 8, format);
                    require(value.value() == expected && cursor.u8() == 99, "legacy offset for attribute " + name);
                }
            }
        }
    }

    // A RISC-V ULEB128 difference keeps its span but has no value. A fixed-width operand of the
    // same length must refuse it rather than read zero. An ordinary relocation there still applies.
    private static void testVariableLengthRelocation(ByteOrder order, int width) throws IOException {
        var bytes = new byte[width];
        java.util.Arrays.fill(bytes, (byte)0x80);
        bytes[width - 1] = 0;
        var uleb = new DwarfInput(".debug_info", bytes, order, new TreeMap<>(Map.of(0, Relocation.variableLength(width))));
        rejected("variable-length relocation", () -> uleb.at(0).relocated(width));
        var fixed = new DwarfInput(".debug_info", bytes, order, new TreeMap<>(Map.of(0, new Relocation(97, 0, width))));
        require(fixed.at(0).relocated(width) == 97, "fixed-width relocation value");
    }

    private static void testIndexForms(ByteOrder order) throws IOException {
        // Use different bytes so decoding a three-byte index in the wrong order is observable.
        long[] indices = {0x92, 0x8152, 0x810352, 0xe8010352L};
        for (int width = 1; width <= 4; width++) {
            long expected = indices[width - 1];
            var bytes = new byte[width + 1];
            for (int i = 0; i < width; i++) {
                bytes[order == ByteOrder.LITTLE_ENDIAN ? i : width - 1 - i] = (byte)(expected >>> (8 * i));
            }
            bytes[width] = 99;
            for (int first : List.of(DwarfValue.STRX1, DwarfValue.ADDRX1)) {
                var cursor = new DwarfInput(".debug_info", bytes, order);
                var spec = new DwarfAbbreviations.Attribute(first == DwarfValue.STRX1 ? 3 : 0x11, first + width - 1, 0);
                var value = DwarfValue.read(cursor, spec, 5, 8, 4);
                require(value.value() == expected && cursor.u8() == 99, "fixed-width DWARF index");
                require(value.indexedString() == (first == DwarfValue.STRX1) &&
                    value.indexedAddress() == (first == DwarfValue.ADDRX1), "index resolves to the wrong table");
                rejected("unexpected end", () -> DwarfValue.read(new DwarfInput(".debug_info",
                    java.util.Arrays.copyOf(bytes, bytes.length - 2), order), spec, 5, 8, 4));
            }
        }
    }

    private static void testImplicitConstants() throws IOException {
        var direct = input(99);
        var spec = new DwarfAbbreviations.Attribute(0x1c, DwarfValue.IMPLICIT_CONST, -3);
        require(DwarfValue.read(direct, spec, 5, 8, 4).value() == -3 && direct.u8() == 99,
            "implicit constant stored in abbreviation");
        var indirect = input(DwarfValue.IMPLICIT_CONST, 0x7c, 99);
        var dynamic = new DwarfAbbreviations.Attribute(0x1c, DwarfValue.INDIRECT, 0);
        require(DwarfValue.read(indirect, dynamic, 5, 8, 4).value() == -4 && indirect.u8() == 99,
            "indirect implicit constant stored in DIE");
        rejected("unexpected end", () -> DwarfValue.read(input(DwarfValue.IMPLICIT_CONST, 0x80), dynamic, 5, 8, 4));
    }
}
