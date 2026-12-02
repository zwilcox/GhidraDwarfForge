package ghidradwarfforge.validation;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;

public final class DwarfLineProgramSmoke {
    public static void main(String[] args) throws IOException {
        for (int width : List.of(4, 8)) {
            for (var order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
                long top = width == 4 ? 0xffff_ffffL : -1L;
                // Four operations advance one two-byte instruction, including a terminal ordinary row.
                check(width, order, 0, 2, new int[]{1, 2, 3, 1, 2, 1, 1, 0, 1, 1}, 4, null);
                check(width, order, top, 1, new int[]{1, 9, order == ByteOrder.LITTLE_ENDIAN ? 1 : 0,
                    order == ByteOrder.LITTLE_ENDIAN ? 0 : 1, 0, 1, 1}, 2, null);
                check(width, order, top, 1, new int[]{1, 2, 4, 1}, 0, "outside a valid");
                check(width, order, 0, 2, new int[]{1}, 0, "missing DW_LNE_end_sequence");
                check(width, order, 0, 2, new int[]{4, 2, 1, 0, 1, 1}, 0, "absent file");
                // Unknown extended opcode is length-delimited and cannot consume the following copy.
                check(width, order, 0, 2, new int[]{0, 4, 0xa0, 1, 2, 3, 1, 0, 1, 1}, 2, null);
                check(width, order, 0, 2, new int[]{0, 4, 0xa0, 1}, 0, "end of record");
                // DW_LNE_define_file adds a legacy file table entry that can be selected immediately.
                check(width, order, 0, 2, new int[]{0, 6, 3, 'y', 0, 0, 0, 0, 4, 2, 1, 0, 1, 1}, 2, null);
            }
        }
        System.out.println("java-dwarf-line-program=PASS elf32=true elf64=true both-endian=true");
    }

    private static void check(int width, ByteOrder order, long address, int size, int[] ops, long expected, String error)
            throws IOException {
        var header = new ByteArrayOutputStream();
        // DWARF 4, minimum instruction length 2, max_ops_per_instruction 4, opcode base 13.
        header.writeBytes(new byte[]{2, 4, 1, -5, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1});
        header.writeBytes(new byte[]{0, 'x', 0, 0, 0, 0, 0});
        var program = new ByteArrayOutputStream();
        program.writeBytes(new byte[]{0, (byte)(1 + width), 2});
        var word = ByteBuffer.allocate(width).order(order);
        if (width == 4) word.putInt((int)address); else word.putLong(address);
        program.writeBytes(word.array());
        for (int op : ops) program.write(op);
        var data = ByteBuffer.allocate(10 + header.size() + program.size()).order(order);
        data.putInt(data.capacity() - 4).putShort((short)4).putInt(header.size()).put(header.toByteArray()).put(program.toByteArray());
        var section = new DwarfInput(".debug_line", data.array(), order);
        var tables = new DwarfIndexedTables(Map.of(".debug_line", section));
        var space = new DwarfAddressSpace(width, List.of(new DwarfAddressSpace.Section(address, size, true)));
        var line = new DwarfLineProgram(space, tables);
        var unit = new DwarfUnitHeader(0, 4, 1, width, 4, 0, 0, -1, section);
        try {
            long rows = line.verify(0, unit, true, 0);
            if (error != null || rows != expected) throw new AssertionError("rows=" + rows + " expected=" + expected + " error=" + error);
            if (line.verify(0, unit, true, 0) != 0) throw new AssertionError("shared line table counted twice");
        }
        catch (IOException failure) {
            if (error == null || !failure.getMessage().contains(error)) throw failure;
        }
    }
}
