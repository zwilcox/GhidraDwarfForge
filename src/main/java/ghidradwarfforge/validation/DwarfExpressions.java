package ghidradwarfforge.validation;

import java.io.IOException;
import java.util.ArrayDeque;

/** Decode operands without evaluating instructions or accessing the debug target. */
final class DwarfExpressions {
    static boolean isExpression(int attribute, DwarfValue value) {
        if (value.form() == DwarfValue.EXPRLOC) return true;
        if (value.form() != DwarfValue.BLOCK && value.form() != DwarfValue.BLOCK1 &&
                value.form() != DwarfValue.BLOCK2 && value.form() != DwarfValue.BLOCK4) return false;
        // In older DWARF an attribute determines whether a block is an expression or opaque bytes.
        return switch (attribute) {
            case 0x02, 0x0b, 0x0c, 0x0d, 0x19, 0x22, 0x2a, 0x2e, 0x2f, 0x37, 0x38, 0x40, 0x46,
                0x48, 0x4a, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x71, 0x7e, 0x7f, 0x83, 0x84, 0x85, 0x86 -> true;
            default -> false;
        };
    }

    /** A DIE an operation names: an offset in its unit, or in .debug_info. */
    @FunctionalInterface
    interface DieReference {
        void target(int operation, long offset, boolean unitRelative) throws IOException;
    }

    static long verify(DwarfInput expression, DwarfUnitHeader unit) throws IOException {
        return verify(expression, unit, (operation, offset, unitRelative) -> { });
    }

    static long verify(DwarfInput expression, DwarfUnitHeader unit, DieReference references) throws IOException {
        var pending = new ArrayDeque<DwarfInput>();
        pending.push(expression);
        long count = 0;
        while (!pending.isEmpty()) {
            var input = pending.pop();
            count++;
            int start = input.position();
            while (input.remaining() > 0) {
                int op = input.u8();
                // DW_OP_lit0..31 and DW_OP_reg0..31 encode their operand in the opcode.
                if (op >= 0x30 && op < 0x70) continue;
                if (op >= 0x70 && op < 0x90) {
                    input.leb(true); // DW_OP_breg0..31
                    continue;
                }
                switch (op) {
                    case 0x06, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                        0x1e, 0x1f, 0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x27, 0x29, 0x2a, 0x2b, 0x2c,
                        0x2d, 0x2e, 0x96, 0x97, 0x9b, 0x9c, 0x9f, 0xe0, 0xf0 -> { /* No operands. */ }
                    case 0x03 -> input.skip(unit.addressWidth());
                    case 0x08, 0x09, 0x15, 0x94, 0x95 -> input.skip(1);
                    case 0x0a, 0x0b -> input.skip(2);
                    case 0x98 -> references.target(op, offset(input, 2, false), true); // DW_OP_call2
                    case 0x28, 0x2f -> {
                        int displacement = (short)input.integer(2);
                        long target = (long)input.position() + displacement;
                        input.require(target >= start && target <= input.end(), "branch outside its DWARF expression");
                    }
                    case 0x0c, 0x0d -> input.skip(4);
                    case 0x99, 0xfa -> references.target(op, offset(input, 4, false), true); // DW_OP_call4, DW_OP_GNU_parameter_ref
                    case 0x0e, 0x0f -> input.skip(8);
                    case 0x10, 0x23, 0xa1, 0xa2, 0xfb, 0xfc -> input.leb(false);
                    case 0xa8, 0xa9, 0xf7, 0xf9 -> {
                        // DW_OP_convert and DW_OP_reinterpret: zero means the generic type.
                        long type = input.leb(false);
                        if (type != 0) references.target(op, type, true);
                    }
                    case 0x11, 0x91 -> input.leb(true);
                    case 0x90 -> register(input);
                    case 0x92 -> {
                        register(input);
                        input.leb(true);
                    }
                    case 0x93 -> {
                        long bytes = input.leb(false);
                        input.require(bytes >= 0 && bytes <= (-1L >>> 3), "DW_OP_piece size exceeds 64 bits in bits");
                    }
                    case 0x9a, 0xfd -> references.target(op, offset(input, unit.offsetWidth(), true), false);
                    case 0x9d -> {
                        input.leb(false);
                        input.leb(false);
                    }
                    case 0x9e -> input.skip(input.leb(false));
                    case 0xa0, 0xf2 -> {
                        references.target(op, offset(input, unit.version() == 2 ? unit.addressWidth() : unit.offsetWidth(), true), false);
                        input.leb(true);
                    }
                    case 0xa3, 0xf3 -> pending.push(input.take(input.leb(false)));
                    case 0xa4, 0xf4 -> {
                        references.target(op, input.leb(false), true);
                        input.skip(input.u8());
                    }
                    case 0xa5, 0xf5 -> {
                        register(input);
                        references.target(op, input.leb(false), true);
                    }
                    case 0xa6, 0xa7, 0xf6 -> {
                        input.u8();
                        references.target(op, input.leb(false), true);
                    }
                    case 0xed -> {
                        int kind = input.u8();
                        if (kind == 3) input.skip(4);
                        else {
                            input.require(kind <= 2, "unknown DW_OP_WASM_location kind");
                            long index = input.leb(false);
                            input.require(index >= 0 && index <= 0xffff_ffffL, "WASM location index exceeds 32 bits");
                        }
                    }
                    default -> input.require(false, "unknown DWARF expression operation 0x" + Integer.toHexString(op));
                }
            }
        }
        return count;
    }

    private static long offset(DwarfInput input, int width, boolean relocated) throws IOException {
        input.require(width <= input.remaining(), "truncated operand");
        return relocated ? input.relocated(width) : input.integer(width);
    }

    private static void register(DwarfInput input) throws IOException {
        long number = input.leb(false);
        input.require(number >= 0 && number <= 0xffff, "DWARF register number exceeds 16 bits");
    }
}
