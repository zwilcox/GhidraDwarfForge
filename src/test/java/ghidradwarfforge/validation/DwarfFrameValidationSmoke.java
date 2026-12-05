package ghidradwarfforge.validation;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

/** Verify decoded addresses and observable changes to the call-frame rule state. */
final class DwarfFrameValidationSmoke {
    private static final DwarfFrames.Bases BASES = new DwarfFrames.Bases(0x1000L, 0x2000L, 0x3000L);
    private static final DwarfFrames.Bases MISSING = new DwarfFrames.Bases(null, null, null);
    private static final int AARCH64 = 183, MIPS = 8, X86_64 = 62;

    static void check() throws IOException {
        for (ByteOrder order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
            pointers(order);
            rowLocations(order);
        }
        rules();
        System.out.println("java-dwarf-call-frame-rules=PASS");
    }

    private static void pointers(ByteOrder order) throws IOException {
        for (int width : List.of(4, 8)) {
            pointer(order, width, 0, word(order, width, 0x1234), 0x1234);
            pointer(order, width, 1, bytes(0xac, 2), 300);
            pointer(order, width, 9, bytes(0x7e), width == 4 ? 0xffff_fffeL : -2L);
            // The field starts at section offset three. Signed encodings store -2.
            for (int i = 0; i < 3; i++) {
                int size = 2 << i;
                pointer(order, width, 0x12 + i, word(order, size, 2), 0x1005);
                pointer(order, width, 0x2a + i, word(order, size, -2), 0x1ffe);
            }
            pointer(order, width, 0x31, bytes(10), 0x300a);
            pointer(order, width, 0x49, bytes(0x7e), 0x3ffe);
            for (int encoding : List.of(0x10, 0x20, 0x30, 0x40)) {
                rejected("relative pointer has no base", () ->
                    DwarfFrames.pointer(input(order, word(order, width, 0)), encoding, width, MISSING, null));
            }
            rejected("unsupported CFI pointer encoding", () ->
                DwarfFrames.pointer(input(order, bytes(1)), 0x50, width, BASES, null));
            rejected("invalid CFI pointer format", () ->
                DwarfFrames.pointer(input(order, bytes(1)), 5, width, BASES, null));
        }
    }

    private static void pointer(ByteOrder order, int width, int encoding, byte[] field, long expected) throws IOException {
        var in = input(order, join(bytes(1, 2, 3), field, bytes(0x55)));
        in.skip(3);
        long address = DwarfFrames.pointer(in, encoding, width, BASES, 0x4000L);
        require(address == expected && in.remaining() == 1 && in.u8() == 0x55,
            "wrong pointer or operand width for encoding " + encoding + " on " + order);
    }

    private static void rowLocations(ByteOrder order) throws IOException {
        var empty = read(order, X86_64, null, 0, bytes());
        // The range is [0x1000,0x1008) and code alignment is two.
        for (int opcode : List.of(0x44, 2, 3, 4, 0x1d)) {
            int width = switch (opcode) {
                case 0x44 -> 0; // DW_CFA_advance_loc embeds the delta in the opcode.
                case 2 -> 1;
                case 3 -> 2;
                case 4 -> 4;
                case 0x1d -> 8;
                default -> throw new AssertionError(opcode);
            };
            byte[] valid = width == 0 ? bytes(opcode) : join(bytes(opcode), word(order, width, 4));
            int machine = opcode == 0x1d ? MIPS : X86_64;
            read(order, machine, empty, 0, valid);
            rejected("CFI advance outside", () -> read(order, machine, empty, 0, join(valid, bytes(0x41))));
            if (opcode == 0x1d) rejected("unknown CFI instruction", () -> read(order, X86_64, empty, 0, valid));
        }
        byte[] atEnd = join(bytes(1), word(order, 8, 0x1008));
        read(order, X86_64, empty, 0, atEnd);
        for (long address : List.of(0x0fffL, 0x1009L)) {
            rejected("invalid CFI set_loc", () -> read(order, X86_64, empty, 0, join(bytes(1), word(order, 8, address))));
        }
        rejected("indirect DW_CFA_set_loc", () -> read(order, X86_64, empty, 0x80, atEnd));
    }

    private static void rules() throws IOException {
        ByteOrder order = ByteOrder.LITTLE_ENDIAN;
        var clear = read(order, AARCH64, null, 0, bytes(0x0c, 31, 16));
        var assigned = read(order, AARCH64, null, 0, bytes(0xa2, 1));
        // AArch64's return-address signing operation conflicts with an explicit rule for register 34.
        for (byte[] explicit : List.of(bytes(5, 34, 1), bytes(8, 34), bytes(9, 34, 30),
                bytes(0x10, 34, 1, 0x50), bytes(0x11, 34, 0x7f), bytes(0x14, 34, 1),
                bytes(0x15, 34, 0x7f), bytes(0x16, 34, 1, 0x50), bytes(0xa2, 1))) {
            rejected("return-address signing rule", () -> read(order, AARCH64, clear, 0, join(explicit, bytes(0x2d))));
            read(order, AARCH64, clear, 0, join(explicit, bytes(7, 34, 0x2d)));
        }
        for (byte[] restore : List.of(bytes(0xe2), bytes(6, 34))) {
            rejected("in CIE", () -> read(order, AARCH64, null, 0, restore));
            read(order, AARCH64, clear, 0, join(bytes(8, 34), restore, bytes(0x2d)));
            rejected("return-address signing rule", () -> read(order, AARCH64, assigned, 0, join(restore, bytes(0x2d))));
        }
        // Saving or restoring x30 affects the link register. Register 34 owns the signing state.
        for (byte[] linkRegister : List.of(bytes(0x9e, 1), bytes(0xde), bytes(5, 30, 1), bytes(6, 30))) {
            read(order, AARCH64, clear, 0, join(linkRegister, bytes(0x2d)));
            rejected("return-address signing rule", () -> read(order, AARCH64, assigned, 0,
                join(linkRegister, bytes(0x2d))));
        }
        for (int sparc : List.of(2, 18, 43)) read(order, sparc, assigned, 0, bytes(0x2d));
        rejected("return-address signing rule", () -> read(order, X86_64, clear, 0, bytes(0x2d)));
        var undefined = read(order, X86_64, null, 0, bytes());
        for (byte[] offset : List.of(bytes(0x0e, 16), bytes(0x13, 0x7e))) {
            rejected("register-and-offset CFA", () -> read(order, X86_64, null, 0, offset));
            rejected("register-and-offset CFA", () -> read(order, X86_64, undefined, 0, offset));
            rejected("register-and-offset CFA", () -> read(order, X86_64, undefined, 0,
                join(bytes(0x0a, 0x0c, 7, 8, 0x0b), offset)));
            read(order, X86_64, undefined, 0, join(bytes(0x0c, 7, 8), offset));
        }
        // GNU MIPS32 starts a CIE by selecting $sp, using an implicit zero offset.
        var mipsStack = read(order, MIPS, null, 0, bytes(0x0d, 29));
        read(order, MIPS, mipsStack, 0, bytes(0x0e, 16));
        rejected("register-and-offset CFA", () -> read(order, MIPS, null, 0, bytes(0x0e, 16)));
        rejected("register-and-offset CFA", () -> read(order, X86_64, null, 0, bytes(0x0d, 7)));
        byte[] expression = bytes(0x0f, 1, 0x50);
        for (byte[] change : List.of(bytes(0x0d, 7), bytes(0x0e, 16), bytes(0x13, 0x7e))) {
            rejected("register-and-offset CFA", () -> read(order, X86_64, clear, 0, join(expression, change)));
            read(order, X86_64, clear, 0, join(bytes(0x0a), expression, bytes(0x0b), change));
            read(order, X86_64, clear, 0, join(expression, bytes(0x12, 7, 0x7e), change));
        }
        rejected("empty stack", () -> read(order, X86_64, clear, 0, bytes(0x0a, 0x0b, 0x0b)));
        rejected("invalid CFI register", () -> read(order, X86_64, clear, 0, bytes(8, 0x80, 0x80, 4)));
    }

    private static DwarfFrameInstructions.Rules read(ByteOrder order, int machine, DwarfFrameInstructions.Rules initial,
            int encoding, byte[] ops) throws IOException {
        var in = input(order, ops);
        var rules = DwarfFrameInstructions.read(in, 8, 4, 4, 2, encoding, BASES, machine, initial,
            initial == null ? BigInteger.ZERO : BigInteger.valueOf(0x1000), initial == null ? null : BigInteger.valueOf(0x1008));
        require(in.remaining() == 0, "unconsumed frame instructions");
        return rules;
    }

    private static DwarfInput input(ByteOrder order, byte[] bytes) { return new DwarfInput(".eh_frame", bytes, order); }

    private static byte[] bytes(int... values) {
        byte[] data = new byte[values.length];
        for (int i = 0; i < values.length; i++) data[i] = (byte)values[i];
        return data;
    }

    private static byte[] word(ByteOrder order, int width, long value) {
        ByteBuffer b = ByteBuffer.allocate(width).order(order);
        switch (width) {
            case 1 -> b.put((byte)value);
            case 2 -> b.putShort((short)value);
            case 4 -> b.putInt((int)value);
            case 8 -> b.putLong(value);
            default -> throw new AssertionError(width);
        }
        return b.array();
    }

    private static byte[] join(byte[]... parts) {
        var result = new java.io.ByteArrayOutputStream();
        for (byte[] part : parts) result.writeBytes(part);
        return result.toByteArray();
    }

    @FunctionalInterface
    private interface Check { void run() throws IOException; }

    private static void rejected(String diagnostic, Check action) throws IOException {
        try { action.run(); }
        catch (IOException failure) {
            require(failure.getMessage().contains(diagnostic), "expected " + diagnostic + ", got " + failure);
            return;
        }
        throw new AssertionError("accepted invalid frame: " + diagnostic);
    }

    private static void require(boolean condition, String diagnostic) {
        if (!condition) throw new AssertionError(diagnostic);
    }
}
