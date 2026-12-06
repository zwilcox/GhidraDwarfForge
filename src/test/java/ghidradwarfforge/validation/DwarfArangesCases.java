package ghidradwarfforge.validation;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

final class DwarfArangesCases {
    record Format(ByteOrder order, int addressBytes, int offsetBytes) {
    }

    static List<ByteOrder> byteOrders() {
        return List.of(ByteOrder.BIG_ENDIAN, ByteOrder.LITTLE_ENDIAN);
    }

    static List<Format> formats() {
        var formats = new ArrayList<Format>();
        for (var order : byteOrders()) {
            for (int addressBytes : List.of(4, 8)) {
                for (int offsetBytes : List.of(4, 8)) {
                    formats.add(new Format(order, addressBytes, offsetBytes));
                }
            }
        }
        return formats;
    }

    static void checkTuples(Format format) throws Exception {
        var order = format.order();
        int width = format.addressBytes();
        int offsetWidth = format.offsetBytes();
        long last = width == 8 ? -1L : 0xffff_ffffL;
        var map = new DwarfAddressSpace(width, List.of(new DwarfAddressSpace.Section(last - 1, 2, true),
            new DwarfAddressSpace.Section(0x120, 4, false)));
        byte[] valid = table(order, width, offsetWidth, last, 1);
        verify(valid, order, width, map, false);
        byte[] joined = Arrays.copyOf(valid, valid.length * 2);
        System.arraycopy(valid, 0, joined, valid.length, valid.length);
        verify(joined, order, width, map, false);
        rejected(table(order, width, offsetWidth, last, 2), order, width, map, false, "exceeds");
        rejected(valid, order, width == 4 ? 8 : 4, map, false, "incompatible CU");
        byte[] data = table(order, width, offsetWidth, 0x120, 4);
        verify(data, order, width, map, true);
        rejected(data, order, width, map, false, "exceeds");
        valid[valid.length - 1] = 1;
        rejected(valid, order, width, map, true, "terminator");
        rejected(Arrays.copyOf(valid, valid.length - 1), order, width, map, true, "available bytes");
    }

    static void checkLebBoundaries() throws IOException {
        var overflow = new byte[10];
        Arrays.fill(overflow, (byte)0xff);
        overflow[9] = 1;
        require(input(overflow).leb(false) == -1, "unsigned 64-bit maximum");
        overflow[9] = 127;
        require(input(overflow).leb(true) == -1, "negative signed 64-bit padding");
        for (boolean signed : List.of(true, false)) {
            overflow[9] = 2;
            try { input(overflow).leb(signed); throw new AssertionError("LEB overflow accepted"); }
            catch (IOException expected) { require(expected.getMessage().contains("overflow"), expected.getMessage()); }
        }
    }

    static void checkContributionHeaders(ByteOrder order) throws Exception {
        var allocation = new DwarfAddressSpace(4, List.of(new DwarfAddressSpace.Section(64, 4, true)));
        // The CU address width sets the tuple size independently of the ELF class.
        for (int width : List.of(1, 2, 4, 8)) {
            byte[] complete = table(order, width, 4, 64, 4);
            verify(complete, order, width, allocation, false);
            byte[] segmented = complete.clone();
            segmented[11] = 1;
            rejected(segmented, order, width, allocation, false, "segmented addresses");
            byte[] version = complete.clone();
            ByteBuffer.wrap(version).order(order).putShort(4, (short)3);
            rejected(version, order, width, allocation, false, "version 2");
            byte[] shortTuple = Arrays.copyOf(complete, complete.length - 1);
            ByteBuffer.wrap(shortTuple).order(order).putInt(0, shortTuple.length - 4);
            rejected(shortTuple, order, width, allocation, false, "truncated tuple");
        }
        byte[] noTerminator = Arrays.copyOf(table(order, 4, 4, 64, 4), 16);
        ByteBuffer.wrap(noTerminator).order(order).putInt(0, 12);
        rejected(noTerminator, order, 4, allocation, false, "truncated tuple");
        byte[] badWidth = table(order, 4, 4, 64, 4);
        badWidth[10] = 3;
        rejected(badWidth, order, 3, allocation, false, "incompatible CU");
    }

    private static void verify(byte[] bytes, ByteOrder order, int width, DwarfAddressSpace addresses,
            boolean original) throws IOException {
        DwarfAranges.verify(new DwarfInput(".debug_aranges", bytes, order), Map.of(0L, width), addresses, original, Map.of());
    }

    private static void rejected(byte[] bytes, ByteOrder order, int width, DwarfAddressSpace addresses,
            boolean original, String reason) throws Exception {
        try { verify(bytes, order, width, addresses, original); throw new AssertionError("accepted invalid aranges"); }
        catch (IOException expected) { require(expected.getMessage().contains(reason), expected.getMessage()); }
    }

    private static byte[] table(ByteOrder order, int width, int offsetWidth, long address, long length) {
        int prefix = offsetWidth == 4 ? 4 : 12;
        int header = prefix + 4 + offsetWidth;
        int tuple = width * 2;
        int first = header + Math.floorMod(-header, tuple);
        var b = ByteBuffer.allocate(first + 3 * tuple).order(order);
        if (offsetWidth == 8) b.putInt(-1);
        word(b, offsetWidth, b.capacity() - prefix);
        b.putShort((short)2);
        word(b, offsetWidth, 0);
        b.put((byte)width).put((byte)0);
        b.position(first + tuple); // Linker-cleared tuple before a live entry.
        word(b, width, address);
        word(b, width, length);
        return b.array();
    }

    private static void word(ByteBuffer buffer, int width, long value) {
        switch (width) {
            case 1 -> buffer.put((byte)value);
            case 2 -> buffer.putShort((short)value);
            case 4 -> buffer.putInt((int)value);
            case 8 -> buffer.putLong(value);
            default -> throw new IllegalArgumentException("invalid test integer width " + width);
        }
    }

    private static DwarfInput input(byte[] bytes) {
        return new DwarfInput("test", bytes, ByteOrder.LITTLE_ENDIAN);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
