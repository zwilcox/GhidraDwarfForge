package ghidradwarfforge.dwarf;

import ghidradwarfforge.encoding.Leb128;
import java.io.ByteArrayOutputStream;
import java.nio.ByteOrder;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.ToLongFunction;

/** DWARF 5 range and location list operands. Each list may establish an explicit base. */
enum DwarfListBounds {
    RANGES(0x05, 0x06, 0x07),
    LOCATIONS(0x06, 0x07, 0x08);

    private static final int OFFSET_PAIR = 0x04;
    private final int baseAddress;
    private final int startEnd;
    private final int startLength;

    DwarfListBounds(int baseAddress, int startEnd, int startLength) {
        this.baseAddress = baseAddress;
        this.startEnd = startEnd;
        this.startLength = startLength;
    }

    <T> void writeList(ByteArrayOutputStream output, int width, ByteOrder order, List<T> entries,
            ToLongFunction<T> startAddress, ToLongFunction<T> endAddress,
            Runnable checkCancelled, Consumer<T> writePayload) {
        long base = -1L;
        for (T entry : entries) {
            checkCancelled.run();
            long start = startAddress.applyAsLong(entry);
            if (Long.compareUnsigned(start, base) < 0) base = start;
        }
        long savings = -(1 + width);
        for (T entry : entries) {
            checkCancelled.run();
            long start = startAddress.applyAsLong(entry);
            long end = endAddress.applyAsLong(entry);
            if (width == 4 && (start >>> 32 != 0 || Long.compareUnsigned(end, 1L << 32) > 0)) {
                String field = this == RANGES ? "range" : "location-list";
                throw new IllegalArgumentException(field + " value exceeds serialized width");
            }
            savings += Math.max(0, directBytes(start, end, width) - offsetBytes(start, end, base, width));
        }
        if (savings > 0) {
            output.write(baseAddress);
            DwarfOutput.writeFixed(output, base, width, order);
        }
        for (T entry : entries) {
            checkCancelled.run();
            long start = startAddress.applyAsLong(entry);
            long end = endAddress.applyAsLong(entry);
            int direct = directBytes(start, end, width);
            if (savings > 0 && offsetBytes(start, end, base, width) < direct) {
                output.write(OFFSET_PAIR);
                Leb128.writeUlebBits(output, start - base);
                Leb128.writeUlebBits(output, end - base);
            }
            else {
                boolean length = direct < 2 * width || width == 4 && end == (1L << 32);
                output.write(length ? startLength : startEnd);
                DwarfOutput.writeFixed(output, start, width, order);
                if (length) Leb128.writeUlebBits(output, end - start);
                else DwarfOutput.writeFixed(output, end, width, order);
            }
            writePayload.accept(entry);
        }
        output.write(0); // DW_RLE_end_of_list and DW_LLE_end_of_list.
    }

    private static int directBytes(long start, long end, int width) {
        int length = ulebSize(end - start);
        return width + (width == 4 && end == (1L << 32) ? length : Math.min(width, length));
    }

    private static int offsetBytes(long start, long end, long base, int width) {
        // Preserve start_length for the ELF32 endpoint one past the last address.
        if (width == 4 && end == (1L << 32)) return Integer.MAX_VALUE;
        return ulebSize(start - base) + ulebSize(end - base);
    }

    private static int ulebSize(long bits) {
        return Math.max(1, (Long.SIZE - Long.numberOfLeadingZeros(bits) + 6) / 7);
    }
}
