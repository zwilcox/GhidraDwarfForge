package ghidradwarfforge.targets;

import ghidradwarfforge.pe.PeImage;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.util.Arrays;
import java.util.NavigableSet;
import java.util.TreeSet;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Verifies decoded instructions against the original PE and the loader's base relocations. */
final class WindowsI386Input {
    private final PeImage image;
    private final FileChannel original;
    private final NavigableSet<Long> relocatedWords = new TreeSet<>();

    WindowsI386Input(PeImage image, FileChannel original, BooleanSupplier cancelled) throws IOException {
        this.image = image;
        this.original = original;
        var directory = image.baseRelocations();
        if (directory.size() == 0 && directory.rva() == 0) return;
        if (directory.stripped() || directory.rva() == 0 || directory.size() < 8 || directory.size() > 16 * 1024 * 1024) {
            throw new IllegalArgumentException("unusable original base relocation directory");
        }
        var bytes = image.readImageBytes(original, directory.rva(), (int) directory.size());
        while (bytes.hasRemaining()) {
            if (bytes.remaining() < 8) throw new IllegalArgumentException("truncated base relocation block");
            long page = Integer.toUnsignedLong(bytes.getInt());
            long size = Integer.toUnsignedLong(bytes.getInt());
            if ((page & 4095) != 0 || size < 8 || (size & 3) != 0 || size - 8 > bytes.remaining()) {
                throw new IllegalArgumentException("invalid base relocation block");
            }
            for (int offset = 8; offset < size; offset += 2) {
                if (cancelled.getAsBoolean()) throw new CancellationException("PE frame capture cancelled");
                int field = Short.toUnsignedInt(bytes.getShort());
                int type = field >>> 12;
                if (type == 0) continue;
                long rva = page + (field & 4095);
                if (type != 3 || rva + 4 > image.imageSize() || relocatedWords.size() >= 262144 ||
                        !relocatedWords.subSet(rva - 3, true, rva + 3, true).isEmpty()) {
                    throw new IllegalArgumentException("ambiguous, unsupported or excessive image relocations");
                }
                relocatedWords.add(rva);
            }
        }
    }

    /** Returns the verified absolute memory operand in the listing coordinates, or -1. */
    long verify(long address, byte[] listing, long rebaseDelta) throws IOException {
        if (listing.length < 1 || listing.length > 15) throw new IllegalArgumentException("invalid instruction length");
        var location = image.locate(address, listing.length).orElseThrow(() ->
            new IllegalArgumentException("instruction outside original sections"));
        if (!image.sections().get(location.sectionNumber() - 1).isExecutable()) {
            throw new IllegalArgumentException("instruction outside original executable code");
        }
        long rva = address - image.preferredImageBase();
        var bytes = image.readImageBytes(original, rva, listing.length);
        int opcode = Byte.toUnsignedInt(bytes.get(0));
        var overlaps = relocatedWords.subSet(rva - 3, true, rva + listing.length, false);
        boolean direct = listing.length == 5 && (opcode == 0xa1 || opcode == 0xa3);
        long operand = direct ? Integer.toUnsignedLong(bytes.getInt(1)) : -1;
        if (!overlaps.isEmpty()) {
            if (!direct || overlaps.size() != 1 || overlaps.first() != rva + 1) {
                throw new IllegalArgumentException("unproved loader modification to instruction semantics");
            }
            bytes.putInt(1, (int) (operand + rebaseDelta));
        } else if (direct && !image.baseRelocations().stripped()) {
            throw new IllegalArgumentException("absolute address is not bound to the relocated image");
        }
        if (!Arrays.equals(listing, bytes.array())) throw new IllegalArgumentException("decoded bytes differ from original PE");
        if (direct) {
            var data = image.locate(operand, 4).orElseThrow(() ->
                new IllegalArgumentException("absolute operand is outside the original image"));
            var section = image.sections().get(data.sectionNumber() - 1);
            if (section.isExecutable() || (opcode == 0xa3 && !section.isWritable())) {
                throw new IllegalArgumentException("absolute operand has no corresponding original data object");
            }
        }
        return direct ? Integer.toUnsignedLong(bytes.getInt(1)) : -1;
    }
}
