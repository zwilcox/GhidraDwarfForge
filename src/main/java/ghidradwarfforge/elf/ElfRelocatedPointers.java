package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.targets.UnwindRelocationProfile;

/**
 * Relative pointer candidates in declared RELRO. These are link-time values,
 * NOT runtime memory observations or proof that a loader has completed or that
 * protection is enforced. An explicit immutable-memory condition is required
 * before using any candidate in instruction analysis.
 */
public final class ElfRelocatedPointers {
    public record Pointer(long address, long value, long recordOffset, long fileOffset, String storedSha256) { }
    /** The bounded inventory cannot establish a set of fixed pointer slots. */
    public static final class Unavailable extends IllegalArgumentException {
        private Unavailable(String reason) { super(reason); }
    }

    private ElfRelocatedPointers() { }

    public static List<Pointer> inspect(ElfImage image, BooleanSupplier cancelled) throws IOException {
        check(cancelled);
        var profile = UnwindRelocationProfile.select(image);
        int width = image.is64Bit() ? 8 : 4;
        if (profile.fixedWidths().get(profile.relativeType()) != width) {
            throw new IllegalArgumentException("relative relocation width differs from pointer width");
        }
        var inventory = ElfRuntimeRelocations.inspect(image, cancelled);
        var effects = ElfRelocationEffects.inspect(image, profile, inventory, cancelled);
        var result = new ArrayList<Pointer>();
        long comparisons = 0;
        try (var input = FileChannel.open(image.sourcePath(), StandardOpenOption.READ)) {
            image.requireUnchanged(input);
            for (var table : inventory.tables()) {
                if (table.format() != ElfRuntimeRelocations.Format.RELA) continue;
                for (var row : table.relocations()) {
                    check(cancelled);
                    // The selected profile defines symbol-zero RELATIVE as the
                    // object's load bias plus the explicit addend. No symbol,
                    // resolver, TLS, REL or RELR evaluation is guessed here.
                    if (row.info() == null || row.info() != profile.relativeType() || row.addend() == null) continue;
                    long fileOffset = -1;
                    int mappings = 0, targets = 0, protections = 0;
                    for (var segment : image.segments()) {
                        check(cancelled);
                        requireEvidence(++comparisons <= 16L * 1024 * 1024, "relative pointer mapping budget exceeded");
                        if (segment.type == 1) {
                            if (UnsignedAddress.overlaps(segment.virtualAddress, segment.memorySize, row.address(), width)) {
                                mappings++;
                                if (UnsignedAddress.contains(segment.virtualAddress, segment.fileSize, row.address(), width) &&
                                        (segment.flags & 6) == 6 && (segment.flags & 1) == 0) {
                                    fileOffset = Math.addExact(segment.offset, row.address() - segment.virtualAddress);
                                }
                            }
                            if (UnsignedAddress.contains(segment.virtualAddress, segment.memorySize, row.addend(), 1) &&
                                    (segment.flags & 4) != 0) targets++;
                        }
                        else if (segment.type == 0x6474e552L &&
                                UnsignedAddress.contains(segment.virtualAddress, segment.memorySize, row.address(), width)) protections++;
                    }
                    if (mappings != 1 || targets != 1 || protections != 1 || fileOffset < 0) continue;
                    int writers = 0;
                    for (var write : effects.writes()) {
                        check(cancelled);
                        requireEvidence(++comparisons <= 16L * 1024 * 1024, "relative pointer writer budget exceeded");
                        if (UnsignedAddress.overlaps(row.address(), width, write.address(), write.size())) writers++;
                    }
                    requireEvidence(writers == 1, "relative pointer has overlapping loader writes");
                    var bytes = ByteBuffer.allocate(width);
                    while (bytes.hasRemaining()) {
                        check(cancelled);
                        int count = input.read(bytes, fileOffset + bytes.position());
                        if (count <= 0) throw new IOException("short relative pointer input");
                    }
                    result.add(new Pointer(row.address(), row.addend(), row.recordOffset(), fileOffset, sha256(bytes.array())));
                    requireEvidence(result.size() <= 64, "relative pointer candidate budget exceeded");
                }
            }
            image.requireUnchanged(input);
        }
        result.sort((left, right) -> Long.compareUnsigned(left.address(), right.address()));
        check(cancelled);
        return List.copyOf(result);
    }

    private static String sha256(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }
    private static void requireEvidence(boolean value, String message) {
        if (!value) throw new Unavailable(message);
    }
    private static void check(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("relative pointer inventory cancelled");
    }
}
