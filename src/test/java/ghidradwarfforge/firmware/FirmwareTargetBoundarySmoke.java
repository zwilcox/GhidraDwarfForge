package ghidradwarfforge.firmware;

import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** Valid metadata is distinct from an admitted firmware implementation profile. */
final class FirmwareTargetBoundarySmoke {
    private static int checks;

    static int check() {
        checks = 0;
        var canonical = FirmwareTarget.select("cortex-m3");
        require(canonical.equals(FirmwareTarget.CORTEX_M3), "registry selects exact documented profile");
        for (int field = 0; field < 6; field++) {
            for (String invalid : new String[] {null, "", " \t\n", "bad\0identity"}) {
                String[] text = identity(); text[field] = invalid;
                reject(() -> target(text, 40, 32, 32, ByteOrder.LITTLE_ENDIAN, 0x05000000L), IllegalArgumentException.class);
            }
            String[] changed = identity(); changed[field] += "-different";
            var contradictory = target(changed, 40, 32, 32, ByteOrder.LITTLE_ENDIAN, 0x05000000L);
            reject(contradictory::requireSupported, IllegalArgumentException.class);
            reject(contradictory::metadataSections, IllegalArgumentException.class);
        }
        for (int machine : new int[] {Integer.MIN_VALUE, -1, 0, 65536, Integer.MAX_VALUE}) {
            reject(() -> target(identity(), machine, 32, 32, ByteOrder.LITTLE_ENDIAN, 0), IllegalArgumentException.class);
        }
        for (int width : new int[] {Integer.MIN_VALUE, 0, 16, 31, 33, 63, 65, Integer.MAX_VALUE}) {
            reject(() -> target(identity(), 40, width, 32, ByteOrder.LITTLE_ENDIAN, 0), IllegalArgumentException.class);
            reject(() -> target(identity(), 40, 32, width, ByteOrder.LITTLE_ENDIAN, 0), IllegalArgumentException.class);
        }
        for (long flags : new long[] {Long.MIN_VALUE, -1, 0x1_0000_0000L, Long.MAX_VALUE}) {
            reject(() -> target(identity(), 40, 32, 32, ByteOrder.LITTLE_ENDIAN, flags), IllegalArgumentException.class);
        }
        reject(() -> target(identity(), 40, 32, 32, null, 0), NullPointerException.class);
        reject(() -> FirmwareTarget.select(null), NullPointerException.class);
        for (String profile : List.of("", "CORTEX-M3", "cortex-m3 ", "unknown")) {
            reject(() -> FirmwareTarget.select(profile), IllegalArgumentException.class);
        }
        for (int machine : new int[] {1, 40, 65535}) {
            for (int address : new int[] {32, 64}) {
                for (int pointer : new int[] {32, 64}) {
                    for (var order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
                        for (long flags : new long[] {0, 0x05000000L, 0xffff_ffffL}) {
                            var descriptor = target(identity(), machine, address, pointer, order, flags);
                            require(descriptor.machine() == machine && descriptor.addressBits() == address &&
                                descriptor.pointerBits() == pointer && descriptor.byteOrder() == order && descriptor.elfFlags() == flags,
                                "metadata fields narrowed or normalized");
                            boolean admitted = machine == 40 && address == 32 && pointer == 32 &&
                                order == ByteOrder.LITTLE_ENDIAN && flags == 0x05000000L;
                            if (admitted) descriptor.requireSupported();
                            else {
                                reject(descriptor::requireSupported, IllegalArgumentException.class);
                                reject(descriptor::metadataSections, IllegalArgumentException.class);
                            }
                        }
                    }
                }
            }
        }
        var first = canonical.metadataSections();
        require(first.size() == 1 && first.getFirst().name().equals(".ARM.attributes") &&
            first.getFirst().type() == 0x70000003L, "profile metadata identity");
        byte[] original = first.getFirst().bytes().clone();
        first.getFirst().bytes()[0] ^= 1;
        require(Arrays.equals(original, canonical.metadataSections().getFirst().bytes()), "caller modified future profile metadata");
        reject(first::clear, UnsupportedOperationException.class);
        require(FirmwareTarget.select("cortex-m3").equals(canonical), "refused descriptors changed registered profile");
        require(Arrays.equals(canonical.metadataSections().getFirst().bytes(), new byte[] {0x41, 21, 0, 0, 0, 'a', 'e', 'a', 'b', 'i', 0,
            1, 11, 0, 0, 0, 6, 10, 7, 77, 9, 2}), "cortex-m3 metadata bytes changed");
        profiles();
        System.out.println("firmware-target-boundaries=PASS checks=" + checks);
        return checks;
    }

    /** Expected values from GCC 13.2 -mcpu/-mfpu/-mfloat-abi objects, decoded independently. */
    private record Expected(String profile, String language, long flags, Map<Integer, Integer> tags,
            boolean thumb2, int doubleRegisters, boolean doublePrecision) { }

    private static void profiles() {
        String cortex = "ARM:LE:32:Cortex";
        String v8m = "ARM:LE:32:v8-m";
        var v6m = Map.of(6, 12, 7, 77, 9, 1);
        var v7em = Map.of(6, 13, 7, 77, 9, 2);
        var v8m33 = Map.of(6, 17, 7, 77, 9, 3, 46, 1);
        var expected = List.of(
            new Expected("cortex-m0", cortex, 0x05000000L, v6m, false, 0, false),
            new Expected("cortex-m0plus", cortex, 0x05000000L, v6m, false, 0, false),
            new Expected("cortex-m3", cortex, 0x05000000L, Map.of(6, 10, 7, 77, 9, 2), true, 0, false),
            new Expected("cortex-m4", cortex, 0x05000000L, v7em, true, 0, false),
            new Expected("cortex-m4f", cortex, 0x05000400L, Map.of(6, 13, 7, 77, 9, 2, 10, 6, 27, 1, 28, 1),
                true, 16, false),
            new Expected("cortex-m7", cortex, 0x05000000L, v7em, true, 0, false),
            new Expected("cortex-m7f", cortex, 0x05000400L, Map.of(6, 13, 7, 77, 9, 2, 10, 8, 28, 1), true, 16, true),
            new Expected("cortex-m33", v8m, 0x05000000L, v8m33, true, 0, false),
            new Expected("cortex-m33f", v8m, 0x05000400L,
                Map.of(6, 17, 7, 77, 9, 3, 10, 8, 27, 1, 28, 1, 46, 1), true, 16, false));
        require(FirmwareTarget.profileNames().equals(expected.stream().map(Expected::profile).toList()),
            "documented profile inventory changed");
        for (var row : expected) {
            var target = FirmwareTarget.select(row.profile());
            target.requireSupported();
            require(target.profile().equals(row.profile()) && target.languageId().equals(row.language()) &&
                target.compilerSpecId().equals("default") && target.machine() == 40 && target.addressBits() == 32 &&
                target.pointerBits() == 32 && target.byteOrder() == ByteOrder.LITTLE_ENDIAN &&
                target.elfFlags() == row.flags() && target.instructionMode().equals("Thumb-only") &&
                target.abi().equals(row.flags() == 0x05000400L ? "AAPCS32-VFP" : "AAPCS32-base"),
                "profile identity changed: " + row.profile());
            require(target.codeLimits().equals(new FirmwareTarget.CodeLimits(row.thumb2(), row.doubleRegisters(),
                row.doublePrecision())), "profile code limits changed: " + row.profile());
            var section = target.metadataSections().getFirst();
            require(decode(section.bytes()).equals(row.tags()), "profile attributes changed: " + row.profile());
            var copy = new String[] {row.profile(), target.architecture(), target.abi(), target.instructionMode(),
                target.languageId(), target.compilerSpecId()};
            for (long flags : new long[] {0x05000000L, 0x05000200L, 0x05000400L}) {
                var variant = target(copy, 40, 32, 32, ByteOrder.LITTLE_ENDIAN, flags);
                if (flags == row.flags()) variant.requireSupported();
                else reject(variant::requireSupported, IllegalArgumentException.class);
            }
            for (String language : new String[] {cortex, v8m}) {
                copy[4] = language;
                var variant = target(copy, 40, 32, 32, ByteOrder.LITTLE_ENDIAN, row.flags());
                if (language.equals(row.language())) variant.requireSupported();
                else reject(variant::codeLimits, IllegalArgumentException.class);
            }
        }
        for (String profile : List.of("cortex-m0+", "cortex-m4F", "cortex-m3f", "cortex-m55", "cortex-m7-sp")) {
            reject(() -> FirmwareTarget.select(profile), IllegalArgumentException.class);
        }
    }

    /** Independent AAELF32 public-subsection decoder for single-byte ULEB128 values. */
    private static Map<Integer, Integer> decode(byte[] bytes) {
        var buffer = java.nio.ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        require(buffer.get() == 'A', "attribute format version");
        require(buffer.getInt() == bytes.length - 1, "vendor subsection length");
        byte[] vendor = new byte[6];
        buffer.get(vendor);
        require(Arrays.equals(vendor, "aeabi\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII)), "vendor");
        require(buffer.get() == 1 && buffer.getInt() == buffer.remaining() + 5, "file-scope attributes");
        var result = new java.util.LinkedHashMap<Integer, Integer>();
        int previous = 0;
        while (buffer.hasRemaining()) {
            int tag = buffer.get();
            int value = buffer.get();
            require(tag > previous && tag > 0 && value > 0, "ascending nonzero single-byte attributes");
            previous = tag;
            result.put(tag, value);
        }
        return result;
    }

    private static String[] identity() {
        return new String[] {"cortex-m3", "ARMv7-M", "AAPCS32-base", "Thumb-only", "ARM:LE:32:Cortex", "default"};
    }
    private static FirmwareTarget target(String[] text, int machine, int address, int pointer, ByteOrder order, long flags) {
        return new FirmwareTarget(text[0], text[1], text[2], machine, address, pointer, order, text[3], text[4], text[5], flags);
    }
    private static void reject(Runnable action, Class<? extends RuntimeException> kind) {
        try { action.run(); }
        catch (RuntimeException expected) {
            require(kind.isInstance(expected), "wrong refusal: " + expected);
            return;
        }
        throw new AssertionError("invalid or unsupported firmware identity accepted");
    }
    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }
}
