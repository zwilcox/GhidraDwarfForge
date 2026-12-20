package ghidradwarfforge.validation;

import ghidradwarfforge.targets.DwarfValidationProfile;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Common information entries, frame description entries and their host-independent unwind programs. */
final class DwarfFrames {
    record Result(long count, List<String> alignment) {}
    record Bases(Long section, Long text, Long got) {}
    private record Cie(int width, int offsetWidth, int version, long codeAlignment, boolean augmented,
            int lsdaEncoding, int addressEncoding, DwarfFrameInstructions.Rules initial) {}

    private final Map<String, DwarfInput> sections;
    private final Map<String, Long> addresses;
    private final int elfWidth, machine;
    private final boolean bigEndian;
    private final List<String> alignment = new ArrayList<>();
    /** With code, each FDE must describe executable code, and no two in one section may overlap. */
    private final DwarfAddressSpace code;
    private final Ranges described = new Ranges();
    private long count;

    /**
     * The described ranges of one section, as unsigned first and last addresses. Two longs per FDE cost less than
     * the smallest FDE that encodes them, so a crafted section cannot make the overlap check outgrow its input.
     */
    private static final class Ranges {
        private long[] first = new long[0];
        private long[] last = new long[0];
        private int size;

        void add(BigInteger begin, BigInteger end) {
            reserve(1);
            // A nonempty range ends at most at 2^64, so its last address fits.
            first[size] = ordered(begin.longValue());
            last[size] = ordered(end.subtract(BigInteger.ONE).longValue());
            size++;
        }

        void addAll(Ranges other) {
            reserve(other.size);
            System.arraycopy(other.first, 0, first, size, other.size);
            System.arraycopy(other.last, 0, last, size, other.size);
            size += other.size;
        }

        private void reserve(int more) {
            int needed = Math.addExact(size, more);
            if (needed <= first.length) return;
            int capacity = Math.max(needed, Math.max(16, first.length + (first.length >> 1)));
            first = Arrays.copyOf(first, capacity);
            last = Arrays.copyOf(last, capacity);
        }

        /**
         * Closed ranges are disjoint exactly when, with first and last addresses sorted separately, every first
         * address follows the previous last one. The first that does not is the start of the earliest range that
         * overlaps another.
         */
        void requireDisjoint(String name) throws IOException {
            Arrays.sort(first, 0, size);
            Arrays.sort(last, 0, size);
            for (int index = 1; index < size; index++) {
                if (first[index] <= last[index - 1]) {
                    throw new IOException("overlapping FDE ranges in " + name + " at 0x" +
                        Long.toHexString(ordered(first[index])));
                }
            }
        }

        void clear() {
            first = new long[0];
            last = new long[0];
            size = 0;
        }

        /** Flipping the sign bit maps unsigned order onto signed order, and back. */
        private static long ordered(long value) {
            return value ^ Long.MIN_VALUE;
        }
    }

    private DwarfFrames(Map<String, DwarfInput> sections, Map<String, Long> addresses, int elfWidth,
            int machine, boolean bigEndian, DwarfAddressSpace code) {
        this.sections = sections;
        this.addresses = addresses;
        this.elfWidth = elfWidth;
        this.machine = machine;
        this.bigEndian = bigEndian;
        this.code = code;
    }

    /**
     * The code an exported image's FDEs must describe. Forge writes an export's call-frame information, so each FDE
     * there must describe code, once. Original files keep what their producers wrote. Every section of a relocatable
     * object starts at zero, so its FDE addresses become distinct only once it is linked.
     */
    static DwarfAddressSpace exportedCode(DwarfUnits.Mode mode, int elfType, DwarfAddressSpace code) {
        return mode == DwarfUnits.Mode.EXPORT && elfType != 1 ? code : null;
    }

    static Result verify(Map<String, DwarfInput> sections, Map<String, Long> addresses, int width,
            int machine, boolean bigEndian, DwarfAddressSpace code) throws IOException {
        var frames = new DwarfFrames(sections, addresses, width, machine, bigEndian, code);
        frames.read(".eh_frame", true);
        frames.read(".debug_frame", false);
        return new Result(frames.count, List.copyOf(frames.alignment));
    }

    private void read(String name, boolean eh) throws IOException {
        var section = sections.get(name);
        if (section == null || section.end() == 0) return;
        for (var input : section.fragments()) {
            if (input.remaining() != 0) readFragment(name, eh, input);
        }
        described.requireDisjoint(name);
        described.clear();
    }

    private void readFragment(String name, boolean eh, DwarfInput input) throws IOException {
        if (!eh || !hasExtendedRecord(input.at(input.position()))) {
            readEntries(name, eh, input, 8);
            return;
        }
        // An extended FDE can refer back to a DWARF32 CIE. Discard the
        // diagnostics of a failed trial and reject two plausible layouts.
        var standard = new DwarfFrames(sections, addresses, elfWidth, machine, bigEndian, code);
        var gnu = new DwarfFrames(sections, addresses, elfWidth, machine, bigEndian, code);
        IOException standardFailure = null;
        try {
            standard.readEntries(name, eh, input.at(input.position()), 4);
        }
        catch (IOException failure) {
            standardFailure = failure;
        }
        DwarfFrames accepted = gnu;
        try {
            gnu.readEntries(name, eh, input, 8);
        }
        catch (IOException failure) {
            if (standardFailure != null) throw new IOException(standardFailure.getMessage() +
                " (GNU interpretation: " + failure.getMessage() + ")", standardFailure);
            accepted = standard;
        }
        input.require(accepted != gnu || standardFailure != null, "ambiguous extended .eh_frame CIE pointer width");
        input.require(alignment.size() + accepted.alignment.size() <= 65_536, "frame diagnostic count exceeds 65536");
        count += accepted.count;
        alignment.addAll(accepted.alignment);
        described.addAll(accepted.described);
    }

    private void readEntries(String name, boolean eh, DwarfInput input, int maxIdBytes) throws IOException {
        int fragmentStart = input.position();
        var cies = new HashMap<Long, Cie>();
        Long sectionAddress = eh ? addresses.get(name) : null;
        if (eh && input.physicalSection() != null) sectionAddress = input.physicalSection().address();
        var bases = new Bases(sectionAddress == null ? null : Long.valueOf(sectionAddress - fragmentStart),
            addresses.get(".text"), addresses.get(".got"));
        boolean irix = !eh && input.at(fragmentStart).integer(4) == 0;
        if (irix) input.require(elfWidth == 8 && bigEndian, "zero .debug_frame entry length");
        while (input.remaining() > 0) {
            int start = input.position();
            int offsetWidth;
            DwarfInput body;
            if (irix) {
                input.require(input.remaining() >= 8, "truncated IRIX frame length");
                long length = input.integer(8);
                input.require(length >= 8 && length <= input.remaining(), "truncated IRIX frame");
                body = input.take(length);
                offsetWidth = 8;
            }
            else {
                if (eh && input.at(start).integer(4) == 0) break;
                var contribution = input.contribution();
                body = contribution.body();
                offsetWidth = contribution.offsetWidth();
            }
            int pointerAt = body.position();
            long id = body.relocated(Math.min(maxIdBytes, offsetWidth));
            boolean common = eh ? id == 0 : id == (offsetWidth == 8 ? -1L : 0xffff_ffffL);
            Cie cie;
            if (common) {
                cie = cie(body, bases, offsetWidth);
                cies.put((long)start, cie);
            }
            else {
                long target = eh ? pointerAt - id : fragmentStart + id;
                cie = cies.get(target);
                body.require(cie != null, "FDE does not reference a preceding CIE boundary");
                fde(body, bases, cie);
            }
            int size = input.position() - start;
            if (size % (irix ? 8 : cie.width()) != 0) {
                body.require(eh, irix ? "misaligned IRIX frame" : "misaligned .debug_frame entry");
                body.require(alignment.size() < 65_536, "frame diagnostic count exceeds 65536");
                alignment.add("frame_alignment section=.eh_frame kind=" + (common ? "cie" : "fde") + " offset=" +
                    start + " size=" + size + " address_size=" + cie.width());
            }
            count++;
        }
    }

    private static boolean hasExtendedRecord(DwarfInput records) throws IOException {
        while (records.remaining() != 0 && records.at(records.position()).integer(4) != 0) {
            if (records.contribution().offsetWidth() == 8) return true;
        }
        return false;
    }

    private Cie cie(DwarfInput body, Bases bases, int offsetWidth) throws IOException {
        int version = body.u8();
        body.require(version == 1 || version == 3 || version == 4, "unsupported CIE version");
        int augmentationAt = body.position();
        body.string();
        var augmentation = body.at(augmentationAt);
        int width = elfWidth;
        if (version == 4) {
            width = body.u8();
            body.require(width == 1 || width == 2 || width == 4 || width == 8, "invalid CIE address size");
            body.require(body.u8() == 0, "segmented CFI unsupported");
        }
        long codeAlignment = body.leb(false);
        body.leb(true); // Data alignment multiplies a register offset, without changing row validity.
        if (version == 1) body.u8(); else DwarfFrameInstructions.register(body);
        int fde = 0, lsda = 0xff;
        DwarfInput extra = null;
        boolean bKey = false, tagged = false;
        for (int at = augmentation.position(), ch = augmentation.u8(); ch != 0; ch = augmentation.u8()) {
            switch (ch) {
                case 'z' -> {
                    body.require(augmentation.position() == at + 1, "invalid CIE z augmentation");
                    extra = body.take(body.leb(false));
                }
                case 'S' -> { /* Signal trampoline. */ }
                case 'B' -> {
                    body.require(DwarfValidationProfile.hasAarch64FrameMarkers(machine) && !bKey, "unexpected B-key frame marker for target");
                    bKey = true;
                }
                case 'G' -> {
                    body.require(DwarfValidationProfile.hasAarch64FrameMarkers(machine) && !tagged, "unexpected tagged-frame marker for target");
                    tagged = true;
                }
                case 'P', 'L', 'R' -> {
                    body.require(extra != null, "CIE augmentation missing z data");
                    int encoding = extra.u8();
                    validateEncoding(encoding, ch == 'L', extra);
                    if (ch == 'P') pointer(extra, encoding, width, bases, null, true);
                    else if (ch == 'L') lsda = encoding;
                    else fde = encoding;
                }
                default -> body.require(false, "unknown CIE augmentation");
            }
        }
        var initial = DwarfFrameInstructions.read(body, width, offsetWidth, version, codeAlignment, fde, bases,
            machine, null, BigInteger.ZERO, null);
        return new Cie(width, offsetWidth, version, codeAlignment, extra != null, lsda, fde, initial);
    }

    private void fde(DwarfInput body, Bases bases, Cie cie) throws IOException {
        long start = pointer(body, cie.addressEncoding(), cie.width(), bases, null);
        long length = encoded(body, cie.addressEncoding(), cie.width(), false);
        var begin = DwarfAddressSpace.unsigned(start);
        var end = begin.add(DwarfAddressSpace.unsigned(length));
        body.require(end.compareTo(BigInteger.ONE.shiftLeft(8 * cie.width())) <= 0, "FDE range exceeds target address space");
        if (code != null && !begin.equals(end)) {
            if (!code.containsCode(begin, end, false)) {
                body.require(false, "FDE range 0x" + begin.toString(16) + "..0x" + end.toString(16) +
                    " outside a valid .text range");
            }
            described.add(begin, end);
        }
        if (cie.augmented()) {
            var extra = body.take(body.leb(false));
            if (cie.lsdaEncoding() != 0xff) pointer(extra, cie.lsdaEncoding(), cie.width(), bases, start);
        }
        DwarfFrameInstructions.read(body, cie.width(), cie.offsetWidth(), cie.version(), cie.codeAlignment(),
            cie.addressEncoding(), bases, machine, cie.initial(), begin, end);
    }

    static long pointer(DwarfInput input, int encoding, int width, Bases bases, Long function) throws IOException {
        return pointer(input, encoding, width, bases, function, false);
    }

    private static long pointer(DwarfInput input, int encoding, int width, Bases bases, Long function,
            boolean personality) throws IOException {
        int offset = input.position();
        Long base = switch (encoding & 0x70) {
            case 0 -> Long.valueOf(0);
            case 0x10 -> bases.section() == null ? null : Long.valueOf(bases.section() + offset);
            case 0x20 -> bases.text();
            case 0x30 -> bases.got();
            case 0x40 -> function;
            default -> throw new IOException("unsupported CFI pointer encoding");
        };
        input.require(base != null, "CFI relative pointer has no base");
        boolean externalPersonality = personality && ((encoding & 0x70) == 0 || (encoding & 0x70) == 0x10);
        long result = encoded(input, encoding, width, externalPersonality) + base;
        return width == 8 ? result : result & ((1L << (8 * width)) - 1);
    }

    private static void validateEncoding(int encoding, boolean allowOmit, DwarfInput input) throws IOException {
        if (encoding == 0xff && allowOmit) return;
        int format = encoding & 15;
        input.require((format <= 4 || (format >= 9 && format <= 12)) && (encoding & 0x70) <= 0x40,
            "unsupported CFI pointer encoding");
    }

    private static long encoded(DwarfInput input, int encoding, int width, boolean personality) throws IOException {
        boolean relative = (encoding & 0x70) == 0x10;
        return switch (encoding & 15) {
            case 0 -> input.relocated(width, personality, relative);
            case 1 -> input.leb(false);
            case 2 -> input.relocated(2, personality, relative);
            case 3 -> input.relocated(4, personality, relative);
            case 4, 12 -> input.relocated(8, personality, relative);
            case 9 -> input.leb(true);
            case 10 -> (short)input.relocated(2, personality, relative);
            case 11 -> (int)input.relocated(4, personality, relative);
            default -> throw new IOException("invalid CFI pointer format");
        };
    }
}
