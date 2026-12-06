package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;

/** Independent frame carriers exercise framing, address encodings and transactional publication. */
public final class SectionlessUnwindSmoke {
    private static int checks;

    public static void main(String[] args) throws Exception {
        SectionlessUnwindBoundarySmoke.run();
        Path root = Files.createTempDirectory("forge-sectionless-unwind-");
        for (boolean wide : List.of(false, true)) {
            for (ByteOrder order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
                for (int form : List.of(0, 2, 3, 4, 10, 11, 12)) {
                    for (int application : List.of(0, 0x10, 0x30)) {
                        // Negative PC-relative values need signed encodings.
                        if (application != 0 && form < 10) continue;
                        positive(root, fixture(wide, order, application | form));
                    }
                }
                windowBoundaries(root, wide, order);
                byte[] valid = fixture(wide, order, 0x3b);
                if (wide) {
                    for (long base : new long[] {Long.MAX_VALUE - 0x106, 0xffff_ffff_8100_0000L, -0x900L}) {
                        byte[] high = valid.clone();
                        var header = ByteBuffer.wrap(high).order(order);
                        header.putLong(80, base).putLong(136, base + 0x200);
                        Path input = root.resolve("upper-half");
                        Files.write(input, high);
                        if (base == -0x900L) {
                            header.putInt(0x20c, 0x8f0 - 0x200).putInt(0x31c, 0x8f0 - 0x31c);
                            Files.write(input, high);
                        }
                        long pc = base + (base == -0x900L ? 0x8f0 : 0x100);
                        var image = ElfImage.read(input);
                        var frame = OriginalFrameSources.inspect(image, () -> false).sources().getFirst().records().frames().getFirst();
                        require(frame.address() == pc && frame.size() == 16, "sectionless frame lookup or PC-relative decoding lost the target address");
                        if (order == ByteOrder.LITTLE_ENDIAN) {
                            var coverage = OriginalUnwindCoverage.inspect(image, () -> false);
                            require(coverage.intervals().equals(List.of(new OriginalUnwindCoverage.Interval(pc, pc + 16))),
                                "original coverage lost the FDE extent");
                            require(!coverage.overlaps(pc - 1, 1) && coverage.overlaps(pc - 1, 2) &&
                                coverage.overlaps(pc + 15, 1) && !coverage.overlaps(pc + 16, 1),
                                "original coverage lost an instruction boundary");
                        }
                        require(Arrays.equals(Files.readAllBytes(input), high), "upper-half frame lookup changed original");
                    }
                }
                extendedFrames(root, wide, order);
                allocationObservation(root, valid, wide, order);
                originalFrameView(root, valid, wide, order);
                for (String mutation : List.of("version", "pointer-form", "table-form", "count-relative",
                        "count-zero", "count-large", "header-short", "header-mapping", "frame-outside",
                        "frame-bss", "length-zero", "length-extended", "length-excessive", "cie-pointer",
                        "cie-short", "cie-version", "fde-short", "fde-in-middle", "unindexed-fde", "truncated-record", "duplicate-header",
                        "overlapping-load", "overflow-load", "table-truncated")) {
                    byte[] bad = valid.clone();
                    mutate(bad, mutation, wide, order);
                    Path path = root.resolve("bad");
                    Files.write(path, bad);
                    var messages = new ArrayList<String>();
                    require(SectionlessUnwind.find(ElfImage.read(path), () -> false, messages::add) == null,
                        "accepted " + mutation);
                    require(messages.size() == 1 && messages.getFirst().startsWith("Omitted original .eh_frame:"),
                        "missing diagnostic " + mutation);
                    try {
                        OriginalFrameView.create(path, root, () -> false);
                        throw new AssertionError("frame view accepted " + mutation);
                    }
                    catch (IOException expected) { checks++; }
                    Path output = root.resolve("omitted.dbg");
                    if (mutation.equals("overflow-load")) {
                        Files.writeString(output, "previous");
                        try {
                            new MatchedElfSidecarWriter().write(ElfImage.read(path), output,
                                Map.of(".debug_info", new byte[] {1}), List.of(), () -> false);
                            throw new AssertionError("invalid load allocation accepted");
                        }
                        catch (IllegalArgumentException expected) {
                            require(Files.readString(output).equals("previous"), "invalid load replaced prior output");
                        }
                        continue;
                    }
                    new MatchedElfSidecarWriter().write(ElfImage.read(path), output,
                        Map.of(".debug_info", new byte[] {1}), List.of(), () -> false, ignored -> { });
                    require(ElfImage.read(output).sections().stream().noneMatch(s -> s.name.equals(".eh_frame")),
                        "published unsupported metadata " + mutation);
                    require(Arrays.equals(Files.readAllBytes(path), bad), "malformed input changed");
                }
                cancellation(root, valid);
                byte[] absent = valid.clone();
                ByteBuffer.wrap(absent).order(order).putInt(wide ? 120 : 84, 0);
                Path path = root.resolve("absent");Files.write(path, absent);
                require(SectionlessUnwind.find(ElfImage.read(path), () -> false,
                    ignored -> { throw new AssertionError("absent header diagnosed as malformed"); }) == null,
                    "invented absent unwind header");
                Path changed = root.resolve("changed");Files.write(changed, valid);
                var image = ElfImage.read(changed);
                Files.setLastModifiedTime(changed, FileTime.fromMillis(Files.getLastModifiedTime(changed).toMillis() + 10000));
                try {
                    SectionlessUnwind.find(image, () -> false, ignored -> { });
                    throw new AssertionError("changed source accepted");
                }
                catch (IOException expected) { checks++; }
            }
        }
        System.out.println("sectionless-unwind-smoke=PASS checks=" + checks);
    }

    private static void originalFrameView(Path root, byte[] original, boolean wide, ByteOrder order)
            throws Exception {
        Path input = root.resolve("frame-view-input");
        Files.write(input, original);
        Path view = OriginalFrameView.create(input, root, () -> false);
        byte[] bytes = Files.readAllBytes(view);
        var fields = ByteBuffer.wrap(bytes).order(order);
        require((wide ? fields.getLong(32) : fields.getInt(28)) == 0 &&
            fields.getShort(wide ? 54 : 42) == 0 && fields.getShort(wide ? 56 : 44) == 0,
            "frame view retained active program headers");
        require(fields.getShort(wide ? 60 : 48) == 3 && fields.getShort(wide ? 62 : 50) == 2,
            "frame view has unexpected sections");
        // Compare every original byte independently of the production prefix
        // observer, except precisely the disabled table/new section fields.
        int[] mutable = wide ? new int[] {32, 48, 54, 64} : new int[] {28, 36, 42, 52};
        for (int at = 0; at < original.length; at++) {
            if (at >= mutable[0] && at < mutable[1] || at >= mutable[2] && at < mutable[3]) continue;
            require(bytes[at] == original[at], "frame view changed copied byte " + at);
        }
        var image = ElfImage.read(view);
        require(image.sections().stream().map(section -> section.name).toList()
            .equals(List.of("", ".eh_frame", ".shstrtab")), "unexpected frame view section names");
        var proof = InheritedFrameBytes.compare(input, view, () -> false);
        require(proof.fromProgramHeaders() && proof.originalOffset() == 0x300 && proof.address() == 0x4300 &&
            proof.bytes() == 40, "frame proof does not describe the original search table");
        bytes[0x327] ^= 1;
        Files.write(view, bytes);
        try {
            InheritedFrameBytes.compare(input, view, () -> false);
            throw new AssertionError("changed frame payload accepted");
        }
        catch (IOException expected) { checks++; }
        try {
            OriginalFrameView.create(input, root, () -> true);
            throw new AssertionError("cancelled frame view accepted");
        }
        catch (CancellationException expected) { checks++; }
        require(Arrays.equals(Files.readAllBytes(input), original), "frame view changed original");
    }

    private static void allocationObservation(Path root, byte[] bytes, boolean wide, ByteOrder order)
            throws Exception {
        Path input = root.resolve("allocation-input");
        Path output = root.resolve("allocation-output");
        Files.write(input, bytes);
        new MatchedElfSidecarWriter().write(ElfImage.read(input), output,
            Map.of(".debug_info", new byte[] {1}), List.of(), () -> false);
        require(MatchedElfAllocations.compare(input, output).status() ==
            MatchedElfAllocations.Status.MATCHING_ALLOCATED_METADATA, "new unwind allocation was not recognized");
        byte[] candidate = Files.readAllBytes(output);
        var header = ByteBuffer.wrap(candidate).order(order);
        long sectionOffset = wide ? header.getLong(40) : Integer.toUnsignedLong(header.getInt(32));
        var section = ElfImage.read(output).sections().stream().filter(s -> s.name.equals(".eh_frame"))
            .findFirst().orElseThrow();
        int at = Math.toIntExact(sectionOffset + (wide ? 64 : 40) * section.originalIndex);
        String[] fields = { "sh_name", "sh_type", "sh_flags", "sh_addr", "sh_offset", "sh_size",
            "sh_link", "sh_info", "sh_addralign", "sh_entsize" };
        int[] offsets = wide ? new int[] { 0, 4, 8, 16, 24, 32, 40, 44, 48, 56 } :
            new int[] { 0, 4, 8, 12, 16, 20, 24, 28, 32, 36 };
        for (int field = 0; field < fields.length; field++) {
            byte[] changed = candidate.clone();
            var data = ByteBuffer.wrap(changed).order(order);
            boolean full = wide && field != 0 && field != 1 && field != 6 && field != 7;
            long old = full ? data.getLong(at + offsets[field]) : Integer.toUnsignedLong(data.getInt(at + offsets[field]));
            long value = field == 0 ? 0 : field == 8 ? 2 : field == 5 ? old - 1 : old + 1;
            if (full) data.putLong(at + offsets[field], value);
            else data.putInt(at + offsets[field], (int) value);
            Files.write(output, changed);
            var observed = MatchedElfAllocations.compare(input, output);
            require(observed.status() == MatchedElfAllocations.Status.DIFFERENT_METADATA &&
                observed.issue().orElseThrow().field().equals(fields[field]) &&
                observed.issue().orElseThrow().candidateIndex() == section.originalIndex,
                "unwind allocation mutation escaped: " + fields[field] + ": " + observed);
        }
        Files.write(output, candidate);
        byte[] changed = bytes.clone();
        changed[0x327] ^= 1;
        Files.write(input, changed);
        require(MatchedElfAllocations.compare(input, output).status() ==
            MatchedElfAllocations.Status.MATCHING_ALLOCATED_METADATA,
            "allocation observer incorrectly claimed frame-program byte identity");
    }

    private static void windowBoundaries(Path root, boolean wide, ByteOrder order) throws Exception {
        var path = root.resolve("two-frame-index");
        final int start = 0x300;
        final int firstFde = start + 20;
        for (int remaining : List.of(0, 1, 8, 9)) {
            int secondCie = start + 16 * 1024 - remaining;
            int secondFde = secondCie + 20;
            byte[] bytes = Arrays.copyOf(fixture(wide, order, 0x3b), secondFde + 20);
            var b = ByteBuffer.wrap(bytes).order(order);
            System.arraycopy(bytes, start, bytes, secondCie, 40);
            b.putInt(firstFde, secondCie - firstFde - 4);
            b.putInt(firstFde + 8, 0x4110 - (0x4000 + firstFde + 8));
            b.putInt(secondFde + 8, 0x4100 - (0x4000 + secondFde + 8));
            segment(b, wide, 0, 1, 0, 0x4000, bytes.length, bytes.length);
            segment(b, wide, 1, 0x6474e550, 0x200, 0x4200, 28, 28);
            b.putInt(0x208, 2);
            b.position(0x20c);
            // Sorted initial PCs, but the FDE at the greatest address is indexed first.
            for (long value : new long[] {0x4100, 0x4000 + secondFde, 0x4110, 0x4000 + firstFde}) {
                encoded(b, wide, 0x3b, value);
            }
            Files.write(path, bytes);
            var found = SectionlessUnwind.inventoryFromProgramHeaders(ElfImage.read(path), () -> false,
                message -> { throw new AssertionError(message); });
            require(found.section().offset == start && found.section().size == bytes.length - start &&
                found.initialLocations().equals(Map.of(0x4000L + firstFde, 0x4110L, 0x4000L + secondFde, 0x4100L)),
                "frame extent or PC identity lost across a buffered header");
            // The earlier FDE cannot consume the indexed FDE that determined the extent.
            b.putInt(firstFde, bytes.length - firstFde - 4);
            Files.write(path, bytes);
            var diagnostics = new ArrayList<String>();
            require(SectionlessUnwind.find(ElfImage.read(path), () -> false, diagnostics::add) == null &&
                diagnostics.getFirst().contains("search-table boundaries"), "overlapping frame escaped the complete walk");
        }
    }

    private static void positive(Path root, byte[] bytes) throws Exception {
        Path input = root.resolve("positive");Files.write(input, bytes);
        var image = ElfImage.read(input);
        var section = SectionlessUnwind.find(image, () -> false,
            message -> { throw new AssertionError(message); });
        require(section != null && section.address == 0x4300 && section.offset == 0x300 && section.size == 40,
            "incorrect original frame extent");
        require(section.type == 1 && section.flags == 2 && section.alignment == 1, "incorrect frame semantics");
        Path output = root.resolve("positive.dbg");
        for (int repeat = 0; repeat < 2; repeat++) {
            new MatchedElfSidecarWriter().write(image, output, Map.of(".debug_info", new byte[] {1}),
                List.of(new ElfLocalFunctionSymbol("alias", 0x4100, 16, 1)), () -> false);
            var result = ElfImage.read(output);
            var recovered = result.sections().stream().filter(s -> s.name.equals(".eh_frame")).findFirst().orElseThrow();
            require(Arrays.equals(result.sectionData(recovered), Arrays.copyOfRange(bytes, 0x300, 0x328)),
                "frame payload changed");
            require(result.sections().get(1).name.equals(".forge.load.0"), "load symbol index changed");
            require(Arrays.equals(Files.readAllBytes(input), bytes), "original changed");
            if (repeat == 0) Files.copy(output, root.resolve("first.dbg"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            else require(Arrays.equals(Files.readAllBytes(output), Files.readAllBytes(root.resolve("first.dbg"))),
                "nondeterministic metadata");
        }
    }

    private static void cancellation(Path root, byte[] bytes) throws Exception {
        Path input = root.resolve("cancel");Files.write(input, bytes);
        for (int threshold : List.of(1, 6, 12, 20, 30)) {
            var count = new AtomicInteger();
            Path output = root.resolve("cancel.dbg");Files.writeString(output, "previous");
            try {
                new MatchedElfSidecarWriter().write(ElfImage.read(input), output,
                    Map.of(".debug_info", new byte[] {1}), List.of(), () -> count.incrementAndGet() >= threshold);
                throw new AssertionError("cancellation ignored at " + threshold);
            }
            catch (CancellationException expected) {
                require(Files.readString(output).equals("previous"), "cancellation replaced prior output");
                require(Arrays.equals(Files.readAllBytes(input), bytes), "cancel changed input");
            }
        }
    }

    private static void extendedFrames(Path root, boolean wide, ByteOrder order) throws Exception {
        for (int idBytes : List.of(4, 8)) {
            byte[] elf = fixture(wide, order, 3);
            var b = ByteBuffer.wrap(elf).order(order);
            b.position(0x300);
            b.putInt(-1).putLong(20);
            if (idBytes == 8) b.putLong(0); else b.putInt(0);
            b.put(new byte[] {1, 'z', 'R', 0, 1, 0x78, 8, 1, 0x1b});
            while (b.position() < 0x320) b.put((byte) 0);
            b.putInt(-1).putLong(20);
            if (idBytes == 8) b.putLong(44); else b.putInt(44);
            b.putInt(0x4100 - 0x4000 - b.position()).putInt(16).put((byte) 0);
            b.putInt(0x210, 0x4320);
            Path path = root.resolve("extended");
            Files.write(path, elf);
            var image = ElfImage.read(path);
            var source = OriginalFrameSources.inspect(image, () -> false).sources().getFirst();
            require(source.programHeaders() && source.storedBytes() == 64 && source.records().cies() == 1 &&
                source.records().frames().getFirst().address() == 0x4100 && source.records().frames().getFirst().size() == 16,
                "extended indexed unwind ranges changed");
            b.putInt(0x20c, 0x4110);
            Files.write(path, elf);
            var messages = new ArrayList<String>();
            require(SectionlessUnwind.find(ElfImage.read(path), () -> false, messages::add) == null &&
                messages.getFirst().contains("entry disagrees"), "extended search index overrode FDE address");
        }
    }

    static byte[] fixture(boolean wide, ByteOrder order, int encoding) {
        ByteBuffer b = ByteBuffer.allocate(0x800).order(order);
        b.put(new byte[] {0x7f, 'E', 'L', 'F', (byte) (wide ? 2 : 1), (byte) (order == ByteOrder.LITTLE_ENDIAN ? 1 : 2), 1});
        b.putShort(16, (short) 2).putShort(18, (short) (wide ? 62 : 3)).putInt(20, 1);
        if (wide) {
            b.putLong(32, 64).putShort(52, (short) 64).putShort(54, (short) 56).putShort(56, (short) 3);
        }
        else {
            b.putInt(28, 52).putShort(40, (short) 52).putShort(42, (short) 32).putShort(44, (short) 3);
        }
        segment(b, wide, 0, 1, 0, 0x4000, 0x800, 0x900);
        b.position(0x200);b.put((byte) 1).put((byte) encoding).put((byte) 3).put((byte) encoding);
        encoded(b, wide, encoding, 0x4300);b.putInt(1);
        encoded(b, wide, encoding, 0x4100);encoded(b, wide, encoding, 0x4314);
        segment(b, wide, 1, 0x6474e550, 0x200, 0x4200, b.position() - 0x200, b.position() - 0x200);
        b.position(0x300);b.putInt(16).putInt(0).put((byte) 1).put((byte) 'z').put((byte) 'R').put((byte) 0);
        b.put((byte) 1).put((byte) 0x78).put((byte) 8).put((byte) 1).put((byte) 0x1b);
        b.position(0x314);b.putInt(16).putInt(24).putInt(0x4100 - 0x431c).putInt(16).putInt(0);
        return b.array();
    }

    private static void encoded(ByteBuffer b, boolean wide, int encoding, long address) {
        long value = address - ((encoding & 0xf0) == 0x10 ? 0x4000 + b.position() :
            (encoding & 0xf0) == 0x30 ? 0x4200 : 0);
        int form = encoding & 15;
        int width = form == 0 ? wide ? 8 : 4 : form == 2 || form == 10 ? 2 : form == 3 || form == 11 ? 4 : 8;
        if (width == 2) b.putShort((short) value);
        else if (width == 4) b.putInt((int) value);
        else b.putLong(value);
    }

    private static void segment(ByteBuffer b, boolean wide, int index, int type, long offset,
            long address, long fileSize, long memorySize) {
        int at = (wide ? 64 : 52) + index * (wide ? 56 : 32);
        b.putInt(at, type);
        if (wide) {
            b.putInt(at + 4, 5).putLong(at + 8, offset).putLong(at + 16, address)
                .putLong(at + 32, fileSize).putLong(at + 40, memorySize).putLong(at + 48, 1);
        }
        else {
            b.putInt(at + 4, (int) offset).putInt(at + 8, (int) address).putInt(at + 16, (int) fileSize)
                .putInt(at + 20, (int) memorySize).putInt(at + 24, 5).putInt(at + 28, 1);
        }
    }

    private static void mutate(byte[] bytes, String mutation, boolean wide, ByteOrder order) {
        ByteBuffer b = ByteBuffer.wrap(bytes).order(order);
        switch (mutation) {
            case "version" -> b.put(0x200, (byte) 2);
            case "pointer-form" -> b.put(0x201, (byte) 0x9b);
            case "table-form" -> b.put(0x203, (byte) 1);
            case "count-relative" -> b.put(0x202, (byte) 0x13);
            case "count-zero" -> b.putInt(0x208, 0);
            case "count-large" -> b.putInt(0x208, 262145);
            case "header-short" -> segment(b, wide, 1, 0x6474e550, 0x200, 0x4200, 3, 3);
            case "header-mapping" -> segment(b, wide, 1, 0x6474e550, 0x201, 0x4200, 20, 20);
            case "frame-outside" -> b.putInt(0x204, 0x1000);
            case "frame-bss" -> b.putInt(0x210, 0x680);
            case "length-zero" -> b.putInt(0x314, 0);
            case "length-extended" -> b.putInt(0x314, -1);
            case "length-excessive" -> b.putInt(0x314, 0x4000001);
            case "cie-pointer" -> b.putInt(0x318, 23);
            case "cie-short" -> b.putInt(0x300, 4);
            case "cie-version" -> b.put(0x308, (byte) 0);
            case "fde-short" -> b.putInt(0x314, 4);
            case "fde-in-middle" -> b.putInt(0x210, 0x118);
            case "unindexed-fde" -> { b.putInt(0x300, 16);b.putInt(0x304, 4); }
            case "truncated-record" -> b.putInt(0x300, 24);
            case "duplicate-header" -> segment(b, wide, 2, 0x6474e550, 0x200, 0x4200, 20, 20);
            case "overlapping-load" -> segment(b, wide, 2, 1, 0x200, 0x4200, 32, 32);
            case "overflow-load" -> segment(b, wide, 0, 1, 0, wide ? -2L : 0xfffffff0L, 0x800, 0x900);
            case "table-truncated" -> segment(b, wide, 1, 0x6474e550, 0x200, 0x4200, 16, 16);
            default -> throw new AssertionError(mutation);
        }
    }

    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
        checks++;
    }
}
