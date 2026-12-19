package ghidradwarfforge.elf;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;

import ghidradwarfforge.model.FunctionSymbol;

/** Independent carriers, symbol-version chains and failure-before-publication controls. */
public final class DynamicSymbolMirrorSmoke {
    private static int checks;

    public static void main(String[] args) throws Exception {
        if (args.length == 1) {
            checkLldRequirements(Path.of(args[0]));
            return;
        }
        if (args.length != 0) throw new IllegalArgumentException("Select one LLD fixture directory");
        Path root = Files.createTempDirectory("forge-dynamic-mirror-");
        for (boolean wide : List.of(false, true)) {
            for (ByteOrder order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
                DynamicNameBoundarySmoke.check(root, wide, order);
                requirementsCases(root, wide, order);
                versionIdentityCases(root, wide, order);
                sectionFramingCases(root, wide, order);
                for (boolean versioned : List.of(false, true)) {
                    for (boolean extended : List.of(false, true)) {
                        byte[] input = fixture(wide, order, versioned, extended);
                        positive(root, input, versioned);
                        for (String field : List.of("entsize", "size", "link", "info")) {
                            byte[] bad = input.clone();
                            LocalSymbolMergeSmoke.field(bad, 3, field, 0);
                            reject(root, bad);
                        }
                        byte[] bad = input.clone();
                        bytes(bad).putInt(0x200 + (wide ? 24 : 16), -1);
                        reject(root, bad);
                        bad = input.clone();
                        bad[0x200] = 1;
                        reject(root, bad);
                        bad = input.clone();
                        bad[0x180] = 1;
                        reject(root, bad);
                        bad = input.clone();
                        bad[0x200 + (wide ? 24 + 4 : 16 + 12)] = 0x12;
                        reject(root, bad);
                        bad = input.clone();
                        bytes(bad).putShort(0x200 + (wide ? 24 + 6 : 16 + 14), (short) 0xffff);
                        reject(root, bad);
                        if (versioned) {
                            for (int field : new int[] { 0, 2, 4, 6 }) {
                                bad = input.clone();
                                bytes(bad).putShort(0x280 + field, (short) 0xffff);
                                reject(root, bad);
                            }
                            for (int field : new int[] { 12, 16, 20, 24 }) {
                                bad = input.clone();
                                bytes(bad).putInt(0x280 + field, -1);
                                reject(root, bad);
                            }
                            bad = input.clone();
                            bytes(bad).putShort(0x280 + 28 + 4, (short) 2);
                            reject(root, bad);
                            bad = input.clone();
                            LocalSymbolMergeSmoke.field(bad, 6, "size", 6);
                            reject(root, bad);
                            bad = input.clone();
                            LocalSymbolMergeSmoke.field(bad, 6, "type", 1);
                            reject(root, bad);
                            bad = input.clone();
                            bytes(bad).putShort(0x270 + 6, (short) 99);
                            reject(root, bad);
                        }
                    }
                }
            }
        }
        System.out.println("dynamic-symbol-mirror-smoke=PASS checks=" + checks);
    }

    private static void checkLldRequirements(Path directory) throws Exception {
        for (String variant : List.of("lld-example", "lld-sectionless")) {
            var mirror = DynamicSymbolMirror.read(ElfImage.read(directory.resolve(variant)), () -> false);
            require(mirror != null && mirror.versionedDefinitions(), "missing versioned definitions in " + variant);
            for (String name : List.of("left_value@FORGE_LEFT_1", "right_value@FORGE_RIGHT_1")) {
                require(mirror.existingNames().contains(ByteBuffer.wrap(name.getBytes(StandardCharsets.US_ASCII))),
                    "missing LLD version requirement " + name + " in " + variant);
            }
        }
        System.out.println("lld-version-requirements=PASS checks=" + checks);
    }

    static byte[] fixture(boolean wide, ByteOrder order, boolean versioned, boolean extended) {
        byte[] original = LocalSymbolMergeSmoke.fixture(wide, order, extended, false);
        int headerWidth = wide ? 64 : 40;
        byte[] input = Arrays.copyOf(original, 0x400 + (versioned ? 8 : 6) * headerWidth);
        var b = bytes(input);
        String oldNames = new String(input, 0x310, (int) field(input, 5, "size"), StandardCharsets.US_ASCII);
        String names = oldNames.replace(".symtab", ".dynsym").replace(".strtab", ".dynstr");
        if (versioned) {
            names += ".gnu.version\0.gnu.version_d\0";
        }
        b.put(0x310, names.getBytes(StandardCharsets.US_ASCII));
        LocalSymbolMergeSmoke.field(input, 5, "size", names.length());
        LocalSymbolMergeSmoke.field(input, 3, "type", 11);
        LocalSymbolMergeSmoke.field(input, 3, "flags", 2);
        LocalSymbolMergeSmoke.field(input, 3, "address", 0x2200);
        LocalSymbolMergeSmoke.field(input, 2, "flags", 2);
        LocalSymbolMergeSmoke.field(input, 2, "address", 0x2180);
        if (versioned) {
            int end = (int) field(input, 2, "size");
            b.put(0x180 + end, new byte[] { 'V', '1', 0, 'V', '2', 0 });
            LocalSymbolMergeSmoke.field(input, 2, "size", end + 6);
            b.putShort(wide ? 60 : 48, (short) 8);
            long[] version = { names.indexOf(".gnu.version\0"), 0x6fffffffL, 2, 0x2270, 0x270, 8, 3, 0, 2, 2 };
            long[] definition = { names.indexOf(".gnu.version_d\0"), 0x6ffffffdL, 2, 0x2280, 0x280, 56, 2, 2, 4, 0 };
            String[] fields = { "name", "type", "flags", "address", "offset", "size", "link", "info", "alignment", "entsize" };
            for (int i = 0; i < fields.length; i++) {
                LocalSymbolMergeSmoke.field(input, 6, fields[i], version[i]);
                LocalSymbolMergeSmoke.field(input, 7, fields[i], definition[i]);
            }
            b.position(0x270);
            b.putShort((short) 0).putShort((short) 0).putShort((short) 0x8002).putShort((short) 3);
            for (int index = 0; index < 2; index++) {
                b.position(0x280 + index * 28);
                b.putShort((short) 1).putShort((short) 0).putShort((short) (index + 2)).putShort((short) 1)
                    .putInt(0).putInt(20).putInt(index == 0 ? 28 : 0).putInt(end + index * 3).putInt(0);
            }
        }
        return input;
    }

    private static void versionIdentityCases(Path root, boolean wide, ByteOrder order) throws Exception {
        int width = wide ? 24 : 16;
        byte[] input = fixture(wide, order, true, false);
        int firstName = (int) field(input, 2, "size") - 6;
        // GNU absolute version nodes are identities, not functions qualified a second time.
        byte[] nodes = input.clone();
        var nodeBytes = bytes(nodes);
        for (int index = 2; index < 4; index++) {
            int offset = 0x200 + index * width;
            nodeBytes.putInt(offset, firstName + (index - 2) * 3);
            nodeBytes.put(offset + (wide ? 4 : 12), (byte) 0x11);
            nodeBytes.putShort(offset + (wide ? 6 : 14), (short) 0xfff1);
            if (wide) {
                nodeBytes.putLong(offset + 8, 0).putLong(offset + 16, 0);
            }
            else {
                nodeBytes.putInt(offset + 4, 0).putInt(offset + 8, 0);
            }
        }
        var mirror = inventory(root, nodes);
        require(!mirror.versionedDefinitions(), "absolute version nodes acquired qualified identities");
        require(mirror.names().length == field(nodes, 2, "size"), "version node names were appended");
        for (int index = 2; index < 4; index++) {
            require(ByteBuffer.wrap(mirror.records()).order(order).getInt(index * width) ==
                firstName + (index - 2) * 3, "absolute version node name changed");
        }

        // Two dynamic entries may legitimately share a qualified spelling.
        byte[] shared = input.clone();
        bytes(shared).putInt(0x200 + width * 3, bytes(shared).getInt(0x200 + width * 2));
        bytes(shared).putShort(0x276, (short) 0x8002);
        mirror = inventory(root, shared);
        var records = ByteBuffer.wrap(mirror.records()).order(order);
        int qualified = records.getInt(width * 2);
        require(qualified == records.getInt(width * 3) && qualified == field(shared, 2, "size"),
            "duplicate qualified spelling was appended twice");
        require(new String(mirror.names(), qualified, mirror.names().length - qualified - 1,
            StandardCharsets.US_ASCII).equals("old_global@V1"), "wrong reused version identity");

        // A definition can name a parent through a second Verdaux entry.
        byte[] inherited = input.clone();
        var data = bytes(inherited);
        Arrays.fill(inherited, 0x280, 0x2c0, (byte) 0);
        data.position(0x280);
        data.putShort((short) 1).putShort((short) 0).putShort((short) 2).putShort((short) 2)
            .putInt(0).putInt(20).putInt(36).putInt(firstName).putInt(8).putInt(firstName + 3).putInt(0);
        data.putShort((short) 1).putShort((short) 0).putShort((short) 3).putShort((short) 1)
            .putInt(0).putInt(20).putInt(0).putInt(firstName + 3).putInt(0);
        LocalSymbolMergeSmoke.field(inherited, 7, "size", 64);
        positive(root, inherited, true);
        for (int following : new int[] { 0, 4, 29, -1 }) {
            byte[] bad = inherited.clone();
            bytes(bad).putInt(0x298, following);
            reject(root, bad);
        }
        byte[] bad = inherited.clone();
        bytes(bad).putInt(0x29c, 0);
        reject(root, bad);

        // Null/version metadata and escaped indices must never silently rename symbols.
        for (int nullVersion : new int[] { 1, 0x8000 }) {
            bad = input.clone();
            bytes(bad).putShort(0x270, (short) nullVersion);
            reject(root, bad);
        }
        bad = input.clone();
        bytes(bad).putInt(0x200 + width * 2, 0);
        reject(root, bad);
        bad = input.clone();
        bytes(bad).putShort(0x200 + width * 2 + (wide ? 6 : 14), (short) 8);
        reject(root, bad);
        bad = input.clone();
        bad[0x180 + (int) field(input, 2, "size") - 1] = 'X';
        reject(root, bad);
        byte[] absent = fixture(wide, order, false, false);
        LocalSymbolMergeSmoke.field(absent, 3, "type", 2);
        require(inventory(root, absent) == null, "static table was mistaken for a dynamic inventory");
    }

    private static DynamicSymbolMirror.Snapshot inventory(Path root, byte[] input) throws Exception {
        Path path = root.resolve("identity");
        Files.write(path, input);
        var result = DynamicSymbolMirror.read(ElfImage.read(path), () -> false);
        require(Arrays.equals(input, Files.readAllBytes(path)), "identity read changed the original");
        return result;
    }

    private record SectionChange(int section, String field, long value, String diagnostic) {
    }

    private static void sectionFramingCases(Path root, boolean wide, ByteOrder order) throws Exception {
        int width = wide ? 24 : 16;
        byte[] valid = fixture(wide, order, true, true);
        // The ELF container is readable, but its linked symbol metadata must be
        // rejected by the inventory reader before the publisher can replace a file.
        for (var change : List.of(
                new SectionChange(3, "size", width - 1, "dynamic symbol framing"),
                new SectionChange(3, "size", width * 4 - 1, "dynamic symbol framing"),
                new SectionChange(3, "info", 5, "dynamic symbol framing"),
                new SectionChange(3, "link", 8, "dynamic symbol framing"),
                new SectionChange(3, "flags", 0x802, "dynamic symbol framing"),
                new SectionChange(2, "type", 1, "dynamic string table"),
                new SectionChange(2, "size", 0, "dynamic string table"),
                new SectionChange(2, "flags", 0x802, "dynamic string table"),
                new SectionChange(4, "size", 12, "dynamic extended indices"),
                new SectionChange(4, "entsize", 8, "dynamic extended indices"),
                new SectionChange(4, "info", 1, "dynamic extended indices"),
                new SectionChange(4, "flags", 0x800, "dynamic extended indices"),
                new SectionChange(6, "size", 6, "dynamic symbol versions"),
                new SectionChange(6, "entsize", 4, "dynamic symbol versions"),
                new SectionChange(6, "flags", 0x802, "dynamic symbol versions"),
                new SectionChange(7, "flags", 0x802, "compressed version definitions"),
                new SectionChange(7, "info", 0, "version-definition extent"),
                new SectionChange(7, "info", 262145, "version-definition extent"),
                new SectionChange(7, "size", 19, "version-definition extent"))) {
            byte[] bad = valid.clone();
            LocalSymbolMergeSmoke.field(bad, change.section(), change.field(), change.value());
            rejectInventory(root, bad, change.diagnostic());
        }
        int headerWidth = wide ? 64 : 40;
        for (int duplicated : List.of(3, 4, 6, 7)) {
            byte[] bad = valid.clone();
            int destination = duplicated == 4 ? 7 : 4;
            System.arraycopy(bad, 0x400 + duplicated * headerWidth,
                bad, 0x400 + destination * headerWidth, headerWidth);
            rejectInventory(root, bad, switch (duplicated) {
                case 3 -> "multiple dynamic symbol tables";
                case 4 -> "dynamic extended indices";
                case 6 -> "dynamic symbol versions";
                default -> "ambiguous or compressed version definitions";
            });
        }
        for (long escaped : new long[] { 0, 8, 0xffffffffL }) {
            byte[] bad = valid.clone();
            bytes(bad).putShort(0x200 + width + (wide ? 6 : 14), (short) 0xffff);
            bytes(bad).putInt(0x2f4, (int) escaped);
            rejectInventory(root, bad, "dynamic extended section index");
        }
        byte[] escaped = valid.clone();
        bytes(escaped).putShort(0x200 + width + (wide ? 6 : 14), (short) 0xffff);
        bytes(escaped).putInt(0x2f4, 1);
        positive(root, escaped, true);
        byte[] bad = valid.clone();
        bytes(bad).putInt(0x2f4, 1);
        rejectInventory(root, bad, "dynamic extended section index");
        for (int identifier : new int[] { 0, 0x8000 }) {
            bad = valid.clone();
            bytes(bad).putShort(0x284, (short) identifier);
            rejectInventory(root, bad, "unsupported version definition");
        }
        for (int boundary : new int[] { 20, 27 }) {
            bad = valid.clone();
            bytes(bad).putInt(0x290, boundary);
            rejectInventory(root, bad, "version-definition chain");
        }
        byte[] requirement = requirementFixture(wide, order, false);
        for (var change : List.of(
                new SectionChange(7, "flags", 0x802, "compressed version requirements"),
                new SectionChange(7, "info", 262145, "version-requirement extent"),
                new SectionChange(7, "size", 15, "version-requirement extent"))) {
            bad = requirement.clone();
            LocalSymbolMergeSmoke.field(bad, change.section(), change.field(), change.value());
            rejectInventory(root, bad, change.diagnostic());
        }
        bad = requirement.clone();
        System.arraycopy(bad, 0x400 + 7 * headerWidth, bad, 0x400 + 4 * headerWidth, headerWidth);
        rejectInventory(root, bad, "ambiguous or compressed version requirements");
        for (int field : new int[] { 4, 8 }) {
            bad = requirement.clone();
            bytes(bad).putInt(0x280 + field, field == 4 ? 0 : 15);
            rejectInventory(root, bad, "unsupported version requirement");
        }
        for (int identifier : new int[] { 0, 1 }) {
            bad = requirement.clone();
            bytes(bad).putShort(0x296, (short) identifier);
            rejectInventory(root, bad, "required version identifier");
        }
        bad = requirement.clone();
        bytes(bad).putInt(0x298, 0);
        rejectInventory(root, bad, "required version identifier or name");
    }

    private static void rejectInventory(Path root, byte[] input, String diagnostic) throws Exception {
        Path path = root.resolve("metadata");
        Files.write(path, input);
        var image = ElfImage.read(path);
        try {
            DynamicSymbolMirror.read(image, () -> false);
            throw new AssertionError("invalid linked metadata accepted: " + diagnostic);
        }
        catch (IllegalArgumentException expected) {
            require(expected.getMessage().contains(diagnostic), "wrong inventory rejection: " + expected.getMessage());
        }
        require(Arrays.equals(input, Files.readAllBytes(path)), "metadata rejection changed input");
        reject(root, input);
    }

    private static void requirementsCases(Path root, boolean wide, ByteOrder order) throws Exception {
        for (boolean chained : List.of(false, true)) {
            byte[] valid = requirementFixture(wide, order, chained);
            positive(root, valid, true, true);
            for (int offset : new int[] { 0, 2, 20, 22 }) {
                byte[] bad = valid.clone();
                bytes(bad).putShort(0x280 + offset, (short) 0xffff);
                reject(root, bad);
            }
            for (int offset : new int[] { 4, 8, 12, 24, 28 }) {
                byte[] bad = valid.clone();
                bytes(bad).putInt(0x280 + offset, -1);
                reject(root, bad);
            }
            byte[] bad = valid.clone();
            bytes(bad).putShort(0x280 + (chained ? 54 : 38), (short) 2);
            reject(root, bad);
            bad = valid.clone();
            LocalSymbolMergeSmoke.field(bad, 7, "size", 31);
            reject(root, bad);
            bad = valid.clone();
            LocalSymbolMergeSmoke.field(bad, 7, "info", 0);
            reject(root, bad);
            bad = valid.clone();
            LocalSymbolMergeSmoke.field(bad, 6, "type", 1);
            reject(root, bad);
        }
        byte[] lld = requirementFixture(wide, order, true);
        int firstVersion = (int) field(lld, 2, "size") - 6;
        bytes(lld).put(0x280, lldRequirementBytes(order, firstVersion, firstVersion + 3));
        try {
            positive(root, lld, true, true);
        }
        catch (IllegalArgumentException rejected) {
            throw new AssertionError("valid LLD version requirements were rejected", rejected);
        }
        // Separate VERDEF and VERNEED may coexist, but cannot claim the same ID.
        byte[] conflict = requirementFixture(wide, order, false);
        bytes(conflict).putShort(0x3c0, (short) 1).putShort(0x3c4, (short) 4)
            .putShort(0x3c6, (short) 1).putInt(0x3cc, 20).putInt(0x3d4, (int) field(conflict, 2, "size") - 6);
        LocalSymbolMergeSmoke.field(conflict, 4, "type", 0x6ffffffdL);
        LocalSymbolMergeSmoke.field(conflict, 4, "offset", 0x3c0);
        LocalSymbolMergeSmoke.field(conflict, 4, "size", 28);
        LocalSymbolMergeSmoke.field(conflict, 4, "link", 2);
        LocalSymbolMergeSmoke.field(conflict, 4, "info", 1);
        positive(root, conflict, true, true);
        bytes(conflict).putShort(0x3c4, (short) 2);
        reject(root, conflict);
    }

    private static byte[] requirementFixture(boolean wide, ByteOrder order, boolean chained) {
        byte[] data = fixture(wide, order, true, false);
        int end = (int) field(data, 2, "size") - 6;
        byte[] requirements = requirementBytes(order, end, end + 3, chained);
        Arrays.fill(data, 0x280, 0x2c0, (byte) 0);
        bytes(data).put(0x280, requirements);
        LocalSymbolMergeSmoke.field(data, 7, "type", 0x6ffffffeL);
        LocalSymbolMergeSmoke.field(data, 7, "size", requirements.length);
        LocalSymbolMergeSmoke.field(data, 7, "info", chained ? 2 : 1);
        return data;
    }

    static byte[] requirementBytes(ByteOrder order, int first, int second, boolean chained) {
        var b = ByteBuffer.allocate(chained ? 64 : 48).order(order);
        b.putShort((short) 1).putShort((short) (chained ? 1 : 2)).putInt(1).putInt(16).putInt(chained ? 32 : 0);
        b.putInt(0).putShort((short) 0).putShort((short) 2).putInt(first).putInt(chained ? 0 : 16);
        if (chained) {
            b.putShort((short) 1).putShort((short) 1).putInt(1).putInt(16).putInt(0);
        }
        b.putInt(0).putShort((short) 0).putShort((short) 3).putInt(second).putInt(0);
        return b.array();
    }

    static byte[] lldRequirementBytes(ByteOrder order, int first, int second) {
        byte[] interleaved = requirementBytes(order, first, second, true);
        var grouped = ByteBuffer.allocate(interleaved.length).order(order);
        grouped.put(interleaved, 0, 16).put(interleaved, 32, 16)
            .put(interleaved, 16, 16).put(interleaved, 48, 16);
        grouped.putInt(8, 32).putInt(12, 16).putInt(24, 32);
        return grouped.array();
    }

    private static long field(byte[] input, int index, String name) {
        boolean wide = input[4] == 2;
        int offset = 0x400 + index * (wide ? 64 : 40) + (name.equals("size") ? wide ? 32 : 20 : 0);
        return wide ? bytes(input).getLong(offset) : Integer.toUnsignedLong(bytes(input).getInt(offset));
    }

    private static ByteBuffer bytes(byte[] input) {
        return ByteBuffer.wrap(input).order(input[5] == 1 ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
    }

    private static void positive(Path root, byte[] input, boolean versioned) throws Exception {
        positive(root, input, versioned, false);
    }

    private static void positive(Path root, byte[] input, boolean versioned, boolean required) throws Exception {
        String weakName = required ? "old_weak@V2" : "old_weak@@V2";
        Path path = root.resolve("original"), output = root.resolve("sidecar"), repeat = root.resolve("repeat");
        Files.write(path, input);
        var image = ElfImage.read(path);
        var mirror = DynamicSymbolMirror.read(image, () -> false);
        int width = image.is64Bit() ? 24 : 16;
        require(mirror.locals() == 2 && mirror.records().length == width * 4 &&
            mirror.versionedDefinitions() == versioned, "wrong inventory");
        require(mirror.existingNames().contains(ByteBuffer.wrap("old_global".getBytes(StandardCharsets.US_ASCII))),
            "lost original spelling");
        if (versioned) {
            for (String name : List.of("old_global@V1", weakName)) {
                require(mirror.existingNames().contains(ByteBuffer.wrap(name.getBytes(StandardCharsets.US_ASCII))),
                    "lost qualified spelling " + name);
            }
        }
        String codeHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(new byte[16]));
        var owner = new FunctionSymbol("primary", 0x1040, 16);
        var diagnostics = new ArrayList<String>();
        var planned = FunctionAliasSymbols.plan(image,
            List.of(new ElfFunctionAlias("alternate", "primary", 0x1040, 16, codeHash)),
            List.of(owner), List.of(), () -> false, diagnostics::add);
        require(planned.equals(List.of(new ElfLocalFunctionSymbol("alternate", 0x1040, 16, 1))),
            "planner rejected complete dynamic inventory");
        require(versioned ? diagnostics.size() == 1 && diagnostics.get(0).contains("loader default") :
            diagnostics.isEmpty(), "version limitation diagnostic missing or spurious");
        for (String occupied : versioned ? List.of("old_global", "old_global@V1", weakName) :
                List.of("old_global", "old_weak")) {
            diagnostics.clear();
            require(FunctionAliasSymbols.plan(image,
                List.of(new ElfFunctionAlias(occupied, "primary", 0x1040, 16, codeHash)),
                List.of(owner), List.of(), () -> false, diagnostics::add).isEmpty() &&
                diagnostics.toString().contains("already exists"), "dynamic spelling collision accepted");
        }
        var additions = List.of(new ElfLocalFunctionSymbol("alternate", 0x1040, 16, 1));
        var debug = Map.of(".debug_info", new byte[] { 1, 2, 3 });
        new MatchedElfSidecarWriter().write(image, output, debug, additions, () -> false);
        new MatchedElfSidecarWriter().write(image, repeat, debug, additions, () -> false);
        require(Arrays.equals(Files.readAllBytes(output), Files.readAllBytes(repeat)), "nondeterministic writer");
        var result = ElfImage.read(output);
        for (int index : List.of(2, 3)) {
            require(Arrays.equals(image.sectionData(image.sections().get(index)),
                result.sectionData(result.sections().get(index))), "original dynamic bytes changed");
        }
        var table = result.sections().stream().filter(s -> s.type == 2).findFirst().orElseThrow();
        require(table.info == 3 && table.size == width * 5 && table.flags == 0 && table.address == 0,
            "static mirror framing");
        byte[] records = result.sectionData(table);
        require(Arrays.equals(Arrays.copyOfRange(records, 0, width * 2),
            Arrays.copyOfRange(mirror.records(), 0, width * 2)), "old locals changed");
        require(Arrays.equals(Arrays.copyOfRange(records, width * 3, width * 5),
            Arrays.copyOfRange(mirror.records(), width * 2, width * 4)), "old globals changed");
        if (mirror.indices() != null) {
            var extended = result.sections().stream().filter(s -> s.type == 18 && s.link == table.originalIndex)
                .findFirst().orElseThrow();
            byte[] indices = result.sectionData(extended);
            require(indices.length == 20 && Arrays.equals(Arrays.copyOfRange(indices, 0, 8),
                Arrays.copyOfRange(mirror.indices(), 0, 8)) &&
                Arrays.equals(Arrays.copyOfRange(indices, 12, 20), Arrays.copyOfRange(mirror.indices(), 8, 16)),
                "dynamic extended indices were not mirrored");
        }
        require(Arrays.equals(input, Files.readAllBytes(path)), "original mutated");
        AtomicInteger total = new AtomicInteger();
        DynamicSymbolMirror.read(image, () -> { total.incrementAndGet(); return false; });
        for (int limit : List.of(1, total.get() / 2, total.get())) {
            AtomicInteger current = new AtomicInteger();
            try {
                DynamicSymbolMirror.read(image, () -> current.incrementAndGet() >= limit);
                throw new AssertionError("cancellation ignored");
            }
            catch (CancellationException expected) {
                checks++;
            }
        }
    }

    private static void reject(Path root, byte[] bytes) throws Exception {
        Path path = root.resolve("bad"), output = root.resolve("sentinel");
        Files.write(path, bytes);
        byte[] sentinel = { 4, 3, 2, 1 };
        Files.write(output, sentinel);
        try {
            new MatchedElfSidecarWriter().write(ElfImage.read(path), output, Map.of(".debug_info", new byte[] { 1 }),
                List.of(new ElfLocalFunctionSymbol("alternate", 0x1040, 16, 1)), () -> false);
            throw new AssertionError("malformed dynamic inventory accepted");
        }
        catch (IllegalArgumentException expected) {
            checks++;
        }
        require(Arrays.equals(sentinel, Files.readAllBytes(output)), "prior output changed on failure");
        require(Arrays.equals(bytes, Files.readAllBytes(path)), "original changed on failure");
    }

    private static void require(boolean value, String message) {
        checks++;
        if (!value) {
            throw new AssertionError(message);
        }
    }
}
