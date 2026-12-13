package ghidradwarfforge.targets;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pe.PeImage;

/**
 * Real Ghidra programs paired with original PE bytes for the Windows class evidence readers: image-store
 * proofs, the base relocation preflight, RTTI image checks and decorated method exports.
 */
public final class WindowsClassEvidenceSmoke {
    private static final long BASE64 = 0x140000000L;
    private static final long BASE32 = 0x400000L;
    private static final int TEXT = 0x60000020;
    private static final int RDATA = 0x40000040;
    private static final int DATA = 0xc0000040;
    private static final int RWX = 0xe0000020;
    private static final TaskMonitor MONITOR = TaskMonitor.DUMMY;
    private static int checks;
    private static Path directory;

    private WindowsClassEvidenceSmoke() { }

    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        directory = Files.createTempDirectory("windows-class-evidence");
        try {
            relocationPreflight();
            x64ImageStores();
            arm64ImageStores();
            rttiImageChecks();
            decoratedMethods();
        }
        finally {
            try (Stream<Path> files = Files.walk(directory)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
        System.out.println("windows-class-evidence-smoke=PASS checks=" + checks);
    }

    private record Section(String name, int rva, int virtualSize, int flags, byte[] data) { }

    /** A minimal original image with COFF sections and the export and base relocation directories. */
    private static final class Pe {
        final int machine;
        final boolean wide;
        final long imageBase;
        final List<Section> sections = new ArrayList<>();
        int subsystem = 3;
        boolean stripped;
        int exportRva, exportSize, relocationRva, relocationSize;

        Pe(int machine, boolean wide) {
            this.machine = machine;
            this.wide = wide;
            imageBase = wide ? BASE64 : BASE32;
        }

        Pe section(String name, int rva, int virtualSize, int flags, byte[] data) {
            sections.add(new Section(name, rva, virtualSize, flags, data));
            return this;
        }

        byte[] bytes() {
            int optionalSize = wide ? 240 : 224;
            int headers = 0x400;
            int total = headers;
            for (var section : sections) total += align(section.data().length);
            long imageSize = sections.stream().mapToLong(section -> section.rva() + (long) section.virtualSize()).max().orElse(0x1000);
            var b = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN);
            b.putShort(0, (short) 0x5a4d).putInt(60, 0x80).putInt(0x80, 0x4550);
            b.putShort(0x84, (short) machine).putShort(0x86, (short) sections.size());
            b.putShort(0x94, (short) optionalSize).putShort(0x96, (short) (0x22 | (stripped ? 1 : 0)));
            int optional = 0x98;
            b.putShort(optional, (short) (wide ? 0x20b : 0x10b));
            if (wide) b.putLong(optional + 24, imageBase);
            else b.putInt(optional + 28, (int) imageBase);
            b.putInt(optional + 32, 0x1000).putInt(optional + 36, 0x200);
            b.putInt(optional + 56, (int) ((imageSize + 0xfff) & ~0xfffL)).putInt(optional + 60, headers);
            b.putShort(optional + 68, (short) subsystem);
            int directories = optional + (wide ? 112 : 96);
            b.putInt(directories - 4, 16);
            b.putInt(directories, exportRva).putInt(directories + 4, exportSize);
            b.putInt(directories + 40, relocationRva).putInt(directories + 44, relocationSize);
            int table = optional + optionalSize;
            int raw = headers;
            for (var section : sections) {
                int header = table + 40 * sections.indexOf(section);
                b.put(header, section.name().getBytes(StandardCharsets.US_ASCII));
                b.putInt(header + 8, section.virtualSize()).putInt(header + 12, section.rva());
                b.putInt(header + 16, align(section.data().length)).putInt(header + 20, raw);
                b.putInt(header + 36, section.flags());
                b.put(raw, section.data());
                raw += align(section.data().length);
            }
            return b.array();
        }

        Path save(String name) throws IOException {
            return Files.write(directory.resolve(name), bytes());
        }

        private static int align(int length) {
            return (length + 0x1ff) & ~0x1ff;
        }
    }

    private static PeImage image(Path path) throws IOException {
        return PeImage.read(path, () -> false);
    }

    private static ProgramDB program(String language, String compiler, long imageBase, Object owner) throws Exception {
        var lang = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(language));
        var program = new ProgramDB("windows-class-evidence", lang, lang.getCompilerSpecByID(new CompilerSpecID(compiler)), owner);
        int tx = program.startTransaction("image base");
        try {
            program.setImageBase(program.getAddressFactory().getDefaultAddressSpace().getAddress(imageBase), true);
        }
        finally {
            program.endTransaction(tx, true);
        }
        return program;
    }

    /** One program block: the bytes, then R/W/X flags. Code is disassembled where requested. */
    private static void block(ProgramDB program, String name, long rva, byte[] bytes, boolean write, boolean execute,
            boolean disassemble) throws Exception {
        int tx = program.startTransaction("block " + name);
        try {
            Address start = program.getImageBase().add(rva);
            var block = program.getMemory().createInitializedBlock(name, start, bytes.length, (byte) 0, MONITOR, false);
            program.getMemory().setBytes(start, bytes);
            block.setRead(true);
            block.setWrite(write);
            block.setExecute(execute);
            if (disassemble) {
                require(new DisassembleCommand(new AddressSet(start, start.add(bytes.length - 1)), null, true)
                    .applyTo(program, MONITOR), "disassemble " + name);
            }
        }
        finally {
            program.endTransaction(tx, true);
        }
    }

    private static List<Instruction> instructions(ProgramDB program) {
        var result = new ArrayList<Instruction>();
        program.getListing().getInstructions(true).forEach(result::add);
        return result;
    }

    private static byte[] ripStore(boolean wide, long pc, long target) {
        int length = wide ? 7 : 6;
        long displacement = target - (pc + length);
        var b = ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN);
        if (wide) b.put((byte) 0x48);
        b.put((byte) 0x89).put((byte) 0x05).putInt((int) displacement);
        return b.array();
    }

    private static byte[] ripLoad(long pc, long target) {
        var b = ByteBuffer.allocate(7).order(ByteOrder.LITTLE_ENDIAN);
        return b.put((byte) 0x48).put((byte) 0x8b).put((byte) 0x05).putInt((int) (target - (pc + 7))).array();
    }

    private static byte[] arm64(int... words) {
        var b = ByteBuffer.allocate(4 * words.length).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) b.putInt(word);
        return b.array();
    }

    private static byte[] code(Map<Integer, byte[]> pieces, int start, int length) {
        byte[] result = new byte[length];
        pieces.forEach((rva, bytes) -> System.arraycopy(bytes, 0, result, rva - start, bytes.length));
        return result;
    }

    // ---- Base relocation preflight ----

    private static byte[] relocations(int page, int blockSize, int... fixups) {
        var b = ByteBuffer.allocate(8 + 2 * fixups.length).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(page).putInt(blockSize);
        for (int fixup : fixups) b.putShort((short) fixup);
        return b.array();
    }

    private static Pe relocated(byte[] directoryBytes, int directorySize) {
        byte[] rdata = new byte[0x200];
        System.arraycopy(directoryBytes, 0, rdata, 0x100, directoryBytes.length);
        var pe = new Pe(0x8664, true).section(".text", 0x1000, 0x1000, TEXT, new byte[] { (byte) 0xc3 })
            .section(".rdata", 0x2000, 0x1000, RDATA, rdata).section(".data", 0x3000, 0x1000, DATA, new byte[0x10]);
        pe.relocationRva = 0x2100;
        pe.relocationSize = directorySize;
        return pe;
    }

    private static boolean accepted(ProgramDB program, Pe pe, String name) throws Exception {
        Path path = pe.save(name);
        try (var channel = FileChannel.open(path)) {
            return GhidraWindowsImageStores.forProgram(program, image(path), channel, MONITOR) != null;
        }
    }

    private static void relocationPreflight() throws Exception {
        Object owner = new Object();
        var x64 = program("x86:LE:64:default", "windows", BASE64, owner);
        var arm = program("AARCH64:LE:64:v8A", "windows", BASE64, owner);
        var x86 = program("x86:LE:32:default", "windows", BASE32, owner);
        try {
            var valid = relocations(0x3000, 12, 0xa000, 0);
            check(accepted(x64, relocated(valid, 12), "valid.exe"), "a DIR64 fixup into writable data is accepted");
            var none = relocated(new byte[0], 0);
            none.relocationRva = 0;
            check(accepted(x64, none, "none.exe"), "an image without relocations is accepted");
            var stripped = relocated(valid, 12);
            stripped.stripped = true;
            check(!accepted(x64, stripped, "stripped.exe"), "a stripped image cannot carry relocations");
            var noAddress = relocated(valid, 12);
            noAddress.relocationRva = 0;
            check(!accepted(x64, noAddress, "no-address.exe"), "a sized relocation directory needs an address");
            check(!accepted(x64, relocated(valid, 4), "tiny.exe"), "a relocation directory below one block header");
            check(!accepted(x64, relocated(valid, 16 * 1024 * 1024 + 1), "huge.exe"), "an oversized relocation directory");
            check(!accepted(x64, relocated(relocations(0x3000, 8, 0, 0), 12), "tail.exe"), "a trailing partial block");
            check(!accepted(x64, relocated(relocations(0x3001, 12, 0xa000, 0), 12), "page.exe"), "an unaligned page");
            check(!accepted(x64, relocated(relocations(0x3000, 6, 0xa000, 0), 12), "short.exe"), "a block below its header");
            check(!accepted(x64, relocated(relocations(0x3000, 10, 0xa000, 0), 12), "odd.exe"), "an unaligned block size");
            check(!accepted(x64, relocated(relocations(0x3000, 0x20, 0xa000, 0), 12), "overrun.exe"), "a block past the directory");
            check(!accepted(x64, relocated(relocations(0x3000, 12, 0x3000, 0), 12), "highlow.exe"), "a 32-bit HIGHLOW fixup");
            check(!accepted(x64, relocated(relocations(0x1000, 12, 0xa000, 0), 12), "code.exe"), "a fixup inside code");
            check(!accepted(x64, relocated(relocations(0x7000, 12, 0xa000, 0), 12), "outside.exe"), "a fixup outside every section");
            var nativeImage = relocated(valid, 12);
            nativeImage.subsystem = 1;
            check(!accepted(x64, nativeImage, "native.exe"), "a native image uses another thread-stack ABI");
            check(!accepted(arm, relocated(valid, 12), "other-language.exe"), "the program must use the image's language");
            var pe32 = new Pe(0x14c, false).section(".text", 0x1000, 0x1000, TEXT, new byte[] { (byte) 0xc3 });
            check(!accepted(x86, pe32, "pe32.exe"), "32-bit images keep their stores unproven");
        }
        finally {
            x64.release(owner);
            arm.release(owner);
            x86.release(owner);
        }
    }

    // ---- x64 image-store proofs ----

    private static void x64ImageStores() throws Exception {
        var pieces = new LinkedHashMap<Integer, byte[]>();
        pieces.put(0x1000, ripStore(true, 0x1000, 0x3000));   // writable data: proven
        pieces.put(0x1007, ripStore(false, 0x1007, 0x3008));  // 32-bit store to writable data: proven
        pieces.put(0x100d, ripStore(true, 0x100d, 0x2000));   // read-only section
        pieces.put(0x1014, ripStore(true, 0x1014, 0x4000));   // executable section
        pieces.put(0x101b, ripStore(true, 0x101b, 0x5000));   // Ghidra's block is read-only
        pieces.put(0x1022, ripStore(true, 0x1022, 0x30fc));   // crosses the end of Ghidra's block
        pieces.put(0x1029, ripStore(true, 0x1029, 0x3200));   // no Ghidra block
        pieces.put(0x1030, ripStore(true, 0x1030, 0x7000));   // outside the image
        pieces.put(0x1037, ripStore(true, 0x1037, 0x3010));   // Ghidra has different bytes here
        pieces.put(0x103e, ripLoad(0x103e, 0x3000));             // a load, not a store
        pieces.put(0x1045, HexFormat.of().parseHex("488901"));   // a register-addressed store
        pieces.put(0x1048, ripStore(true, 0x1048, 0x3400));   // Ghidra maps this data from elsewhere
        pieces.put(0x104f, ripStore(true, 0x104f, 0x5800));   // Ghidra marks the target block executable
        pieces.put(0x1056, HexFormat.of().parseHex("c3"));
        byte[] original = code(pieces, 0x1000, 0x57);
        byte[] rdata = new byte[0x200];
        System.arraycopy(ripStore(true, 0x2100, 0x3000), 0, rdata, 0x100, 7);
        byte[] data2 = new byte[0x900];
        System.arraycopy(ripStore(true, 0x5800, 0x3000), 0, data2, 0x800, 7);
        var pe = new Pe(0x8664, true).section(".text", 0x1000, 0x1000, TEXT, original)
            .section(".rdata", 0x2000, 0x1000, RDATA, rdata).section(".data", 0x3000, 0x1000, DATA, new byte[0x200])
            .section(".rwx", 0x4000, 0x1000, RWX, new byte[0x10]).section(".data2", 0x5000, 0x1000, DATA, data2);
        Path path = pe.save("stores64.exe");

        Object owner = new Object();
        var program = program("x86:LE:64:default", "clangwindows", BASE64, owner);
        try {
            byte[] loaded = original.clone();
            System.arraycopy(ripStore(true, 0x1037, 0x3018), 0, loaded, 0x37, 7);
            block(program, ".text", 0x1000, loaded, false, true, true);
            block(program, ".rdata", 0x2100, ripStore(true, 0x2100, 0x3000), false, false, true);
            block(program, ".data", 0x3000, new byte[0x100], true, false, false);
            block(program, ".rwx", 0x4000, new byte[0x10], true, true, false);
            block(program, ".data2", 0x5000, new byte[0x100], false, false, false);
            block(program, ".xcode", 0x5800, ripStore(true, 0x5800, 0x3000), false, true, true);
            block(program, ".far", 0x8000, ripStore(true, 0x8000, 0x3000), false, true, true);
            int tx = program.startTransaction("mapped and overlay blocks");
            try {
                var memory = program.getMemory();
                var mappedData = memory.createByteMappedBlock(".mapdata", program.getImageBase().add(0x3400),
                    program.getImageBase().add(0x3000), 0x10, false);
                mappedData.setWrite(true);
                var mappedCode = memory.createByteMappedBlock(".mapcode", program.getImageBase().add(0x5900),
                    program.getImageBase().add(0x5800), 7, false);
                mappedCode.setExecute(true);
                var overlay = memory.createInitializedBlock(".ovl", program.getImageBase().add(0x1000), 7, (byte) 0,
                    MONITOR, true);
                memory.setBytes(overlay.getStart(), ripStore(true, 0x1000, 0x3000));
                overlay.setExecute(true);
                for (var start : List.of(mappedCode.getStart(), overlay.getStart())) {
                    require(new DisassembleCommand(start, null, true).applyTo(program, MONITOR), "disassemble " + start);
                }
            }
            finally {
                program.endTransaction(tx, true);
            }
            // Every rejected shape must really be an instruction, or its rejection would prove nothing.
            var listing = program.getListing();
            for (int rva : pieces.keySet()) {
                check(listing.getInstructionAt(program.getImageBase().add(rva)) != null, "instruction at 0x" + Integer.toHexString(rva));
            }
            for (int rva : new int[] { 0x2100, 0x5800, 0x5900, 0x8000 }) {
                check(listing.getInstructionAt(program.getImageBase().add(rva)) != null, "instruction at 0x" + Integer.toHexString(rva));
            }
            var overlayCode = program.getMemory().getBlock(".ovl").getStart();
            check(listing.getInstructionAt(overlayCode) != null && overlayCode.getAddressSpace().isOverlaySpace(), "overlay code");
            try (var channel = FileChannel.open(path)) {
                var stores = GhidraWindowsImageStores.forProgram(program, image(path), channel, MONITOR);
                check(stores != null, "the x64 console image admits image-store evidence");
                var found = stores.find(program.getImageBase().add(0x1000), instructions(program), MONITOR);
                check(found.equals(Set.of(program.getImageBase().add(0x1000), program.getImageBase().add(0x1007))),
                    "only the two stores into writable, loaded, non-executable data are proven: " + found);
            }
        }
        finally {
            program.release(owner);
        }
    }

    // ---- ARM64 image-store proofs ----

    private static void arm64ImageStores() throws Exception {
        // ADRP X9, page 0x3000; STR X8, [X9, #0x10]; STR W8, [X9, #0x18]; RET
        byte[] text = arm64(0xd0000009, 0xf9000928, 0xb9001928, 0xd65f03c0);
        var pe = new Pe(0xaa64, true).section(".text", 0x1000, 0x1000, TEXT, text)
            .section(".data", 0x3000, 0x1000, DATA, new byte[0x40]);
        Path path = pe.save("stores-arm64.exe");
        Object owner = new Object();
        var program = program("AARCH64:LE:64:v8A", "windows", BASE64, owner);
        try {
            block(program, ".text", 0x1000, text, false, true, true);
            block(program, ".data", 0x3000, new byte[0x40], true, false, false);
            try (var channel = FileChannel.open(path)) {
                var stores = GhidraWindowsImageStores.forProgram(program, image(path), channel, MONITOR);
                var found = stores.find(program.getImageBase().add(0x1000), instructions(program), MONITOR);
                check(found.equals(Set.of(program.getImageBase().add(0x1004), program.getImageBase().add(0x1008))),
                    "both page-relative ARM64 stores are proven: " + found);
            }
        }
        finally {
            program.release(owner);
        }
    }

    // ---- RTTI image checks ----

    private static void rttiImageChecks() throws Exception {
        byte[] rdata64 = new byte[0x200];
        byte[] name = ".?AVC@@\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(name, 0, rdata64, 0x10, name.length);   // type descriptor at 0x2000, name after two pointers
        byte[] rdata32 = new byte[0x200];
        System.arraycopy(name, 0, rdata32, 0x08, name.length);
        var wide = new Pe(0x8664, true).section(".text", 0x1000, 0x1000, TEXT, new byte[] { (byte) 0xc3 })
            .section(".rdata", 0x2000, 0x1000, RDATA, rdata64);
        var narrow = new Pe(0x14c, false).section(".text", 0x1000, 0x1000, TEXT, new byte[] { (byte) 0xc3 })
            .section(".rdata", 0x2000, 0x1000, RDATA, rdata32);
        var arm32 = new Pe(0x1c4, false).section(".text", 0x1000, 0x1000, TEXT, new byte[] { (byte) 0xc3 });
        var widenedI386 = new Pe(0x14c, true).section(".text", 0x1000, 0x1000, TEXT, new byte[] { (byte) 0xc3 });
        Path widePath = wide.save("rtti64.exe");
        Path narrowPath = narrow.save("rtti32.exe");
        var wideImage = image(widePath);
        var narrowImage = image(narrowPath);
        var armImage = image(arm32.save("arm32.exe"));

        Object owner = new Object();
        var x64 = program("x86:LE:64:default", "windows", BASE64, owner);
        var x64gcc = program("x86:LE:64:default", "gcc", BASE64, owner);
        var x86 = program("x86:LE:32:default", "windows", BASE32, owner);
        try {
            check(GhidraMsvcRtti.matches(x64, wideImage), "x64 Visual Studio program and image");
            check(GhidraMsvcRtti.matches(x86, narrowImage), "x86 Visual Studio program and image");
            check(!GhidraMsvcRtti.matches(x64gcc, wideImage), "a GCC compiler specification has no MSVC RTTI");
            check(!GhidraMsvcRtti.matches(x64, narrowImage), "a 32-bit image is not this 64-bit program");
            check(!GhidraMsvcRtti.matches(x86, armImage), "ARM32 images are unsupported");
            check(!GhidraMsvcRtti.matches(x86, image(widenedI386.save("pe32plus-i386.exe"))),
                "a PE32+ header disagrees with the 32-bit program");

            try (var channel = FileChannel.open(widePath)) {
                check(GhidraMsvcRtti.originalName(wideImage, channel, 0x2000, ".?AVC@@"), "the original 64-bit type name");
                check(!GhidraMsvcRtti.originalName(wideImage, channel, 0x2000, ".?AVD@@"), "a different original name");
                for (String invalid : Arrays.asList(null, "", "é", "x".repeat(4097))) {
                    check(!GhidraMsvcRtti.originalName(wideImage, channel, 0x2000, invalid), "an unusable name " + invalid);
                }
                block(x64, ".rdata", 0x2000, rdata64, false, false, false);
                int tx = x64.startTransaction("non-RTTI data");
                try {
                    x64.getListing().createData(x64.getImageBase().add(0x2100), DWordDataType.dataType);
                }
                finally {
                    x64.endTransaction(tx, true);
                }
                var diagnostics = new ArrayList<String>();
                check(GhidraMsvcRtti.read(x64, wideImage, channel, MONITOR, diagnostics::add).isEmpty(),
                    "defined data without RTTI types yields no classes");
                check(GhidraMsvcRtti.read(x64gcc, wideImage, channel, MONITOR, diagnostics::add).isEmpty(),
                    "an unmatched program is not read");
                check(diagnostics.isEmpty(), "no diagnostics without RTTI: " + diagnostics);
            }
            try (var channel = FileChannel.open(narrowPath)) {
                check(GhidraMsvcRtti.originalName(narrowImage, channel, 0x2000, ".?AVC@@"), "the original 32-bit type name");
            }
            var observed = FileDigests.observe(widePath, () -> false);
            check(GhidraMsvcRtti.read(x64, wideImage, observed, MONITOR, ignored -> { }).isEmpty(),
                "the observed original is reopened and rechecked");
            check(GhidraMsvcRtti.read(x64gcc, wideImage, observed, MONITOR, ignored -> { }).isEmpty(),
                "an unmatched program does not reopen the original");

            check(GhidraMsvcRtti.rva(x64, x64.getImageBase().add(0x2000)) == 0x2000, "image-relative address");
            check(throwsArgument(() -> GhidraMsvcRtti.rva(x64, null)), "a missing RTTI reference");
            check(throwsArgument(() -> GhidraMsvcRtti.rva(x64,
                x64.getAddressFactory().getConstantSpace().getAddress(0x2000))), "a reference outside the image space");
            check(GhidraMsvcRtti.reference(wideImage, 0x2000) == 0x2000, "64-bit RTTI references are image-relative");
            check(GhidraMsvcRtti.reference(narrowImage, (int) (BASE32 + 0x2000)) == 0x2000,
                "32-bit RTTI references are absolute");
        }
        finally {
            x64.release(owner);
            x64gcc.release(owner);
            x86.release(owner);
        }
    }

    // ---- Decorated method exports ----

    private static byte[] exportDirectory(int directoryRva, Map<String, Integer> entries) {
        int count = entries.size();
        int functions = 40, names = functions + 4 * count, ordinals = names + 4 * count, text = ordinals + 2 * count;
        int size = text + entries.keySet().stream().mapToInt(name -> name.length() + 1).sum();
        var b = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(20, count).putInt(24, count).putInt(28, directoryRva + functions).putInt(32, directoryRva + names)
            .putInt(36, directoryRva + ordinals);
        int index = 0, position = text;
        for (var entry : entries.entrySet()) {
            b.putInt(functions + 4 * index, entry.getValue());
            b.putInt(names + 4 * index, directoryRva + position);
            b.putShort(ordinals + 2 * index, (short) index);
            b.put(position, entry.getKey().getBytes(StandardCharsets.US_ASCII));
            position += entry.getKey().length() + 1;
            index++;
        }
        return b.array();
    }

    private static void decoratedMethods() throws Exception {
        var exports = new LinkedHashMap<String, Integer>();
        exports.put("plain", 0x1100);
        exports.put("?inData@@3HA", 0x3000);
        exports.put("?outside@C@@QEAAHXZ", 0x7000);
        exports.put("?noFunction@C@@QEAAHXZ", 0x1180);
        exports.put("?thunk@C@@QEAAHXZ", 0x11a0);
        exports.put("?global@@YAHXZ", 0x11c0);
        exports.put("?count@C@@2HA", 0x11e0);
        exports.put("?pub@C@@QEAAHXZ", 0x1000);
        exports.put("?prot@C@@IEAAHXZ", 0x1020);
        exports.put("?priv@C@@AEAAHXZ", 0x1040);
        exports.put("?stat@C@@SAHXZ", 0x1060);
        exports.put("?virt@C@@UEAAHXZ", 0x1080);
        exports.put("?cget@C@@QEBAHXZ", 0x10a0);
        exports.put("?bad@@@", 0x10c0);
        byte[] directoryBytes = exportDirectory(0x2000, exports);
        byte[] text = new byte[0x200];
        Arrays.fill(text, (byte) 0xc3);
        var pe = new Pe(0x8664, true).section(".text", 0x1000, 0x1000, TEXT, text)
            .section(".rdata", 0x2000, 0x1000, RDATA, directoryBytes).section(".data", 0x3000, 0x1000, DATA, new byte[0x10]);
        pe.exportRva = 0x2000;
        pe.exportSize = directoryBytes.length;
        Path path = pe.save("methods.exe");
        var damaged = new Pe(0x8664, true).section(".text", 0x1000, 0x1000, TEXT, text)
            .section(".rdata", 0x2000, 0x1000, RDATA, directoryBytes);
        damaged.exportRva = 0x2000;
        damaged.exportSize = 39;
        Path damagedPath = damaged.save("damaged-exports.exe");

        Object owner = new Object();
        var program = program("x86:LE:64:default", "windows", BASE64, owner);
        try {
            block(program, ".text", 0x1000, text, false, true, true);
            int tx = program.startTransaction("functions");
            try {
                var functions = program.getFunctionManager();
                for (int rva : new int[] { 0x1000, 0x1020, 0x1040, 0x1060, 0x1080, 0x10a0, 0x10c0, 0x1100, 0x11c0, 0x11e0 }) {
                    Address entry = program.getImageBase().add(rva);
                    functions.createFunction("f_" + Integer.toHexString(rva), entry, new AddressSet(entry), SourceType.USER_DEFINED);
                }
                Address thunk = program.getImageBase().add(0x11a0);
                functions.createThunkFunction("thunk", null, thunk, new AddressSet(thunk),
                    functions.getFunctionAt(program.getImageBase().add(0x1000)), SourceType.USER_DEFINED);
            }
            finally {
                program.endTransaction(tx, true);
            }
            var diagnostics = new ArrayList<String>();
            Map<String, List<MsvcClassHierarchy.Method>> methods;
            try (var channel = FileChannel.open(path)) {
                methods = GhidraMsvcMethods.read(program, image(path), channel, MONITOR, diagnostics::add);
            }
            var byName = new LinkedHashMap<String, MsvcClassHierarchy.Method>();
            methods.getOrDefault("C", List.of()).forEach(method -> byName.put(method.name(), method));
            check(byName.keySet().equals(Set.of("pub", "prot", "priv", "stat", "virt", "cget")),
                "only analyzed, non-thunk class methods in executable sections, not data members: " + methods);
            check(methods.keySet().equals(Set.of("C")), "no owner for global functions or data: " + methods.keySet());
            check(byName.get("pub").equals(new MsvcClassHierarchy.Method("pub", "?pub@C@@QEAAHXZ", BASE64 + 0x1000,
                MsvcClassHierarchy.Access.PUBLIC, false, false, false, false)), "public member " + byName.get("pub"));
            check(byName.get("prot").access() == MsvcClassHierarchy.Access.PROTECTED, "protected member");
            check(byName.get("priv").access() == MsvcClassHierarchy.Access.PRIVATE, "private member");
            check(byName.get("stat").isStatic() && !byName.get("stat").isVirtual(), "static member");
            check(byName.get("virt").isVirtual() && !byName.get("virt").isStatic(), "virtual member");
            check(byName.get("cget").isConst() && !byName.get("cget").isVolatile(), "const member");
            check(diagnostics.size() == 1 && diagnostics.getFirst().contains("?bad@@@"), "the undecodable name: " + diagnostics);

            diagnostics.clear();
            try (var channel = FileChannel.open(damagedPath)) {
                check(GhidraMsvcMethods.read(program, image(damagedPath), channel, MONITOR, diagnostics::add).isEmpty(),
                    "a damaged export directory supplies no methods");
            }
            check(diagnostics.size() == 1 && diagnostics.getFirst().startsWith("Omitted Microsoft method export evidence"),
                "the damaged directory is reported: " + diagnostics);
        }
        finally {
            program.release(owner);
        }
    }

    private static boolean throwsArgument(Runnable action) {
        try {
            action.run();
            return false;
        }
        catch (IllegalArgumentException expected) {
            return true;
        }
    }

    private static void check(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
        checks++;
    }

    private static void require(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
    }
}
