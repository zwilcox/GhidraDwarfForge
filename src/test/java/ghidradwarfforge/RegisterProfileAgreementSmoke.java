package ghidradwarfforge;

import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;

import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.Register;
import ghidra.program.util.DefaultLanguageService;
import ghidradwarfforge.dwarf.DwarfRegisterTable;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.TargetRegisterMap.PairPiece;
import ghidradwarfforge.locations.TargetRegisterMap.RegisterSlice;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;

/** Target descriptions must agree with actual pinned language register hierarchies. */
final class RegisterProfileAgreementSmoke {
    private static int checks;

    static void check() throws Exception {
        refused(mapped(null, 4, ElfRegisterProfile.forTarget("arm")), "unresolved language register must stay unavailable");
        for (String id : List.of("ARM:LE:32:v8", "ARM:LEBE:32:v8LEInstruction")) {
            Language language = language(id);
            var arm = ElfRegisterProfile.forTarget("arm");
            for (String name : List.of("cpsr", "fpsr")) {
                Register status = language.getRegister(name);
                require(status != null && status.getBitLength() == 32, "missing Ghidra status register " + name);
                var storage = mapped(status, 4, arm);
                require(storage instanceof UnavailableStorage u && u.reason() == OmissionReason.UNMAPPED_REGISTER,
                    "status register acquired an FP location: " + name + " " + storage);
            }
            for (int index : new int[] {0, 1, 31}) slices(language, index);
        }
        for (String endian : List.of("LE", "BE")) {
            Language language = language("MIPS:" + endian + ":32:default");
            for (int first : new int[] {0, 12, 30}) pairs(language, first, endian.equals("BE"));
        }
        oversizedPairChildren();
        for (String id : List.of("ARM:LE:32:Cortex", "ARM:LE:32:v8-m")) firmwareBanks(language(id));
        for (String id : List.of("RISCV:LE:32:default", "RISCV:LE:64:default")) riscv(language(id));
        System.out.println("register-profile-agreement=PASS checks=" + checks);
    }

    /** Raw firmware FPU banks against the actual Cortex and v8-M register files. */
    private static void firmwareBanks(Language language) {
        var full = ElfRegisterProfile.forTarget("arm");
        var none = ElfRegisterProfile.withArmVfpBank(full, 0, "test no FPU");
        var d16 = ElfRegisterProfile.withArmVfpBank(full, 16, "test D16 FPU");
        require(none.provenance().endsWith("; test no FPU") && d16.provenance().endsWith("; test D16 FPU"),
            "FPU bank basis is recorded");
        require(DwarfRegisterTable.numbersFor(none).values().stream().noneMatch(number -> number >= 256),
            "no-FPU bank keeps no VFP register");
        require(DwarfRegisterTable.numbersFor(d16).get("d15") == 271 && !DwarfRegisterTable.numbersFor(d16).containsKey("d16") &&
            DwarfRegisterTable.numbersFor(full).get("d16") == 272, "D16 bank keeps exactly d0-d15");
        for (var map : List.of(none, d16)) {
            var core = mapped(language.getRegister("r0"), 4, map);
            require(core instanceof RegisterStorage r && DwarfRegisterTable.lookup(r.register()).number() == 0 && r.bitSize() == 32,
                "core registers survive every FPU bank");
        }
        unmapped(mapped(language.getRegister("s0"), 4, none), "single-precision storage without an FPU");
        unmapped(mapped(language.getRegister("d0"), 8, none), "double-precision storage without an FPU");
        var single = mapped(language.getRegister("s31"), 4, d16);
        require(single instanceof RegisterStorage r && DwarfRegisterTable.lookup(r.register()).number() == 271 &&
            r.valueBitOffset() == 32 && r.bitSize() == 32, "s31 is the upper half of d15");
        var wide = mapped(language.getRegister("d15"), 8, d16);
        require(wide instanceof RegisterStorage r && DwarfRegisterTable.lookup(r.register()).number() == 271 && r.bitSize() == 64,
            "d15 is the last D16 register");
        Register upper = language.getRegister("d16");
        require(upper != null, "the language decodes d16");
        unmapped(mapped(upper, 8, d16), "d16 is outside a D16 FPU");
        for (int count : new int[] {-1, 33}) {
            rejected(() -> ElfRegisterProfile.withArmVfpBank(full, count, "test"), "bank size is bounded");
        }
        rejected(() -> ElfRegisterProfile.withArmVfpBank(full, 16, " "), "bank basis is explicit");
        rejected(() -> ElfRegisterProfile.withArmVfpBank(ElfRegisterProfile.forTarget("aarch64"), 16, "test"), "bank is ARM32 only");
    }

    private static void unmapped(Storage storage, String message) {
        require(storage instanceof UnavailableStorage u && u.reason() == OmissionReason.UNMAPPED_REGISTER, message);
    }

    private static void rejected(Runnable action, String message) {
        try {
            action.run();
        }
        catch (IllegalArgumentException expected) {
            require(true, message);
            return;
        }
        require(false, message);
    }

    /**
     * Every RISC-V mapping must name the same base register as the SDK's own
     * DWARF resource, cover all 64 psABI integer and floating numbers, and
     * keep narrower ABI values in the low bits of the containing register.
     */
    private static void riscv(Language language) throws Exception {
        int xlen = language.getDefaultSpace().getPointerSize() * 8;
        var map = ElfRegisterProfile.forTarget(xlen == 32 ? "riscv32" : "riscv64");
        var sdk = ghidra.app.util.bin.format.dwarf.DWARFRegisterMappingsManager.readMappingForLang(language);
        require(DwarfRegisterTable.numbersFor(map).size() == 64, "RISC-V map must cover x0-x31 and f0-f31");
        for (var entry : DwarfRegisterTable.numbersFor(map).entrySet()) {
            Register register = language.getRegister(entry.getKey());
            int number = entry.getValue();
            require(register != null && register == register.getBaseRegister(),
                "RISC-V mapping names a missing or non-base register: " + entry.getKey());
            require(sdk.getGhidraReg(number) == register, "RISC-V DWARF " + number + " disagrees with the SDK");
            require(register.getBitLength() == (number < 32 ? xlen : 64),
                "RISC-V register width changed: " + register + " bits=" + register.getBitLength());
        }
        for (int number = 0; number < 64; number++) {
            Register register = sdk.getGhidraReg(number);
            require(register != null && DwarfRegisterTable.numbersFor(map).get(register.getName()) == number,
                "SDK DWARF register " + number + " is absent from the RISC-V map");
        }
        require(sdk.getDWARFStackPointerRegNum() == DwarfRegisterTable.numbersFor(map).get("sp"), "RISC-V stack pointer changed");
        lowBits(mapped(language.getRegister("a0"), 4, map), 10, 32, "int in a0");
        lowBits(mapped(language.getRegister("a1"), xlen / 8, map), 11, xlen, "XLEN value in a1");
        lowBits(mapped(language.getRegister("fa0"), 4, map), 42, 32, "float in fa0");
        lowBits(mapped(language.getRegister("fa1"), 8, map), 43, 64, "double in fa1");
        lowBits(mapped(language.getRegister("s0"), 4, map), 8, 32, "int in s0");
        if (xlen == 32) {
            refused(mapped(language.getRegister("a0"), 8, map), "RV32 a0 cannot hold an eight-byte value");
        }
        refused(mapped(language.getRegister("fa0"), 16, map), "a 64-bit FPR cannot hold a quad value");
    }

    private static void lowBits(Storage storage, int number, int bits, String message) {
        require(storage instanceof RegisterStorage r && DwarfRegisterTable.lookup(r.register()).number() == number &&
            r.valueBitOffset() == 0 && r.bitSize() == bits, "wrong RISC-V location for " + message + ": " + storage);
    }

    private static void oversizedPairChildren() throws Exception {
        // Unlike MIPS's two full-width children, this actual eight-child tree
        // isolates the child-width check from offset and total-width checks.
        // This rejection-only fixture is not a PowerPC ABI or export profile.
        var language = language("PowerPC:BE:32:default");
        var register = language.getRegister("crall");
        require(register == register.getBaseRegister() && register.getBitLength() == 64,
            "pinned condition-register container changed");
        for (int index = 0; index < 3; index++) {
            var child = language.getRegister("cr" + (7 - index));
            require(register.getChildRegisters().contains(child) && child.getBitLength() == 8 &&
                child.getLeastSignificantBitInBaseRegister() == index * 8, "pinned condition-register child changed");
        }
        for (int split : new int[] {8, 16}) {
            String second = split == 8 ? "cr6" : "cr5";
            var wrong = new TargetRegisterMap("test-only-profile", "deliberately incompatible child widths",
                java.util.Set.of("cr7", second), Map.of("crall", List.of(
                    new PairPiece("cr7", 0, split), new PairPiece(second, split, 64 - split))));
            refused(mapped(register, 8, wrong), "paired child cannot absorb unrelated physical siblings");
        }
        // Both listed children are physically correct, but six others remain unrepresented.
        var incomplete = new TargetRegisterMap("test-only-profile", "incomplete real child coverage",
            java.util.Set.of("cr7", "cr6"), Map.of("crall", List.of(
                new PairPiece("cr7", 0, 8), new PairPiece("cr6", 8, 8))));
        Storage missing = mapped(register, 8, incomplete);
        refused(missing, "two valid children cannot represent the entire eight-child container");
        require(((UnavailableStorage) missing).diagnostic().contains("paired pieces do not cover its size"),
            "incomplete child coverage was rejected before verifying the real child layouts");
    }

    private static void slices(Language language, int index) {
        String name = "s" + index, parent = "d" + index / 2;
        Register register = language.getRegister(name);
        int offset = (index % 2) * 4;
        var good = new RegisterSlice(parent, 64, offset, 32, offset * 8);
        var map = sliceMap(name, good);
        Storage expected = mapped(register, 4, map);
        require(expected instanceof RegisterStorage r && DwarfRegisterTable.lookup(r.register()).number() == 256 + index / 2 &&
            r.bitSize() == 32 && r.valueBitOffset() == offset * 8, "known VFP half has incorrect logical bits");
        for (var wrong : List.of(
                new RegisterSlice("d" + ((index / 2 + 1) % 16), 64, offset, 32, offset * 8),
                new RegisterSlice(parent, 128, offset, 32, offset * 8),
                new RegisterSlice(parent, 64, 4 - offset, 32, offset * 8),
                new RegisterSlice(parent, 64, offset, 16, offset * 8))) {
            refused(mapped(register, 4, sliceMap(name, wrong)), "incompatible logical slice " + wrong);
        }
        refused(mapped(register, 2, map), "partial formal size cannot borrow a full logical slice");
        for (int size : new int[] {0, -1, 5, Integer.MAX_VALUE}) {
            refused(mapped(register, size, map), "invalid register extent " + size);
        }
        require(expected.equals(mapped(register, 4, map)), "rejected profile changed the valid mapping");
        require(language.getRegister(name) == register && register.getParentRegister() != null,
            "profile checks replaced a language register");
    }

    private static TargetRegisterMap sliceMap(String name, RegisterSlice slice) {
        var ordinary = ElfRegisterProfile.forTarget("arm");
        return new TargetRegisterMap("arm", "test-only logical slice agreement", ordinary.registerNames(),
            Map.of(), Map.of(name, slice), ByteOrder.LITTLE_ENDIAN);
    }

    private static void pairs(Language language, int first, boolean big) {
        String low = "f" + first, high = "f" + (first + 1), name = low + "_" + (first + 1);
        String other = "f" + ((first + 2) % 32);
        Register register = language.getRegister(name);
        var lowPiece = new PairPiece(low, 0, 32);
        var highPiece = new PairPiece(high, 32, 32);
        var order = big ? List.of(highPiece, lowPiece) : List.of(lowPiece, highPiece);
        var good = pairMap(name, order, big);
        require(RegisterByteSlice.lowAddress(register, 4, good).equals(language.getRegister(low).getAddress()),
            "low physical bytes of the MIPS pair must match the named low register");
        Storage expected = mapped(register, 8, good);
        require(expected instanceof CompositeStorage, "known FP32 pair must have two register pieces");
        var pieces = ((CompositeStorage) expected).pieces();
        require(pieces.size() == 2, "paired floating value lost a child");
        for (int index = 0; index < 2; index++) {
            int number = first + (big ? 1 - index : index);
            require(pieces.get(index).bitSize() == 32 && pieces.get(index).storage() instanceof RegisterStorage r &&
                DwarfRegisterTable.lookup(r.register()).number() == 32 + number && r.bitSize() == 32 && r.valueBitOffset() == 0,
                "pair does not follow independent object-memory order");
        }
        for (var wrong : List.of(
                List.of(new PairPiece(other, 0, 32), highPiece),
                List.of(lowPiece, new PairPiece(other, 32, 32)),
                List.of(new PairPiece(high, 0, 32), new PairPiece(low, 32, 32)),
                List.of(new PairPiece(low, 0, 16), new PairPiece(high, 16, 48)),
                List.of(lowPiece, new PairPiece(high, 32, 16)))) {
            refused(mapped(register, 8, pairMap(name, wrong, big)), "incompatible physical pair " + wrong);
        }
        refused(mapped(language.getRegister(low), 4, pairMap(low, order, big)),
            "a child register cannot impersonate the complete physical pair");
        Storage partial = mapped(register, 4, good);
        refused(partial, "half-width value cannot use the complete paired-register mapping");
        require(((UnavailableStorage) partial).diagnostic().contains("not the complete paired register"),
            "partial paired-register request failed at an unrelated check");
        require(expected.equals(mapped(register, 8, good)), "rejected pair description changed the valid mapping");
        require(language.getRegister(name) == register, "profile checks replaced a paired register");
    }

    private static TargetRegisterMap pairMap(String name, List<PairPiece> pieces, boolean big) {
        String target = big ? "mips" : "mipsel";
        return new TargetRegisterMap(target, "test-only physical pair agreement",
            ElfRegisterProfile.forTarget(target).registerNames(), Map.of(name, pieces));
    }

    private static Storage mapped(Register register, int bytes, TargetRegisterMap map) {
        return GhidraRegisterStorage.map(register, bytes, map, "profile agreement fixture");
    }

    private static void refused(Storage storage, String message) {
        require(storage instanceof UnavailableStorage u && u.reason() == OmissionReason.UNSUPPORTED_STORAGE, message);
    }

    private static Language language(String name) throws Exception {
        return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(name));
    }

    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }
}
