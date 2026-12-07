package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteOrder;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.dwarf.DwarfRegisterTable;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.TargetRegisterMap.PairPiece;
import ghidradwarfforge.locations.TargetRegisterMap.RegisterSlice;

/** Register-storage descriptions selected by the original ELF machine, flags and ABI metadata. */
public final class ElfRegisterProfile {
    private ElfRegisterProfile() { }

    public static TargetRegisterMap forTarget(String target) {
        var table = DwarfRegisterTable.forTarget(target);
        return new TargetRegisterMap(table.target(), table.provenance(), table.numbers().keySet());
    }

    /**
     * Explicit firmware FPU selection: AADWARF32 D registers 256+n remain only
     * for n below the selected bank size. Storage in a register the selected
     * core lacks is then omitted, never described.
     */
    public static TargetRegisterMap withArmVfpBank(TargetRegisterMap profile, int doubleRegisters, String basis) {
        String target = profile.target();
        if (!(target.equals("arm") || target.equals("arm32")) || doubleRegisters < 0 ||
                doubleRegisters > 32 || basis == null || basis.isBlank()) {
            throw new IllegalArgumentException("invalid ARM floating-point register bank selection");
        }
        var numbers = new LinkedHashMap<String, Integer>();
        DwarfRegisterTable.numbersFor(profile).forEach((name, number) -> {
            if (number < 256 || number >= 288 || number - 256 < doubleRegisters) numbers.put(name, number);
        });
        var pairs = new LinkedHashMap<String, List<PairPiece>>();
        profile.registerPairs().forEach((name, pieces) -> {
            if (pieces.stream().allMatch(piece -> numbers.containsKey(piece.registerName()))) pairs.put(name, pieces);
        });
        var slices = new LinkedHashMap<String, RegisterSlice>();
        profile.registerSlices().forEach((name, slice) -> {
            if (numbers.containsKey(slice.parent())) slices.put(name, slice);
        });
        return new TargetRegisterMap(target, profile.provenance() + "; " + basis, numbers.keySet(), pairs, slices,
            profile.registerStorageByteOrder(), profile.languageId());
    }

    /** Additional pair semantics require explicit original-ELF ABI evidence. */
    public static TargetRegisterMap forElf(String target, ElfImage elf, BooleanSupplier cancelled)
            throws IOException {
        TargetRegisterMap ordinary = forTarget(target);
        if ((target.equals("arm") || target.equals("arm32")) && elf.machine() == 40 && !elf.is64Bit() &&
                elf.byteOrder() == ByteOrder.BIG_ENDIAN && (elf.flags() & 0xffc00000L) == 0x05800000L) {
            // Pinned LEBE languages reuse ARM*_le.sla physical register layout,
            // despite their big-endian data override. Numeric S-register halves
            // still have the AADWARF32 meaning: even low, odd high in Dn.
            var slices = new LinkedHashMap<String, RegisterSlice>();
            for (int index = 0; index < 32; index++) {
                slices.put("s" + index, new RegisterSlice("d" + index / 2, 64, (index % 2) * 4,
                    32, (index % 2) * 32));
            }
            return new TargetRegisterMap(target, ordinary.provenance() + "; EABI5 BE8 LEBE physical slices",
                ordinary.registerNames(), ordinary.registerPairs(), slices, ByteOrder.LITTLE_ENDIAN);
        }
        if (!target.equals("mips") && !target.equals("mipsel")) {
            return ordinary;
        }
        boolean bigEndian = elf.byteOrder() == ByteOrder.BIG_ENDIAN;
        if (!target.equals(bigEndian ? "mips" : "mipsel") ||
                !MipsAbiFlags.observe(elf, cancelled).fp32PairContract()) {
            return ordinary;
        }
        Map<String, List<PairPiece>> pairs = new LinkedHashMap<>();
        for (int first = 0; first < 32; first += 2) {
            PairPiece low = new PairPiece("f" + first, 0, 32);
            PairPiece high = new PairPiece("f" + (first + 1), 32, 32);
            pairs.put("f" + first + "_" + (first + 1),
                bigEndian ? List.of(high, low) : List.of(low, high));
        }
        return new TargetRegisterMap(target, ordinary.provenance() +
            "; explicit ELF32 O32 MIPS32r2 FP32 ABI record; paired FPR children", ordinary.registerNames(), pairs);
    }
}
