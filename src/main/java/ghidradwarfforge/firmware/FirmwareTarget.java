package ghidradwarfforge.firmware;

import java.io.ByteArrayOutputStream;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Analyst-selected target identity; never inferred from a raw file's contents. */
public record FirmwareTarget(String profile, String architecture, String abi,
        int machine, int addressBits, int pointerBits, ByteOrder byteOrder,
        String instructionMode, String languageId, String compilerSpecId, long elfFlags) {
    private static final String CORTEX = "ARM:LE:32:Cortex";
    private static final String V8M = "ARM:LE:32:v8-m";
    // AAELF32 e_flags: EABI version 5, plus EF_ARM_ABI_FLOAT_HARD for the
    // profiles whose floating-point arguments use the VFP registers.
    private static final long BASE_FLAGS = 0x05000000L;
    private static final long VFP_FLAGS = 0x05000400L;

    public static final FirmwareTarget CORTEX_M3 = cortexM("cortex-m3", "ARMv7-M", false, CORTEX);

    /**
     * Arm addenda32 build attributes declared by one profile, and the decoded
     * code each profile admits. Values: Tag_CPU_arch 12 = v6S-M, 10 = v7,
     * 13 = v7E-M, 17 = v8-M.mainline; Tag_THUMB_ISA_use 1 = Thumb-1,
     * 2 = Thumb-2, 3 = as the architecture permits; Tag_FP_arch 6 = VFPv4-D16,
     * 8 = FPv5/FP-D16; Tag_ABI_HardFP_use 1 = single precision only.
     */
    private record CortexM(FirmwareTarget target, int cpuArch, int thumbIsa, int fpArch,
            int hardFpUse, boolean dsp, CodeLimits limits) { }

    /** Instruction-set and floating-point limits that decoded code must respect. */
    public record CodeLimits(boolean thumb2, int vfpDoubleRegisters, boolean doublePrecision) { }

    private static final Map<String, CortexM> PROFILES = profiles();

    public FirmwareTarget {
        for (String value : new String[] {profile, architecture, abi, instructionMode,
                languageId, compilerSpecId}) {
            if (value == null || value.isBlank() || value.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("firmware target requires explicit identity fields");
            }
        }
        Objects.requireNonNull(byteOrder, "firmware byte order");
        if (machine <= 0 || machine > 0xffff || (addressBits != 32 && addressBits != 64) ||
                (pointerBits != 32 && pointerBits != 64) || elfFlags < 0 || elfFlags > 0xffff_ffffL) {
            throw new IllegalArgumentException("invalid firmware target widths or ELF metadata");
        }
    }

    private static FirmwareTarget cortexM(String profile, String architecture, boolean vfp, String language) {
        return new FirmwareTarget(profile, architecture, vfp ? "AAPCS32-VFP" : "AAPCS32-base", 40, 32, 32,
            ByteOrder.LITTLE_ENDIAN, "Thumb-only", language, "default", vfp ? VFP_FLAGS : BASE_FLAGS);
    }

    private static Map<String, CortexM> profiles() {
        var none = new CodeLimits(true, 0, false);
        var v6m = new CodeLimits(false, 0, false);
        var single = new CodeLimits(true, 16, false);
        var dual = new CodeLimits(true, 16, true);
        var result = new LinkedHashMap<String, CortexM>();
        for (var row : List.of(
                new CortexM(cortexM("cortex-m0", "ARMv6-M", false, CORTEX), 12, 1, 0, 0, false, v6m),
                new CortexM(cortexM("cortex-m0plus", "ARMv6-M", false, CORTEX), 12, 1, 0, 0, false, v6m),
                new CortexM(CORTEX_M3, 10, 2, 0, 0, false, none),
                new CortexM(cortexM("cortex-m4", "ARMv7E-M", false, CORTEX), 13, 2, 0, 0, false, none),
                new CortexM(cortexM("cortex-m4f", "ARMv7E-M+FPv4-SP-D16", true, CORTEX), 13, 2, 6, 1, false, single),
                new CortexM(cortexM("cortex-m7", "ARMv7E-M", false, CORTEX), 13, 2, 0, 0, false, none),
                new CortexM(cortexM("cortex-m7f", "ARMv7E-M+FPv5-D16", true, CORTEX), 13, 2, 8, 0, false, dual),
                new CortexM(cortexM("cortex-m33", "ARMv8-M.main+DSP", false, V8M), 17, 3, 0, 0, true, none),
                new CortexM(cortexM("cortex-m33f", "ARMv8-M.main+DSP+FPv5-SP-D16", true, V8M),
                    17, 3, 8, 1, true, single))) {
            result.put(row.target().profile(), row);
        }
        return java.util.Collections.unmodifiableMap(result);
    }

    /** Documented profile names in table order. */
    public static List<String> profileNames() {
        return List.copyOf(PROFILES.keySet());
    }

    /** Registry membership selects an implementation profile, not a validation claim. */
    public static FirmwareTarget select(String profile) {
        CortexM row = PROFILES.get(Objects.requireNonNull(profile, "firmware profile"));
        if (row == null) {
            throw new IllegalArgumentException("unsupported raw firmware profile: " + profile +
                "; supported profiles: " + String.join(", ", PROFILES.keySet()));
        }
        return row.target();
    }

    public void requireSupported() {
        registered();
    }

    private CortexM registered() {
        CortexM row = PROFILES.get(profile);
        if (row == null || !equals(row.target())) {
            throw new IllegalArgumentException("unsupported or contradictory raw firmware target: " + profile);
        }
        return row;
    }

    /** Decoded-code limits implied by this profile's core and FPU selection. */
    public CodeLimits codeLimits() {
        return registered().limits();
    }

    public record MetadataSection(String name, long type, byte[] bytes) { }

    /** Profile-declared ABI metadata, not recovered compiler attributes. */
    public List<MetadataSection> metadataSections() {
        CortexM row = registered();
        // AAELF32 vendor subsection; omitted extension tags are zero. Tags are
        // ascending, matching the GNU assembler's file-scope order.
        var tags = new LinkedHashMap<Integer, Integer>();
        tags.put(6, row.cpuArch());
        tags.put(7, (int) 'M');
        tags.put(9, row.thumbIsa());
        if (row.fpArch() != 0) tags.put(10, row.fpArch());
        if (row.hardFpUse() != 0) tags.put(27, row.hardFpUse());
        if (row.limits().vfpDoubleRegisters() != 0) tags.put(28, 1);
        if (row.dsp()) tags.put(46, 1);
        var attributes = new ByteArrayOutputStream();
        tags.forEach((tag, value) -> {
            if (tag > 127 || value > 127) throw new IllegalStateException("single-byte ULEB128 profile attributes");
            attributes.write(tag);
            attributes.write(value);
        });
        byte[] vendor = "aeabi\0".getBytes(StandardCharsets.US_ASCII);
        int file = 5 + attributes.size();
        int subsection = 4 + vendor.length + file;
        var bytes = new ByteArrayOutputStream();
        bytes.write('A');
        writeWord(bytes, subsection);
        bytes.writeBytes(vendor);
        bytes.write(1);
        writeWord(bytes, file);
        bytes.writeBytes(attributes.toByteArray());
        return List.of(new MetadataSection(".ARM.attributes", 0x70000003L, bytes.toByteArray()));
    }

    private static void writeWord(ByteArrayOutputStream output, int value) {
        for (int shift = 0; shift < 32; shift += 8) output.write(value >>> shift);
    }
}
