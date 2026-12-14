package ghidradwarfforge.pe;

import java.util.List;
import java.util.OptionalLong;

import ghidradwarfforge.export.ExportModel;

/** COFF machines in the initial PE fixture matrix, with Ghidra 12.2 processor identities. */
public record PeTarget(int machine, String name, int addressBytes, String ghidraProcessor, boolean experimentalStatic) {
    public PeTarget(int machine, String name, int addressBytes, String ghidraProcessor) {
        this(machine, name, addressBytes, ghidraProcessor, false);
    }

    private static final List<PeTarget> TARGETS = List.of(
        new PeTarget(0x014c, "x86", 4, "x86"),
        new PeTarget(0x8664, "x86_64", 8, "x86"),
        new PeTarget(0xaa64, "aarch64", 8, "AARCH64"),
        new PeTarget(0x01c4, "arm", 4, "ARM", true),
        new PeTarget(0x0166, "mipsel", 4, "MIPS", true),
        new PeTarget(0x01f0, "powerpc", 4, "PowerPC", true),
        new PeTarget(0x01a6, "sh4", 4, "SuperH4", true));

    /** On 32-bit x86 the compiler default itself has a distinct CodeView calling convention. */
    public boolean distinguishesNamedConventions() {
        return machine == 0x014c;
    }

    public static boolean isExperimentalStatic(int machine) {
        return TARGETS.stream().anyMatch(target -> target.machine() == machine && target.experimentalStatic());
    }

    public static PeTarget forMachine(int machine) {
        return TARGETS.stream().filter(target -> target.machine() == machine).findFirst()
            .orElseThrow(() -> new IllegalArgumentException("Unsupported PE COFF machine 0x%04x".formatted(machine)));
    }

    public static ExportModel.Target fromImage(PeImage image) {
        var target = forMachine(image.machine());
        if (image.is64Bit() != (target.addressBytes() == 8)) {
            throw new IllegalArgumentException("PE optional header width disagrees with COFF machine " + target.name());
        }
        return target.describe(image.preferredImageBase());
    }

    ExportModel.Target describe(long preferredImageBase) {
        return new ExportModel.Target(name, addressBytes, true, ghidraProcessor, OptionalLong.of(preferredImageBase),
            "Windows PE COFF machine 0x%04x".formatted(machine));
    }
}
