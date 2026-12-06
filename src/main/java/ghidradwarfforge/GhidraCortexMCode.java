package ghidradwarfforge;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.firmware.FirmwareTarget;

/**
 * Decoded raw-firmware code must stay inside the selected Cortex-M profile.
 * The selected profile is the analyst's claim; code outside it means the
 * profile or the disassembly is wrong, and nothing is repaired here.
 */
public final class GhidraCortexMCode {
    // ARMv6-M ARM A5.2/A5.3: Thumb-2 adds only these 32-bit encodings to
    // ARMv6-M. CBZ, CBNZ and IT are 16-bit, but ARMv7-M and later only.
    private static final Set<String> ARMV6M_WIDE = Set.of("bl", "dmb", "dsb", "isb", "mrs", "msr");
    private static final Pattern THUMB2_NARROW = Pattern.compile("cbn?z|it[te]{0,3}");
    // FPv4-SP-D16, FPv5-SP-D16 and FPv5-D16 have 16 double-word registers
    // and no quadword registers; Q registers belong to Advanced SIMD or MVE.
    private static final Pattern OUTSIDE_D16 = Pattern.compile("d(1[6-9]|2[0-9]|3[01])|q[0-9]+");

    private GhidraCortexMCode() { }

    public static void require(Program program, FirmwareTarget target, TaskMonitor monitor)
            throws CancelledException {
        var limits = target.codeLimits();
        GhidraCortexM3Profile.requireThumbCode(program, monitor);
        var instructions = program.getListing().getInstructions(true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            requireInstruction(target.profile(), limits, instructions.next());
        }
    }

    private static void requireInstruction(String profile, FirmwareTarget.CodeLimits limits,
            Instruction instruction) {
        String mnemonic = instruction.getMnemonicString().toLowerCase(Locale.ROOT);
        String base = mnemonic.endsWith(".w") ? mnemonic.substring(0, mnemonic.length() - 2) : mnemonic;
        if (!limits.thumb2() && (instruction.getLength() != 2 ? !ARMV6M_WIDE.contains(base)
                : THUMB2_NARROW.matcher(base).matches())) {
            refuse(profile, instruction, "is outside the ARMv6-M Thumb instruction set");
        }
        if (!mnemonic.startsWith("v")) return;
        if (limits.vfpDoubleRegisters() == 0) {
            refuse(profile, instruction, "is a floating-point or vector instruction, but the profile has no FPU");
        }
        if (!limits.doublePrecision() && mnemonic.contains(".f64")) {
            refuse(profile, instruction, "is double-precision, but the profile's FPU is single-precision only");
        }
        for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
            for (Object item : instruction.getOpObjects(operand)) {
                if (item instanceof Register register &&
                        OUTSIDE_D16.matcher(register.getName().toLowerCase(Locale.ROOT)).matches()) {
                    refuse(profile, instruction, "uses " + register.getName() +
                        ", outside the profile's 16 double-word FPU registers");
                }
            }
        }
    }

    private static void refuse(String profile, Instruction instruction, String reason) {
        throw new IllegalArgumentException("Raw firmware profile " + profile + ": " +
            instruction.getMnemonicString() + " at " + instruction.getAddress() + " " + reason +
            "; select the profile that matches the core, or correct the disassembly");
    }
}
