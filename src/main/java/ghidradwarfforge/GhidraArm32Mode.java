package ghidradwarfforge;

import java.math.BigInteger;

import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Program;

/** ARM/Thumb state as recorded in Ghidra's one-bit processor context. */
final class GhidraArm32Mode {
    private GhidraArm32Mode() { }

    static Register register(Program program) {
        var register = program.getRegister("TMode");
        return register != null && register.isProcessorContext() && register.getBitLength() == 1 ? register : null;
    }

    static int mode(RegisterValue context) {
        if (context == null || !context.hasValue()) return -1;
        var value = context.getUnsignedValue();
        if (BigInteger.ZERO.equals(value)) return 0;
        if (BigInteger.ONE.equals(value)) return 1;
        return -1;
    }

    static void require(boolean condition, String reason) throws Omitted {
        if (!condition) throw new Omitted(reason);
    }

    static final class Omitted extends Exception {
        Omitted(String reason) { super(reason); }
    }
}
