package ghidradwarfforge;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.listing.Program;

/**
 * The variable-lifetime proofs an export may use, chosen once from the program's executable format.
 *
 * <p>PE exports use three proofs that ELF exports do not yet use:
 * <ul>
 * <li>{@link #compositeRegisterLocals()}: a local split across several register pieces;</li>
 * <li>{@link #incomingParameterReuse()}: a merged register local that reuses its own incoming register
 * parameter;</li>
 * <li>{@link #analystStackStores()}: later full-width stores the analyst attributed to a stack local.</li>
 * </ul>
 * None of them reads anything PE-specific. ELF keeps the narrower set because enabling them changes the
 * locations ELF exports emit, which have so far stayed byte-identical. Owner decision 8 on #191 defers that
 * change: ELF adopts all three together, as one declared output change.
 */
enum LocalLifetimeProofs {
    /** The proofs every export uses. */
    BASELINE,
    /** BASELINE plus the three proofs above. */
    PE;

    static LocalLifetimeProofs of(Program program) {
        return PeLoader.PE_NAME.equals(program.getExecutableFormat()) ? PE : BASELINE;
    }

    boolean compositeRegisterLocals() {
        return this == PE;
    }

    boolean incomingParameterReuse() {
        return this == PE;
    }

    boolean analystStackStores() {
        return this == PE;
    }
}
