package ghidradwarfforge.dwarf;

import java.util.function.BooleanSupplier;

/** Request cancellation after type emission has already passed its first checkpoint. */
public final class TypeEmissionCancellation implements BooleanSupplier {
    private final StackWalker stack = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private int typeCheckpoints;

    @Override
    public boolean getAsBoolean() {
        if (stack.walk(frames -> frames.anyMatch(frame -> frame.getDeclaringClass() == DwarfTypeDies.class))) {
            typeCheckpoints++;
        }
        return typeCheckpoints >= 2;
    }
}
