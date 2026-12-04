package ghidradwarfforge.validation;

import java.io.IOException;
import java.math.BigInteger;
import java.util.Map;

/** Validates all .debug_aranges contributions and their references to compilation units. */
final class DwarfAranges {
    private DwarfAranges() { }

    static void verify(DwarfInput section, Map<Long, Integer> units, DwarfAddressSpace addresses,
            boolean original, Map<Long, BigInteger> discardedFunctions) throws IOException {
        while (section.remaining() > 0) {
            var contribution = section.contribution();
            DwarfInput body = contribution.body();
            body.require(body.integer(2) == 2, "expected .debug_aranges version 2");
            long unit = body.relocated(contribution.offsetWidth());
            int width = body.u8();
            body.require((width == 1 || width == 2 || width == 4 || width == 8) && units.getOrDefault(unit, 0) == width,
                "absent or incompatible CU");
            body.require(body.u8() == 0, "segmented addresses are unsupported");
            int tuple = 2 * width;
            body.skip(Math.floorMod(contribution.start() - body.position(), tuple));
            body.require(body.remaining() >= tuple && body.remaining() % tuple == 0, "truncated tuple or terminator");
            while (body.remaining() > 0) {
                var start = body.codeAddress(width);
                long length = body.integer(width);
                // GNU linkers can leave cleared tuples before the final terminator.
                if (start.section() == 0 && start.offset().signum() == 0 && length == 0) continue;
                body.require(body.remaining() > 0, "missing final terminator");
                boolean cleared = original && start.section() == 0 && start.offset().signum() == 0 &&
                    DwarfAddressSpace.unsigned(length).compareTo(discardedFunctions.getOrDefault(unit, BigInteger.ZERO)) <= 0;
                body.require(cleared || addresses.containsSized(start, length, original), "tuple outside a valid address range (exceeds allocation)");
            }
        }
    }
}
