package ghidradwarfforge.locations;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.Evidence;
import ghidradwarfforge.locations.VariableStorageModel.IndirectMemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.MemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;
import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;

/**
 * Limits a variable's locations to what a debugger sees in a suspended caller.
 *
 * <p>A debugger looks up a frame that is not innermost one byte before its return address,
 * inside the call, and reads the registers the callee did not save as the callee left them.
 * That byte therefore keeps a location only if the call cannot change the registers it reads.
 * Otherwise it takes the location after the call when that one reads only registers the call
 * keeps, and is unavailable when it does not. GCC ends such locations at the same byte, and
 * the unwind rows keep only rules that hold on both sides of a call for the same reason.
 */
public final class SuspendedCallerLocations {
    private SuspendedCallerLocations() {
    }

    /**
     * One call. {@code lastByte} is the address one byte before the return address, and
     * {@code changed} holds the registers the call may change before it returns.
     */
    public record Call(long lastByte, Set<RegisterIdentity> changed) {
        public Call {
            if (changed == null || changed.isEmpty()) {
                throw new IllegalArgumentException("a limiting call changes at least one register");
            }
            changed = Set.copyOf(changed);
        }
    }

    /** The registers a location reads, directly or to find its memory. */
    public static Set<RegisterIdentity> registers(Storage storage) {
        var result = new LinkedHashSet<RegisterIdentity>();
        collect(storage, result);
        return result;
    }

    private static void collect(Storage storage, Set<RegisterIdentity> result) {
        switch (storage) {
            case RegisterStorage register -> result.add(register.register());
            case RegisterRelativeStorage relative -> result.add(relative.register());
            case IndirectMemoryStorage indirect -> collect(indirect.pointerLocation(), result);
            case CompositeStorage composite -> {
                for (Piece piece : composite.pieces()) {
                    collect(piece.storage(), result);
                }
            }
            case StackStorage stack -> { }
            case MemoryStorage memory -> { }
            case UnavailableStorage unavailable -> { }
        }
    }

    /** Applies every call to one variable's ranges, which are sorted and do not overlap. */
    public static List<LocationRange> limit(List<LocationRange> ranges, List<Call> calls) {
        var result = new ArrayList<>(ranges);
        for (Call call : calls) {
            limit(result, call);
        }
        return List.copyOf(result);
    }

    private static void limit(List<LocationRange> ranges, Call call) {
        long last = call.lastByte();
        int index = containing(ranges, last);
        if (index < 0) return;
        LocationRange before = ranges.get(index);
        if (!reads(before.storage(), call.changed())) return;
        var replacement = new ArrayList<LocationRange>(3);
        if (Long.compareUnsigned(before.start(), last) < 0) {
            replacement.add(new LocationRange(before.start(), last, before.storage(), before.evidence()));
        }
        int replaced = 1;
        LocationRange after = before.end() == last + 1 && index + 1 < ranges.size() &&
            ranges.get(index + 1).start() == last + 1 ? ranges.get(index + 1) : null;
        if (after != null && (after.storage() instanceof UnavailableStorage ||
                (registersOnly(after.storage()) && !reads(after.storage(), call.changed())))) {
            // The location after the call already holds while the call runs, or is unavailable.
            replacement.add(new LocationRange(last, after.end(), after.storage(), after.evidence()));
            replaced = 2;
        }
        else {
            replacement.add(new LocationRange(last, last + 1, clobbered(call),
                new Evidence(before.evidence().confidence(),
                    "a suspended caller is looked up inside the call, after the callee may have changed the register")));
            if (Long.compareUnsigned(before.end(), last + 1) > 0) {
                replacement.add(new LocationRange(last + 1, before.end(), before.storage(), before.evidence()));
            }
        }
        for (int count = 0; count < replaced; count++) {
            ranges.remove(index);
        }
        ranges.addAll(index, replacement);
    }

    private static int containing(List<LocationRange> ranges, long address) {
        for (int index = 0; index < ranges.size(); index++) {
            LocationRange range = ranges.get(index);
            if (Long.compareUnsigned(range.start(), address) <= 0 && Long.compareUnsigned(address, range.end()) < 0) {
                return index;
            }
        }
        return -1;
    }

    private static boolean reads(Storage storage, Set<RegisterIdentity> changed) {
        for (RegisterIdentity register : registers(storage)) {
            if (changed.contains(register)) return true;
        }
        return false;
    }

    private static boolean registersOnly(Storage storage) {
        if (storage instanceof RegisterStorage) return true;
        if (!(storage instanceof CompositeStorage composite)) return false;
        for (Piece piece : composite.pieces()) {
            if (!registersOnly(piece.storage())) return false;
        }
        return true;
    }

    private static UnavailableStorage clobbered(Call call) {
        var names = call.changed().stream().map(RegisterIdentity::ghidraName)
            .sorted(Comparator.naturalOrder()).toList();
        return new UnavailableStorage(OmissionReason.CALL_CLOBBERED,
            "the call ending at 0x" + Long.toUnsignedString(call.lastByte(), 16) + " may change " +
                String.join(", ", names) + " before a suspended caller resumes");
    }
}
