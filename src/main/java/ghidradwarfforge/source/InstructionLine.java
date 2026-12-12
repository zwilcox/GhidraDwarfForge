package ghidradwarfforge.source;

import java.util.HashMap;
import java.util.List;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.LongToIntFunction;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.model.FunctionSymbol;

/** A source row covering exactly one decoded instruction in preferred-image coordinates. */
public record InstructionLine(FunctionSymbol owner, long address, int byteLength, int logicalLine) {
    public InstructionLine {
        if (byteLength <= 0 || logicalLine <= 0) throw new IllegalArgumentException("Invalid instruction line");
        UnsignedAddress.endExclusive(address, byteLength);
        if (owner == null || owner.ranges().stream().noneMatch(range ->
                UnsignedAddress.contains(range.address(), range.size(), address, byteLength))) {
            throw new IllegalArgumentException("Instruction lies outside its named function");
        }
    }

    private record FunctionKey(String name, long entry) { }

    /**
     * Use token rows from successfully decompiled functions and join them to exact listing starts.
     * A size lookup of zero means there is no decoded instruction starting at that address.
     * Multiple token lines on one instruction select the earliest generated line, as in the ELF backend.
     */
    public static List<InstructionLine> fromTokens(SyntheticSourceFile source, List<FunctionSymbol> selected,
            LongToIntFunction instructionSize, BooleanSupplier cancelled) {
        check(cancelled);
        var functions = new HashMap<FunctionKey, FunctionSymbol>();
        for (var function : selected) {
            check(cancelled);
            if (functions.put(new FunctionKey(function.name(), function.address()), function) != null) {
                throw new IllegalArgumentException("Duplicate function in instruction line input");
            }
        }
        var bounds = new HashMap<FunctionKey, SyntheticSourceFile.FunctionLines>();
        for (var span : source.functions()) {
            check(cancelled);
            if (bounds.put(new FunctionKey(span.name(), span.address()), span) != null) {
                throw new IllegalArgumentException("Duplicate synthetic function boundary");
            }
        }
        var rows = new TreeMap<Long, InstructionLine>(Long::compareUnsigned);
        for (var tokens : source.functionTokens()) {
            check(cancelled);
            var key = new FunctionKey(tokens.name(), tokens.address());
            var owner = functions.get(key);
            var span = bounds.get(key);
            if (owner == null || span == null || !span.decompiled()) continue;
            for (var line : tokens.lines()) {
                check(cancelled);
                if (line.line() < span.startLine() || line.line() > span.endLine()) {
                    throw new IllegalArgumentException("Token line outside its synthetic function");
                }
                for (long start : line.addresses()) {
                    check(cancelled);
                    int size = instructionSize.applyAsInt(start);
                    if (size <= 0 || owner.ranges().stream().noneMatch(range ->
                            UnsignedAddress.contains(range.address(), range.size(), start, size))) continue;
                    var previous = rows.get(start);
                    if (previous != null && size != previous.byteLength()) {
                        throw new IllegalArgumentException("Inconsistent decoded instruction size");
                    }
                    if (previous == null || line.line() < previous.logicalLine()) {
                        rows.put(start, new InstructionLine(owner, start, size, line.line()));
                    }
                }
            }
        }
        long end = 0;
        for (var row : rows.values()) {
            check(cancelled);
            if (Long.compareUnsigned(row.address(), end) < 0) {
                throw new IllegalArgumentException("Overlapping decoded instructions in source map");
            }
            end = row.address() + row.byteLength();
        }
        return List.copyOf(rows.values());
    }

    private static void check(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("Source line extraction cancelled");
    }
}
