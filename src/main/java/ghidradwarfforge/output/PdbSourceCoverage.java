package ghidradwarfforge.output;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.GhidraFunctionSymbols.SkippedFunction;
import ghidradwarfforge.source.SyntheticSourceFile;

/** Source evidence for one PE export. Failed or omitted source does not discard symbols. */
public record PdbSourceCoverage(int decompiled, int failed, int omitted, int skipped, int lineRecords,
        State state, List<Diagnostic> details, int additionalDetails) {
    static final int MAX_DETAILS = 128;
    static final int MAX_TEXT_CODE_POINTS = 256;

    public enum State { NONE, PARTIAL, AVAILABLE }
    public enum Kind { FAILED, OMITTED, SKIPPED }

    public record Diagnostic(Kind kind, String function, String reason) { }

    public PdbSourceCoverage {
        details = List.copyOf(details);
    }

    static PdbSourceCoverage from(SyntheticSourceFile source, List<SkippedFunction> skipped, int lineRecords,
            BooleanSupplier cancelled) {
        int decompiled = 0;
        int failed = 0;
        int omitted = 0;
        var details = new ArrayList<Diagnostic>();
        if (source != null) {
            for (var function : source.functions()) {
                ReportJsonReader.checkCancelled(cancelled);
                if (function.decompiled()) {
                    decompiled++;
                }
                else if (function.failureDiagnostic() != null) {
                    failed++;
                    addDiagnostic(details, Kind.FAILED, function.name(), function.failureDiagnostic());
                }
                else {
                    omitted++;
                    addDiagnostic(details, Kind.OMITTED, function.name(), function.omissionDiagnostic());
                }
            }
        }
        for (var function : skipped) {
            ReportJsonReader.checkCancelled(cancelled);
            addDiagnostic(details, Kind.SKIPPED, function.name(), function.reason().name());
        }
        State state = state(lineRecords, failed != 0 || omitted != 0 || !skipped.isEmpty());
        return new PdbSourceCoverage(decompiled, failed, omitted, skipped.size(), lineRecords, state,
            details, Math.toIntExact((long) failed + omitted + skipped.size() - details.size()));
    }

    static State state(int lineRecords, boolean incomplete) {
        return lineRecords == 0 ? State.NONE : incomplete ? State.PARTIAL : State.AVAILABLE;
    }

    private static void addDiagnostic(List<Diagnostic> details, Kind kind, String function, String reason) {
        if (details.size() < MAX_DETAILS) {
            details.add(new Diagnostic(kind, bounded(function, "unnamed function"), bounded(reason, kind.name())));
        }
    }

    private static String bounded(String text, String fallback) {
        var result = new StringBuilder();
        text.stripLeading().codePoints().limit(MAX_TEXT_CODE_POINTS).forEach(codePoint ->
            result.appendCodePoint(codePoint >= Character.MIN_SURROGATE && codePoint <= Character.MAX_SURROGATE
                ? 0xfffd : codePoint));
        return result.isEmpty() ? fallback : result.toString();
    }
}
