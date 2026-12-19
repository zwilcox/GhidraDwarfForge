package ghidradwarfforge.pe;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.function.IntUnaryOperator;
import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.locations.VariableStorageModel.*;
import ghidradwarfforge.pdb.PdbContent;

/** The writer's scoped S_LOCAL and the outcome for each interval on which a value could be visible. */
record PdbLocalPlan(PdbContent.Local local, List<Interval> intervals) {
    record Interval(PdbContent.Range range, boolean emitted, boolean lowered, String reason, String detail, String evidence) { }
    record AnchorRange(PdbContent.Range range, PdbStorageLowering.StackAnchor anchor) { }
    private enum Kind { REGISTER, FRAME, REGISTER_RELATIVE, PIECE }

    private record Form(Kind kind, PdbContent.Register register, int offset) {
        static Form of(PdbContent.Location location) {
            return switch (location) {
                case PdbContent.InRegister r -> new Form(Kind.REGISTER, r.register(), 0);
                case PdbContent.FrameRelative r -> new Form(Kind.FRAME, null, r.offset());
                case PdbContent.RegisterRelative r -> new Form(Kind.REGISTER_RELATIVE, r.base(), r.offset());
                case PdbContent.RegisterPiece r -> new Form(Kind.PIECE, r.register(), r.byteOffset());
            };
        }

        PdbContent.Location location(List<PdbContent.Range> ranges) {
            return switch (kind) {
                case REGISTER -> new PdbContent.InRegister(register, ranges);
                case FRAME -> new PdbContent.FrameRelative(offset, ranges);
                case REGISTER_RELATIVE -> new PdbContent.RegisterRelative(register, offset, ranges);
                case PIECE -> new PdbContent.RegisterPiece(register, offset, ranges);
            };
        }
    }

    PdbLocalPlan {
        intervals = List.copyOf(intervals);
    }

    static PdbLocalPlan build(String name, String type, boolean parameter, long byteSize, List<LocationRange> storage,
            List<PdbContent.Range> visible, List<AnchorRange> anchors, PdbContent.FrameBase frameBase,
            PdbStorageLowering lowering, IntUnaryOperator fieldBits, ExportControl control) {
        var observations = new ArrayList<Interval>();
        var records = new LinkedHashMap<Form, List<PdbContent.Range>>();
        var scopes = visible.stream().sorted(Comparator.comparing(PdbContent.Range::start, Long::compareUnsigned)).toList();
        int fact = 0, anchorIndex = 0;
        long previousEnd = 0;
        for (var scope : scopes) {
            control.checkCancelled();
            if (Long.compareUnsigned(scope.start(), previousEnd) < 0) throw new IllegalArgumentException("Overlapping local visibility");
            previousEnd = scope.end();
            long cursor = scope.start();
            while (Long.compareUnsigned(cursor, scope.end()) < 0) {
                control.checkCancelled();
                while (fact < storage.size() && Long.compareUnsigned(storage.get(fact).end(), cursor) <= 0) fact++;
                var evidence = fact < storage.size() ? storage.get(fact) : null;
                if (evidence == null || Long.compareUnsigned(cursor, evidence.start()) < 0) {
                    long end = evidence == null ? scope.end() : UnsignedAddress.min(scope.end(), evidence.start());
                    observations.add(new Interval(new PdbContent.Range(cursor, end), false, false, "UNKNOWN_LIFETIME",
                        "No storage evidence covers this visible interval", "declaration and scope"));
                    cursor = end;
                    continue;
                }
                long end = UnsignedAddress.min(scope.end(), evidence.end());
                PdbStorageLowering.StackAnchor anchor = null;
                if (evidence.storage() instanceof StackStorage ||
                        (frameBase != PdbContent.FrameBase.NONE && evidence.storage() instanceof RegisterRelativeStorage)) {
                    while (anchorIndex < anchors.size() && Long.compareUnsigned(anchors.get(anchorIndex).range().end(), cursor) <= 0) {
                        anchorIndex++;
                    }
                    if (anchorIndex < anchors.size()) {
                        var window = anchors.get(anchorIndex);
                        if (Long.compareUnsigned(cursor, window.range().start()) < 0) end = UnsignedAddress.min(end, window.range().start());
                        else {
                            anchor = window.anchor();
                            end = UnsignedAddress.min(end, window.range().end());
                        }
                    }
                }
                var span = new PdbContent.Range(cursor, end);
                var decision = lowering.lower(evidence.storage(), byteSize, span, anchor, frameBase, fieldBits, control);
                observations.add(new Interval(span, !decision.locations().isEmpty(), decision.lowered(),
                    decision.omission(), decision.detail(), evidence.evidence().source()));
                for (var location : decision.locations()) {
                    // Keep adjacent procedure ranges distinct until the writer has checked their section bounds.
                    records.computeIfAbsent(Form.of(location), ignored -> new ArrayList<>()).add(span);
                }
                cursor = end;
            }
        }
        var descriptions = new ArrayList<PdbContent.Location>();
        records.forEach((form, ranges) -> {
            control.checkCancelled();
            descriptions.add(form.location(ranges));
        });
        boolean optimized = !observations.isEmpty() && observations.stream().allMatch(row -> "OPTIMIZED_AWAY".equals(row.reason()));
        return new PdbLocalPlan(new PdbContent.Local(name, type, parameter, descriptions, optimized), observations);
    }
}
