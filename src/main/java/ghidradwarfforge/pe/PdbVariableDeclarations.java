package ghidradwarfforge.pe;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory.Omission;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ProgramTypeModel.FunctionSignature;
import ghidradwarfforge.types.ProgramTypeModel.FunctionStaticVariable;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.TypeRef;

/** Joins a saved declaration to storage proven for the same variable, kind, and function. */
final class PdbVariableDeclarations {
    /** Length and kind, type index, flags and the terminating zero of S_LOCAL. */
    private static final int MAX_LOCAL_NAME_BYTES = 0xff00 - 11;

    private record Key(long address, String function, VariableKind kind, String name) { }

    private final TypeGraph graph;
    private final Map<Key, VariableLocation> variables = new LinkedHashMap<>();
    private final Map<Key, List<PdbContent.Range>> represented = new HashMap<>();
    private final Map<FunctionStaticVariable, List<PdbContent.Range>> fixedScopes = new HashMap<>();
    private final Map<Key, String> blocks = new HashMap<>();
    private final Set<Key> ambiguous = new HashSet<>();
    private final PdbStorageLowering lowering;
    private final PdbLocationInventory.Builder inventory;
    private final List<Omission> symbolOmissions;
    private final ExportControl control;

    PdbVariableDeclarations(ProgramTypeModel model, PdbStorageLowering lowering,
            PdbLocationInventory.Builder inventory, List<Omission> symbolOmissions, ExportControl control) {
        this.graph = model.types();
        this.lowering = lowering;
        this.inventory = inventory;
        this.symbolOmissions = symbolOmissions;
        this.control = control;
        var names = new HashSet<Key>();
        var canonicalNames = new HashMap<Long, String>();
        for (var function : model.functions()) {
            control.checkCancelled();
            canonicalNames.putIfAbsent(function.address(), function.name());
            for (var parameter : function.parameters()) {
                var key = new Key(function.address(), function.name(), VariableKind.PARAMETER, parameter.name());
                if (!names.add(key)) ambiguous.add(key);
            }
            for (var local : function.locals()) {
                var key = new Key(function.address(), function.name(), VariableKind.LOCAL, local.name());
                if (!names.add(key)) ambiguous.add(key);
            }
        }
        for (var scope : model.lexicalScopes()) {
            for (var binding : scope.locals()) {
                control.checkCancelled();
                blocks.put(new Key(scope.functionAddress(), canonicalNames.get(scope.functionAddress()),
                    VariableKind.LOCAL, binding.savedName()), binding.block());
            }
        }
        for (var variable : model.variableStorage().variables()) {
            control.checkCancelled();
            var key = new Key(variable.functionAddress(), variable.functionName(), variable.kind(), variable.name());
            variables.put(key, variable);
        }
    }

    Optional<PdbContent.Local> declare(FunctionSignature owner, String block, String savedName, String displayName, String reportName,
            TypeRef type, long size, VariableKind kind, List<PdbContent.Range> visible,
            List<PdbLocalPlan.AnchorRange> anchors, PdbContent.FrameBase frameBase) {
        var key = new Key(owner.address(), owner.name(), kind, savedName);
        var variable = variables.get(key);
        boolean parameter = kind == VariableKind.PARAMETER;
        String field = parameter ? "parameter" : "local";
        if (variable != null) {
            represented.computeIfAbsent(key, unused -> new ArrayList<>()).addAll(visible);
        }
        if (!fitsVariableName(owner, block, displayName, reportName, field, parameter, visible, MAX_LOCAL_NAME_BYTES)) {
            return Optional.empty();
        }
        if (variable != null && ambiguous.contains(key)) {
            for (var interval : visible) {
                control.checkCancelled();
                inventory.omit(owner.name(), owner.address(), block, reportName, parameter, interval,
                    "AMBIGUOUS_VARIABLE_IDENTITY", "Several saved declarations share the same storage lookup key",
                    "saved declarations and function-owned storage");
            }
            return Optional.of(new PdbContent.Local(displayName, type.key(), parameter));
        }
        long bytes = size;
        if (bytes == 0 && variable != null) bytes = variable.byteSize();
        var local = PdbLocalPlan.build(displayName, type.key(), parameter, bytes,
            variable == null ? List.of() : variable.locations(), visible, anchors, frameBase, lowering,
            offset -> memberBits(type, offset), control);
        var locations = local.local().locations();
        // A full-procedure register-relative location is written as S_REGREL32, which has four more fixed bytes.
        if (block.isEmpty() && locations.size() == 1 &&
                locations.getFirst() instanceof PdbContent.RegisterRelative relative && relative.ranges().equals(visible) &&
                !fitsVariableName(owner, block, displayName, reportName, field, parameter, visible,
                    PdbSymbolPlan.MAX_DATA_OR_PUBLIC_NAME_BYTES)) {
            return Optional.empty();
        }
        inventory.add(owner.name(), owner.address(), block, reportName, local);
        return Optional.of(local.local());
    }

    private boolean fitsVariableName(FunctionSignature owner, String block, String name, String reportName,
            String field, boolean parameter, List<PdbContent.Range> visible, int maxBytes) {
        if (PdbSymbolPlan.fitsName(name, owner.address(), field, maxBytes, symbolOmissions)) return true;
        for (var interval : visible) {
            control.checkCancelled();
            inventory.omit(owner.name(), owner.address(), block, reportName, parameter, interval,
                "CODEVIEW_NAME_TOO_LONG", "The variable name exceeds the UTF-8 budget for its CodeView symbol",
                "saved variable declaration");
        }
        return false;
    }

    boolean fixedObject(FunctionSignature owner, FunctionStaticVariable object, List<PdbContent.Range> visible,
            PeWriterContext context) {
        fixedScopes.computeIfAbsent(object, ignored -> new ArrayList<>()).addAll(visible);
        if (!fitsVariableName(owner, object.block(), object.name(), object.name(), "function static", false, visible,
                PdbSymbolPlan.MAX_DATA_OR_PUBLIC_NAME_BYTES)) return false;
        boolean mapped = PeImage.locate(context.sections(), context.preferredImageBase(), object.address(), object.size()).isPresent();
        for (var interval : visible) {
            control.checkCancelled();
            if (mapped) inventory.staticObject();
            else inventory.omit(owner.name(), owner.address(), object.block(), object.name(), false, interval,
                "UNMAPPED_STATIC", "The fixed-address object does not fit one original PE section", object.source());
        }
        return mapped;
    }

    /** Classify input storage that never reached an emitted procedure or lexical block. */
    void reportUncoveredEvidence() {
        for (var entry : variables.entrySet()) {
            control.checkCancelled();
            var key = entry.getKey();
            var coverage = new Coverage(represented.getOrDefault(key, List.of()));
            for (var fact : entry.getValue().locations()) {
                control.checkCancelled();
                coverage.missing(fact.start(), fact.end(), span ->
                    inventory.omit(key.function(), key.address(), blocks.getOrDefault(key, ""), key.name(),
                        key.kind() == VariableKind.PARAMETER, span, "NO_CODEVIEW_SCOPE",
                        "No emitted declaration covers this part of the saved variable's storage", fact.evidence().source()));
            }
        }
    }

    void reportFixedScopes(ProgramTypeModel types, List<FunctionSymbol> symbols, Map<Long, FunctionSignature> owners) {
        if (types.functionStatics().isEmpty()) return;
        var ranges = new HashMap<LexicalScopeModel.Key, List<FunctionRange>>();
        for (var symbol : symbols) {
            control.checkCancelled();
            var owner = owners.get(symbol.address());
            if (owner != null && owner.name().equals(symbol.name())) {
                ranges.putIfAbsent(new LexicalScopeModel.Key(owner.address(), ""), symbol.ranges());
            }
        }
        for (var scope : types.lexicalScopes()) {
            control.checkCancelled();
            ranges.put(new LexicalScopeModel.Key(scope.functionAddress(), ""), scope.body());
            for (var block : scope.blocks()) {
                control.checkCancelled();
                ranges.put(new LexicalScopeModel.Key(scope.functionAddress(), block.id()), block.ranges());
            }
        }
        for (var object : types.functionStatics()) {
            control.checkCancelled();
            var key = new LexicalScopeModel.Key(object.ownerAddress(), object.block());
            var coverage = new Coverage(fixedScopes.getOrDefault(object, List.of()));
            for (var range : ranges.getOrDefault(key, List.of())) {
                control.checkCancelled();
                coverage.missing(range.address(), range.endExclusive(), span ->
                    inventory.omit(owners.get(object.ownerAddress()).name(), object.ownerAddress(), object.block(),
                        object.name(), false, span, "NO_CODEVIEW_SCOPE",
                        "No emitted CodeView scope covers the saved static at this instruction", object.source()));
            }
        }
    }

    /** Subtract emitted ranges from a sequence of sorted, disjoint saved ranges. */
    private final class Coverage {
        private final List<PdbContent.Range> covered;
        private int index;

        Coverage(List<PdbContent.Range> visible) {
            covered = visible.stream().sorted((left,right) -> Long.compareUnsigned(left.start(),right.start())).toList();
        }

        void missing(long start, long end, Consumer<PdbContent.Range> report) {
            long cursor = start;
            while (index < covered.size()) {
                control.checkCancelled();
                var range = covered.get(index);
                if (Long.compareUnsigned(range.start(), end) >= 0) break;
                if (Long.compareUnsigned(cursor, range.start()) < 0) report.accept(new PdbContent.Range(cursor, range.start()));
                if (Long.compareUnsigned(range.end(), end) >= 0) return;
                cursor = UnsignedAddress.max(cursor, range.end());
                index++;
            }
            if (Long.compareUnsigned(cursor, end) < 0) report.accept(new PdbContent.Range(cursor, end));
        }
    }

    /** Return a width only when the recorded member layout establishes the complete piece at this offset. */
    private int memberBits(TypeRef type, int offset) {
        var seen = new HashSet<String>();
        var node = graph.lookup(type.key());
        while (node != null && seen.add(node.key())) {
            if (node instanceof TypeGraph.TypedefType alias) node = graph.lookup(alias.target().key());
            else if (node instanceof TypeGraph.QualifiedType qualified) node = graph.lookup(qualified.target().key());
            else break;
        }
        if (!(node instanceof TypeGraph.AggregateType aggregate)) return 0;
        int width = 0;
        for (var member : aggregate.members()) {
            control.checkCancelled();
            if (member.byteOffset() > offset) continue;
            long bytes = member.bitSize() > 0 ? member.storageByteSize() : graph.valueByteSize(member.type());
            if (offset - member.byteOffset() >= bytes) continue;
            if (member.byteOffset() != offset || member.bitSize() > 0 || bytes > Integer.MAX_VALUE / 8) return 0;
            int memberWidth = Math.toIntExact(bytes * 8);
            if (width != 0 && width != memberWidth) return 0;
            width = memberWidth;
        }
        return width;
    }
}
