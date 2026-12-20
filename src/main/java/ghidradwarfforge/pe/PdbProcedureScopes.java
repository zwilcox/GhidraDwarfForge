package ghidradwarfforge.pe;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.types.ProgramTypeModel.FunctionSignature;
import ghidradwarfforge.types.ProgramTypeModel.FunctionStaticVariable;
import ghidradwarfforge.types.ProgramTypeModel.LocalVariable;
import ghidradwarfforge.types.TypeGraph;

/** Each contiguous segment of a saved lexical block gets a CodeView block with its own clipped locations. */
final class PdbProcedureScopes {
    private final FunctionSignature function;
    private final PdbVariableDeclarations declarations;
    private final TypeGraph types;
    private final PeWriterContext context;
    private final ExportControl control;
    private final List<PdbLocalPlan.AnchorRange> anchors;
    private final PdbContent.Frame frame;
    private final Map<String, List<LocalVariable>> locals = new HashMap<>();
    private final Map<String, List<FunctionStaticVariable>> statics = new HashMap<>();
    private final Map<String, List<LexicalScopeModel.Block>> children = new HashMap<>();
    private final Map<String, LexicalScopeModel.Local> bindings = new HashMap<>();

    PdbProcedureScopes(FunctionSignature function, LexicalScopeModel lexical, List<FunctionStaticVariable> objects,
            PdbVariableDeclarations declarations, TypeGraph types, PeWriterContext context, ExportControl control,
            List<PdbLocalPlan.AnchorRange> anchors, PdbContent.Frame frame) {
        this.function = function;
        this.declarations = declarations;
        this.types = types;
        this.context = context;
        this.control = control;
        this.anchors = anchors;
        this.frame = frame;
        if (lexical != null) {
            for (var local : lexical.locals()) {
                control.checkCancelled();
                bindings.put(local.savedName(), local);
            }
            for (var block : lexical.blocks()) {
                control.checkCancelled();
                children.computeIfAbsent(block.parent(), ignored -> new ArrayList<>()).add(block);
            }
        }
        for (var local : function.locals()) {
            control.checkCancelled();
            var binding = bindings.get(local.name());
            locals.computeIfAbsent(binding == null ? "" : binding.block(), ignored -> new ArrayList<>()).add(local);
        }
        for (var object : objects) {
            control.checkCancelled();
            statics.computeIfAbsent(object.block(), ignored -> new ArrayList<>()).add(object);
        }
    }

    PdbContent.Scope scope(String block, List<PdbContent.Range> visible) {
        var variables = new ArrayList<PdbContent.Local>();
        if (block.isEmpty()) {
            for (int index = 0; index < function.parameters().size(); index++) {
                control.checkCancelled();
                var parameter = function.parameters().get(index);
                if (!parameter.returnStorage()) {
                    declarations.declare(function, block, parameter.name(), parameter.name(),
                        ExportInventory.parameterIdentity(index, parameter.name()), parameter.type(),
                        types.valueByteSize(parameter.type()), VariableKind.PARAMETER, visible, anchors,
                        frame == null ? PdbContent.FrameBase.NONE : frame.parameters())
                        .ifPresent(variables::add);
                }
            }
        }
        for (var local : locals.getOrDefault(block, List.of())) {
            control.checkCancelled();
            var binding = bindings.get(local.name());
            String name = binding == null ? local.name() : binding.displayName();
            declarations.declare(function, block, local.name(), name, name, local.type(),
                local.byteSize(), VariableKind.LOCAL, visible, anchors,
                frame == null ? PdbContent.FrameBase.NONE : frame.locals())
                .ifPresent(variables::add);
        }
        var objects = new ArrayList<PdbContent.Data>();
        for (var object : statics.getOrDefault(block, List.of())) {
            control.checkCancelled();
            if (declarations.fixedObject(function, object, visible, context)) {
                objects.add(new PdbContent.Data(object.name(), false, object.address(), object.type().key()));
            }
        }
        var nested = new ArrayList<PdbContent.Block>();
        for (var child : children.getOrDefault(block, List.of())) {
            for (var range : child.ranges()) {
                for (var parent : visible) {
                    control.checkCancelled();
                    long start = UnsignedAddress.max(range.address(), parent.start());
                    long end = UnsignedAddress.min(range.endExclusive(), parent.end());
                    if (Long.compareUnsigned(start, end) < 0) {
                        var segment = new PdbContent.Range(start, end);
                        nested.add(new PdbContent.Block(start, end, scope(child.id(), List.of(segment))));
                    }
                }
            }
        }
        nested.sort((left, right) -> Long.compareUnsigned(left.start(), right.start()));
        return new PdbContent.Scope(variables, objects, nested);
    }

    static final class Counts {
        int parameters;
        int locals;
        int statics;

        void add(PdbContent.Scope scope, ExportControl control) {
            control.checkCancelled();
            for (var local : scope.locals()) {
                if (local.parameter()) parameters = Math.incrementExact(parameters);
                else locals = Math.incrementExact(locals);
            }
            statics = Math.addExact(statics, scope.statics().size());
            for (var block : scope.blocks()) add(block.scope(), control);
        }
    }
}
