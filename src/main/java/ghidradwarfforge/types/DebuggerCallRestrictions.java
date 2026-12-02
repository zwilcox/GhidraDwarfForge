package ghidradwarfforge.types;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import ghidradwarfforge.types.ProgramTypeModel.FunctionDeclaration;
import ghidradwarfforge.types.ProgramTypeModel.FunctionSignature;
import ghidradwarfforge.types.TypeGraph.Parameter;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;

/** Restrict debugger calls without changing recovered types, storage or ownership. */
public final class DebuggerCallRestrictions {
    private DebuggerCallRestrictions() {
    }

    public static ProgramTypeModel applyAll(ProgramTypeModel model, String restriction,
            BooleanSupplier cancelled, Consumer<String> diagnostic) {
        checkCancelled(cancelled);
        if (model == null) return null;
        if (restriction.isEmpty()) {
            return model;
        }
        return apply(model, (result, parameters, variadic) -> restriction, () -> checkCancelled(cancelled), diagnostic);
    }

    @FunctionalInterface
    public interface SignaturePolicy {
        String restriction(TypeRef result, List<Parameter> parameters, boolean variadic);
    }

    public static ProgramTypeModel apply(ProgramTypeModel model, SignaturePolicy policy,
            Runnable checkCancellation, Consumer<String> diagnostic) {
        var functions = new ArrayList<FunctionSignature>();
        var declarations = new ArrayList<FunctionDeclaration>();
        boolean changed = false;
        for (var function : model.functions()) {
            checkCancellation.run();
            String restriction = policy.restriction(function.returnType(), function.parameters(),
                function.variadic());
            if (restriction.isEmpty()) {
                functions.add(function);
                continue;
            }
            changed = true;
            functions.add(new FunctionSignature(function.name(), function.address(), function.returnType(),
                function.parameters(), function.locals(), function.variadic(), function.noReturn(),
                function.callingConvention(), function.signatureSource(), function.nonDefaultCallingConvention(),
                combine(function.debuggerCallRestriction(), restriction), function.effectiveCallingConvention()));
            diagnostic.accept("Debugger-injected calls disabled for " + function.name() + ": " + restriction);
        }
        for (var declaration : model.functionDeclarations()) {
            checkCancellation.run();
            String restriction = policy.restriction(declaration.returnType(), declaration.parameters(),
                declaration.variadic());
            if (restriction.isEmpty()) {
                declarations.add(declaration);
                continue;
            }
            changed = true;
            declarations.add(new FunctionDeclaration(declaration.key(), declaration.name(), declaration.returnType(),
                declaration.parameters(), declaration.variadic(), declaration.noReturn(), declaration.callingConvention(),
                declaration.signatureSource(), declaration.nonDefaultCallingConvention(),
                combine(declaration.debuggerCallRestriction(), restriction), declaration.effectiveCallingConvention()));
            diagnostic.accept("Debugger-injected calls disabled for " + declaration.name() + ": " + restriction);
        }
        var nodes = new ArrayList<TypeNode>();
        for (var node : model.types().nodes()) {
            checkCancellation.run();
            if (node instanceof TypeGraph.SubroutineType subroutine) {
                String restriction = policy.restriction(subroutine.returnType(), subroutine.parameters(),
                    subroutine.variadic());
                if (!restriction.isEmpty()) {
                    nodes.add(subroutine.restrictDebuggerCalls(restriction));
                    changed = true;
                    diagnostic.accept("Debugger-injected calls disabled for function type " +
                        subroutine.name() + ": " + restriction);
                    continue;
                }
            }
            nodes.add(node);
        }
        checkCancellation.run();
        return changed ? new ProgramTypeModel(nodes.equals(model.types().nodes()) ? model.types() : new TypeGraph(nodes), functions, model.globals(), model.variableStorage(),
            model.functionStatics(), declarations, model.lexicalScopes(), model.classScopes(), model.functionRelations()) : model;
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("debugger call classification cancelled");
    }

    private static String combine(String existing, String restriction) {
        if (existing.isEmpty() || existing.equals(restriction)) {
            return restriction;
        }
        return existing.endsWith("; " + restriction) ? existing : existing + "; " + restriction;
    }
}
