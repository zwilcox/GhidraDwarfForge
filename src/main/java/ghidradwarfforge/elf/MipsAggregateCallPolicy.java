package ghidradwarfforge.elf;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import ghidradwarfforge.types.DebuggerCallRestrictions;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.Parameter;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;

/** Classify MIPS aggregate-return calls independently of floating scalar transfer. */
public final class MipsAggregateCallPolicy {
    private MipsAggregateCallPolicy() {
    }

    public static ProgramTypeModel apply(ElfImage image, ProgramTypeModel model,
            BooleanSupplier cancelled, Consumer<String> diagnostic) throws IOException {
        return apply(image, model, cancelled, diagnostic, false);
    }

    /** Classify both O32 transfers against one ABI observation and append one stable restriction. */
    static ProgramTypeModel applyWithFloating(ElfImage image, ProgramTypeModel model,
            BooleanSupplier cancelled, Consumer<String> diagnostic) throws IOException {
        return apply(image, model, cancelled, diagnostic, true);
    }

    private static ProgramTypeModel apply(ElfImage image, ProgramTypeModel model,
            BooleanSupplier cancelled, Consumer<String> diagnostic, boolean includeFloating) throws IOException {
        checkCancelled(cancelled);
        if (image.machine() != 8 || model == null) {
            return model;
        }
        var abi = MipsAbiFlags.observe(image, cancelled);
        boolean integerProfile = integerProfile(image, abi);
        var types = model.types().byKey();
        return DebuggerCallRestrictions.apply(model, (result, parameters, variadic) -> {
            String floating = includeFloating ? MipsFloatingCallPolicy.restriction(
                types, result, parameters, variadic, abi, cancelled) : "";
            String aggregate = restriction(types, result, parameters, variadic, integerProfile, cancelled);
            if (floating.isEmpty()) return aggregate;
            if (aggregate.isEmpty()) return floating;
            return floating + "; " + aggregate;
        }, () -> checkCancelled(cancelled), diagnostic);
    }

    private static boolean integerProfile(ElfImage image, MipsAbiFlags.Observation observation) {
        if (image.is64Bit() || (image.type() != 2 && image.type() != 3) ||
                (image.flags() & ~7L) != 0x70001000L ||
                observation.status() != MipsAbiFlags.Status.AVAILABLE) {
            return false;
        }
        var fields = observation.fields().orElseThrow();
        return fields.version() == 0 && fields.isaLevel() == 32 && fields.isaRevision() == 2 &&
            fields.gprSize() == 1 && fields.cpr1Size() == 1 && fields.cpr2Size() == 0 &&
            (fields.fpAbi() == 1 || fields.fpAbi() == 5) && fields.isaExtension() == 0 &&
            fields.ases() == 0 && (fields.flags1() & ~1L) == 0 && fields.flags2() == 0;
    }

    private static String restriction(Map<String, TypeNode> types, TypeRef result, List<Parameter> parameters,
            boolean variadic, boolean integerProfile, BooleanSupplier cancelled) {
        TypeNode returned = CallTypeAliases.resolve(types, result, () -> checkCancelled(cancelled));
        if (returned == null) {
            return "MIPS aggregate-return type aliases cannot be classified within the bounded ABI policy";
        }
        if (!(returned instanceof TypeGraph.AggregateType)) {
            return "";
        }
        if (!integerProfile) {
            return "MIPS aggregate-return debugger calls require the verified O32 MIPS32r2 integer-transfer profile";
        }
        if (variadic) {
            return "MIPS aggregate-return variadic calls have no validated argument transfer";
        }
        for (var parameter : parameters) {
            checkCancelled(cancelled);
            if (parameter.returnStorage()) {
                continue;
            }
            TypeNode node = CallTypeAliases.resolve(types, parameter.type(), () -> checkCancelled(cancelled));
            boolean word = node != null && node.byteSize() > 0 && node.byteSize() <= 4;
            boolean integer = node instanceof TypeGraph.BaseType base &&
                (base.encoding() == TypeGraph.BaseEncoding.SIGNED ||
                    base.encoding() == TypeGraph.BaseEncoding.UNSIGNED ||
                    base.encoding() == TypeGraph.BaseEncoding.SIGNED_CHAR ||
                    base.encoding() == TypeGraph.BaseEncoding.UNSIGNED_CHAR ||
                    base.encoding() == TypeGraph.BaseEncoding.BOOLEAN);
            boolean pointer = node instanceof TypeGraph.IndirectionType indirect &&
                indirect.kind() == TypeGraph.IndirectionKind.POINTER && indirect.byteSize() == 4;
            if (!word || !(integer || pointer || node instanceof TypeGraph.EnumType)) {
                return "MIPS aggregate-return debugger calls require classified word-sized integer/pointer arguments; " +
                    "wide and other arguments have no validated hidden-return transfer";
            }
        }
        return "";
    }


    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("MIPS aggregate call classification cancelled");
        }
    }
}
