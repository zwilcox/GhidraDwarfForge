package ghidradwarfforge.elf;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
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

/** Restrict floating debugger calls whose original MIPS ABI has no verified transfer profile. */
public final class MipsFloatingCallPolicy {
    private MipsFloatingCallPolicy() {
    }

    public static ProgramTypeModel apply(ElfImage image, ProgramTypeModel model,
            BooleanSupplier cancelled, Consumer<String> diagnostic) throws IOException {
        checkCancelled(cancelled);
        if (image.machine() != 8 || model == null) {
            return model;
        }
        var abi = MipsAbiFlags.observe(image, cancelled);
        var types = model.types().byKey();
        return DebuggerCallRestrictions.apply(model,
            (result, parameters, variadic) -> restriction(types, result, parameters, variadic, abi, cancelled),
            () -> checkCancelled(cancelled), diagnostic);
    }

    private static String restriction(Map<String, TypeNode> types, TypeRef result, List<Parameter> parameters,
            boolean variadic, MipsAbiFlags.Observation abi, BooleanSupplier cancelled) {
        var selected = new ArrayList<TypeRef>();
        selected.add(result);
        for (var parameter : parameters) {
            checkCancelled(cancelled);
            selected.add(parameter.type());
        }
        boolean floating = false;
        for (var reference : selected) {
            var visited = new HashSet<String>();
            TypeNode node = types.get(reference.key());
            while (node instanceof TypeGraph.TypedefType || node instanceof TypeGraph.QualifiedType) {
                checkCancelled(cancelled);
                if (!visited.add(node.key()) || visited.size() > 64) {
                    return "MIPS signature type aliases cannot be classified within the bounded ABI policy";
                }
                node = types.get(node instanceof TypeGraph.TypedefType alias ? alias.target().key() :
                    ((TypeGraph.QualifiedType) node).target().key());
            }
            if (node instanceof TypeGraph.BaseType base && base.encoding() == TypeGraph.BaseEncoding.FLOAT) {
                floating = true;
                if (base.byteSize() != 4 && base.byteSize() != 8) {
                    return "MIPS floating debugger calls have no validated " + base.byteSize() + "-byte transfer";
                }
            }
        }
        if ((floating || variadic) && !abi.fp32PairContract()) {
            return "MIPS floating or variadic debugger calls require the verified explicit O32 FP32 ABI profile; " +
                "FPXX and other profiles do not establish correct GDB floating argument/return transfer (" +
                abi.detail() + ")";
        }
        return "";
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("MIPS floating call classification cancelled");
        }
    }
}
