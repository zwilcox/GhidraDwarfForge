package ghidradwarfforge.targets;

import ghidra.app.util.demangler.DemangledException;
import ghidra.app.util.demangler.DemangledFunction;
import ghidra.app.util.demangler.microsoft.MicrosoftDemangler;
import ghidra.app.util.demangler.microsoft.MicrosoftDemanglerOptions;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.pe.PeExportNames;
import ghidradwarfforge.pe.PeImage;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** Decode only original Microsoft public names that point to an analyzed local function entry. */
final class GhidraMsvcMethods {
    private GhidraMsvcMethods() { }

    static Map<String, List<MsvcClassHierarchy.Method>> read(Program program, PeImage image, FileChannel original,
            TaskMonitor monitor, Consumer<String> diagnostic) throws CancelledException {
        List<PeExportNames.Entry> exports;
        try {
            exports = image.namedExports(original, monitor::isCancelled);
        } catch (IOException unsupported) {
            diagnostic.accept("Omitted Microsoft method export evidence (" + unsupported.getMessage() + ")");
            return Map.of();
        }
        var demangler = new MicrosoftDemangler();
        var options = new MicrosoftDemanglerOptions(true);
        var result = new HashMap<String, List<MsvcClassHierarchy.Method>>();
        for (var entry : exports) {
            monitor.checkCancelled();
            if (!entry.name().startsWith("?")) continue;
            long preferred = image.preferredImageBase() + entry.rva();
            var section = image.locate(preferred, 1);
            if (section.isEmpty() || !image.sections().get(section.get().sectionNumber() - 1).isExecutable()) continue;
            try {
                var address = program.getImageBase().addNoWrap(entry.rva());
                var function = program.getFunctionManager().getFunctionAt(address);
                if (function == null || function.isThunk()) continue;
                var symbol = demangler.demangle(demangler.createMangledContext(entry.name(), options, program, address));
                if (!(symbol instanceof DemangledFunction method) || method.isThunk() || method.getNamespace() == null) continue;
                var access = switch (String.valueOf(method.getVisibility())) {
                    case "public" -> MsvcClassHierarchy.Access.PUBLIC;
                    case "protected" -> MsvcClassHierarchy.Access.PROTECTED;
                    case "private" -> MsvcClassHierarchy.Access.PRIVATE;
                    default -> null;
                };
                if (access == null) continue;
                String owner = method.getNamespace().getNamespaceString();
                var value = new MsvcClassHierarchy.Method(method.getName(), entry.name(), preferred, access,
                    method.isStatic(), method.isVirtual(), method.isTrailingConst(), method.isTrailingVolatile());
                result.computeIfAbsent(owner, ignored -> new ArrayList<>()).add(value);
            } catch (DemangledException | AddressOverflowException unsupported) {
                diagnostic.accept("Omitted Microsoft method " + entry.name() + " (" + unsupported.getMessage() + ")");
            }
        }
        return result;
    }
}
