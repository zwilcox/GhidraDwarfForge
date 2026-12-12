// Persist declarations for the source-built PE, then verify them on reopening the analysis.
// @category DWARF.Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class PrepareMachineFixture extends GhidraScript {
    private static final SourceType ANALYST = SourceType.USER_DEFINED;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 || !List.of("curate", "observe").contains(args[0])) {
            throw new IllegalArgumentException("Expected curate or observe and original link-map inputs");
        }
        boolean save = args[0].equals("curate");
        var facts = JsonParser.parseString(Files.readString(Path.of(args[1]))).getAsJsonObject();
        var arch = facts.get("architecture").getAsString();
        String language = currentProgram.getLanguageID().getIdAsString();
        if (!(arch.equals("x86") && language.equals("x86:LE:32:default")) &&
                !(arch.equals("arm64") && language.equals("AARCH64:LE:64:v8A"))) {
            throw new IllegalStateException("Unexpected Ghidra language " + language);
        }
        if (!facts.get("imageSha256").getAsString().equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
            throw new IllegalStateException("Ghidra imported different executable bytes");
        }
        var rvas = facts.getAsJsonObject("linkerSymbols");
        var listing = currentProgram.getListing();
        var table = currentProgram.getSymbolTable();
        var manager = currentProgram.getDataTypeManager();
        var integer = new IntegerDataType(manager);
        var floating = new DoubleDataType(manager);
        var space = currentProgram.getGlobalNamespace();
        boolean x86 = arch.equals("x86");
        String aggregateName = x86 ? "Accumulator" : "FloatPair";
        var aggregate = manager.getDataType("/" + aggregateName);
        if (save) {
            var structure = new StructureDataType(CategoryPath.ROOT, aggregateName, 0, manager);
            structure.setPackingEnabled(true);
            if (x86) structure.add(integer, "base", null);
            else {
                var component = new FloatDataType(manager);
                structure.add(component, "low", null);
                structure.add(component, "high", null);
            }
            aggregate = manager.resolve(structure, DataTypeConflictHandler.REPLACE_HANDLER);
        }
        if (!(aggregate instanceof Structure structure) || structure.getLength() != (x86 ? 4 : 8) ||
                !Arrays.stream(structure.getDefinedComponents()).map(c -> c.getFieldName()).toList()
                    .equals(x86 ? List.of("base") : List.of("low", "high"))) {
            throw new IllegalStateException("Saved class or aggregate layout differs");
        }
        Map<String,String> names = new LinkedHashMap<>();
        names.put(x86 ? "_entry" : "entry", "entry");
        names.put(x86 ? "_cdecl_calc" : "cdecl_calc", "cdecl_calc");
        if (x86) {
            names.put("_stdcall_calc@8", "stdcall_calc");
            names.put("@fastcall_calc@12", "fastcall_calc");
            var methods = rvas.keySet().stream().filter(n -> n.startsWith("?bump@Accumulator@@")).toList();
            if (methods.size() != 1) throw new IllegalStateException("Expected one original member linkage name");
            names.put(methods.getFirst(), "bump");
        }
        else names.put("arm_arguments", "arm_arguments");
        for (var row : names.entrySet()) {
            monitor.checkCancelled();
            String name = row.getValue();
            var address = currentProgram.getImageBase().addNoWrap(rvas.get(row.getKey()).getAsLong());
            Function fn = getFunctionAt(address);
            if (fn == null && save && listing.getInstructionAt(address) != null) fn = createFunction(address, null);
            if (fn == null || !fn.getEntryPoint().equals(address)) throw new IllegalStateException("No function at " + address);
            String convention = switch (name) {
                case "stdcall_calc" -> "__stdcall";
                case "fastcall_calc" -> "__fastcall";
                case "bump" -> "__thiscall";
                default -> "__cdecl";
            };
            List<String> arguments = switch (name) {
                case "cdecl_calc", "stdcall_calc" -> List.of("first","second");
                case "fastcall_calc" -> List.of("first","second","third");
                case "bump" -> List.of("delta");
                case "arm_arguments" -> List.of("first","scale","weight","second","third","fourth","fifth",
                    "sixth","seventh","eighth","ninth");
                default -> List.of();
            };
            if (save) {
                if (name.equals("bump")) {
                    var ns = table.getNamespace(aggregateName,space);
                    if (ns == null) ns = table.createClass(space,aggregateName,ANALYST);
                    fn.setParentNamespace(ns);
                }
                fn.setName(name, ANALYST);
                var params = new ArrayList<Variable>();
                for (String arg : arguments) {
                    DataType type = arg.equals("scale") ? floating : arg.equals("weight") ? aggregate : integer;
                    params.add(new ParameterImpl(arg,type,currentProgram));
                }
                fn.updateFunction(convention,new ReturnParameterImpl(integer,currentProgram),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, ANALYST, params.toArray(Variable[]::new));
                if (!Arrays.stream(table.getSymbols(address)).anyMatch(s -> s.getName(true).equals(row.getKey()))) {
                    table.createLabel(address, row.getKey(), space, SourceType.IMPORTED);
                }
                table.addExternalEntryPoint(address);
            }
            if (!fn.getName().equals(name) || !fn.getCallingConventionName().equals(convention) ||
                    !fn.getReturnType().isEquivalent(integer) || !table.isExternalEntryPoint(address) ||
                    !Arrays.stream(table.getSymbols(address)).anyMatch(s -> s.getName(true).equals(row.getKey())) ||
                    !Arrays.stream(fn.getParameters()).filter(p -> !p.isAutoParameter())
                        .map(Variable::getName).toList().equals(arguments)) {
                throw new IllegalStateException("Incomplete saved name, public alias or signature at " + address);
            }
            if (name.equals("bump") && (!fn.getName(true).equals("Accumulator::bump") ||
                    Arrays.stream(fn.getParameters()).noneMatch(p -> p.isAutoParameter() &&
                        p.getAutoParameterType() == AutoParameterType.THIS && p.isRegisterVariable() &&
                        p.getRegister().getName().equals("ECX")))) {
                throw new IllegalStateException("Missing the saved ECX object parameter");
            }
        }
        println("Verified " + names.size() + " saved signatures and original public names on " + arch);
    }
}
