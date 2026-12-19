// Exercise a real native failure after saving a defensible ABI parameter.
// @category DWARF.Tests
import java.nio.file.Path;
import java.util.List;
import java.util.ArrayList;

import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.GhidraCompilerCallPolicy;
import ghidradwarfforge.GhidraFunctionSymbols;
import ghidradwarfforge.GhidraImageBase;
import ghidradwarfforge.GhidraSyntheticSource;
import ghidradwarfforge.GhidraTypeGraph;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.elf.DwarfTarget;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter;
import ghidradwarfforge.output.CompanionArtifactPublisher;

public class AbiDecompilerFailureExport extends GhidraScript {
    @Override
    protected void run() throws Exception {
        if (getScriptArgs().length < 2 || getScriptArgs().length > 3) {
            throw new IllegalArgumentException("output failed-function [saved-parameter]");
        }
        String failureSelection = getScriptArgs()[1];
        boolean symbolOnlyReference = getScriptArgs().length == 3 && getScriptArgs()[2].equals("--symbol-only");
        String parameterName = getScriptArgs().length == 3 && !symbolOnlyReference ? getScriptArgs()[2] : "value";
        Path input = Path.of(currentProgram.getExecutablePath());
        Path output = Path.of(getScriptArgs()[0]);
        var elf = ElfImage.read(input);
        var target = DwarfTarget.fromElf(elf);
        long delta = AddressNormalizer.rebaseDelta(currentProgram.getImageBase().getOffset(),
            GhidraImageBase.originalImageBase(currentProgram));
        String failedName;
        if (failureSelection.startsWith("@")) {
            var selected = currentProgram.getFunctionManager().getFunctionAt(toAddr(
                Math.addExact(Long.decode(failureSelection.substring(1)), delta)));
            if (selected == null) throw new AssertionError("no analyzed failure-reference function at " + failureSelection);
            failedName = selected.getName();
        }
        else {
            failedName = failureSelection;
        }
        println("abi-decompiler-selected-failure=" + failedName);
        var functions = GhidraFunctionSymbols.extractDetailed(currentProgram, monitor, this::println, delta).functions();
        var failures = new ArrayList<String>();
        var decompilation = GhidraSyntheticSource.decompileDetailed(currentProgram, functions, delta, monitor,
            (decompiler, function, timeout, taskMonitor) -> {
                if (!function.getName().equals(failedName)) return decompiler.decompileFunction(function, timeout, taskMonitor);
                var limited = new DecompileOptions();
                limited.setMaxInstructions(1);
                if (!decompiler.setOptions(limited)) throw new AssertionError("cannot set instruction limit");
                try {
                    var result = decompiler.decompileFunction(function, timeout, taskMonitor);
                    if (result == null || result.decompileCompleted() || result.getErrorMessage().isBlank()) {
                        throw new AssertionError("expected actual decompiler rejection");
                    }
                    failures.add(result.getErrorMessage());
                    return result;
                }
                finally {
                    if (!decompiler.setOptions(new DecompileOptions())) throw new AssertionError("cannot restore decompiler options");
                }
            }, ghidradwarfforge.targets.TargetParameterAllocation.forProgram(
                currentProgram, elf, monitor, this::println), this::println);
        var source = decompilation.source();
        var failed = source.functions().stream().filter(f -> f.name().equals(failedName)).findFirst().orElseThrow();
        if (failures.size() != 1 || failed.decompiled() || source.functions().stream().filter(f -> !f.decompiled()).count() != 1 ||
                source.functions().stream().noneMatch(f -> f.address() > failed.address() && f.decompiled())) {
            throw new AssertionError("decompiler failure was not isolated");
        }
        var registers = ElfRegisterProfile.forElf(target.name(), elf, monitor::isCancelled);
        var allocation = ghidradwarfforge.targets.TargetParameterAllocation.forProgram(currentProgram, elf, monitor, this::println);
        var extractionOptions = new GhidraTypeGraph.ExtractionOptions(registers, delta, allocation, null, null);
        var extracted = GhidraTypeGraph.extractFromDecompilation(currentProgram, functions,
            decompilation, extractionOptions, monitor, this::println);
        var model = GhidraCompilerCallPolicy.apply(currentProgram, target, elf, extracted, monitor, this::println);
        if (!symbolOnlyReference && model.variableStorage().variables().stream().noneMatch(variable ->
                variable.functionName().equals(failedName) && variable.name().equals(parameterName) &&
                variable.hasDefensibleLocation())) {
            throw new AssertionError("saved parameter disappeared before failure filtering");
        }
        var modeCues = ghidradwarfforge.GhidraArm32FunctionModes.extract(currentProgram,
            functions, target, delta, monitor, this::println);
        var sectionModes = ghidradwarfforge.GhidraArm32SectionModes.extract(currentProgram,
            elf, functions, target, delta, monitor, this::println);
        Path sourceOutput = Path.of(output + ".c");
        CompanionArtifactPublisher.stageAndPublish(input, List.of(output, sourceOutput), stages -> {
            new MinimalDwarfSidecarExporter().export(input, stages.get(0),
                MinimalDwarfSidecarExporter.FunctionSymbol.of(functions), source, model, sourceOutput.getFileName().toString(), monitor::isCancelled,
                modeCues, java.util.List.of(), java.util.List.of(), sectionModes, this::println);
            source.writeAtomically(stages.get(1));
        }, monitor::checkCancelled);
        failures.forEach(message -> println("native-decompiler-failure=" + message));
        println("abi-decompiler-failure=PASS");
    }
}
