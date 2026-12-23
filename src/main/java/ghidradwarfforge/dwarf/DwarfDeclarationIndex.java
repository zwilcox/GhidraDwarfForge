package ghidradwarfforge.dwarf;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionLines;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.model.FunctionSymbol;

/** Source declaration lines and emitted signatures, keyed by function name and address. */
record DwarfDeclarationIndex(Map<FunctionKey, FunctionLines> sources,
        Map<FunctionKey, ProgramTypeModel.FunctionSignature> signatures,
        Map<FunctionLines, Integer> lines) {
    private static Map<FunctionKey, ProgramTypeModel.FunctionSignature>
            functionSignatures(ProgramTypeModel model, BooleanSupplier cancelled) {
        if (model == null) {
            return Map.of();
        }
        Map<FunctionKey, ProgramTypeModel.FunctionSignature> result = new HashMap<>();
        for (ProgramTypeModel.FunctionSignature function : model.functions()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            FunctionKey key = new FunctionKey(function.name(), function.address());
            if (result.put(key, function) != null) {
                throw new IllegalArgumentException("duplicate function signature " + key);
            }
        }
        return result;
    }

    static DwarfDeclarationIndex build(List<FunctionSymbol> functions, ProgramTypeModel model,
            SyntheticSourceFile source, BooleanSupplier cancelled) {
        var signatures = functionSignatures(model, cancelled);
        var sources = sourceFunctions(source, cancelled);
        var emitted = new HashMap<FunctionKey, ProgramTypeModel.FunctionSignature>();
        for (var function : functions) {
            DwarfUnitProducer.checkCancelled(cancelled);
            var key = FunctionKey.of(function);
            var signature = signatures.get(key);
            var text = sources.get(key);
            if (signature != null && (text == null || text.failureDiagnostic() == null)) {
                emitted.put(key, signature);
            }
        }
        return new DwarfDeclarationIndex(Collections.unmodifiableMap(sources), Collections.unmodifiableMap(emitted),
            Collections.unmodifiableMap(declarationLines(source, cancelled)));
    }

    record FunctionKey(String name, long address) {
        static FunctionKey of(FunctionSymbol function) {
            return new FunctionKey(function.name(), function.address());
        }
    }

    private static Map<FunctionKey, FunctionLines> sourceFunctions(
            SyntheticSourceFile source, BooleanSupplier cancelled) {
        if (source == null) {
            return Map.of();
        }
        Map<FunctionKey, FunctionLines> result = new HashMap<>();
        for (FunctionLines function : source.functions()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            FunctionKey key = new FunctionKey(function.name(), function.address());
            if (result.put(key, function) != null) {
                throw new IllegalArgumentException("duplicate source function " + key);
            }
        }
        return result;
    }

    static Map<FunctionLines, Integer> declarationLines(SyntheticSourceFile source,
            BooleanSupplier cancelled) {
        if (source == null) return Map.of();
        var entryLines = new HashMap<Long, java.util.NavigableSet<Integer>>();
        for (var function : source.functions()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            if (function.decompiled()) entryLines.computeIfAbsent(function.address(), key -> new java.util.TreeSet<>());
        }
        for (var row : source.mappedLines()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            for (long address : row.addresses()) {
                var lines = entryLines.get(address);
                if (lines != null) lines.add(row.line());
            }
        }
        var declarations = new HashMap<FunctionLines, Integer>();
        for (var function : source.functions()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            if (!function.decompiled()) continue;
            if (function.declarationLine() != 0) {
                declarations.put(function, function.declarationLine());
                continue;
            }
            Integer line = entryLines.get(function.address()).ceiling(function.startLine());
            declarations.put(function, line != null && line <= function.endLine() ? line : function.startLine());
        }
        return declarations;
    }
}
