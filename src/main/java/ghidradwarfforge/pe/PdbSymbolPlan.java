package ghidradwarfforge.pe;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.List;
import java.util.OptionalLong;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.export.ExportInventory.Omission;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest.PublicName;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.output.SourceBundle;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbSection;
import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.pe.PdbBackend.ModuleLanguageBasis;
import ghidradwarfforge.pdbmodel.PdbTypeMapper;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.types.ProgramTypeModel.FunctionSignature;
import ghidradwarfforge.types.ProgramTypeModel.GlobalVariable;
import ghidradwarfforge.types.ProgramTypeModel.FunctionStaticVariable;

/** Lowers recovered symbols, checked code extents and source evidence into one synthetic PDB compiland. */
record PdbSymbolPlan(PdbContent content, ExportInventory inventory, PdbLocationInventory locations,
        ModuleLanguageBasis languageBasis) {
    private static final Comparator<Long> UNSIGNED = Long::compareUnsigned;

    // With the length, kind, fixed fields and terminating NUL, S_[GL]PROC32 needs
    // 40 bytes besides the UTF-8 name. S_[GL]DATA32 and S_PUB32 each need 15.
    private static final int MAX_PROCEDURE_NAME_BYTES = 0xff00 - 40;
    static final int MAX_DATA_OR_PUBLIC_NAME_BYTES = 0xff00 - 15;

    static PdbSymbolPlan build(PeWriterContext context, ExportModel model, ExportControl control) {
        control.checkCancelled();
        var partitions = context.partitions();
        if (partitions != null && model.program().syntheticSource() != null) {
            partitions.requireSource(model.program().syntheticSource());
        }
        var files = new ArrayList<PdbContent.SourceFile>();
        for (int index = 0; index < context.sources().size(); index++) {
            control.checkCancelled();
            var file = context.sources().get(index);
            byte[] checksum = file.sha256();
            if (partitions != null) {
                var part = SourceBundle.Part.fromPartition(partitions.parts().get(index));
                String leaf = part.fileName();
                if (!leaf.equals(file.recordedName()) || !leaf.equals(file.logicalName()) ||
                        !Arrays.equals(HexFormat.of().parseHex(part.sha256()), checksum)) {
                    throw new IllegalArgumentException("PDB source file does not match source partition " + part.file());
                }
            }
            files.add(new PdbContent.SourceFile(file.recordedName(), PdbContent.ChecksumKind.SHA256, checksum));
        }
        var omissions = new ArrayList<Omission>();
        var sections = new ArrayList<PdbSection>();
        for (var original : context.sections()) {
            control.checkCancelled();
            sections.add(new PdbSection(original.headerBytes(), original.rva(), original.virtualExtent()));
        }
        var types = model.program().typeModel();
        var locationCounts = new PdbLocationInventory.Builder();
        var lowering = new PdbStorageLowering(context.machine(), model.target().addressBytes() * 8,
            "pe-" + model.target().name(), model.languageId());
        var declarations = types == null ? null : new PdbVariableDeclarations(types, lowering, locationCounts, omissions, control);
        var canonicalOwners = new HashMap<Long, FunctionSignature>();
        var statics = new HashMap<FunctionSignature, List<FunctionStaticVariable>>();
        var lexicalScopes = new HashMap<Long, LexicalScopeModel>();
        if (types != null) {
            for (var scope : types.lexicalScopes()) lexicalScopes.put(scope.functionAddress(), scope);
            for (var function : types.functions()) {
                control.checkCancelled();
                canonicalOwners.putIfAbsent(function.address(), function);
            }
            for (var object : types.functionStatics()) {
                control.checkCancelled();
                statics.computeIfAbsent(canonicalOwners.get(object.ownerAddress()), unused -> new ArrayList<>()).add(object);
                if (!mapped(context, object.address(), object.size(), false)) {
                    omissions.add(new Omission(object.name(), OptionalLong.of(object.ownerAddress()), "function static",
                        "UNMAPPED_STATIC", "The object does not fit one original PE section"));
                }
            }
        }
        var mapping = types == null ? new PdbTypeMapper.Mapping(PdbTypes.NONE, Map.of()) :
            PdbTypeMapper.map(types, PeTarget.forMachine(context.machine()).distinguishesNamedConventions(),
                model.compilerDefaultConvention(), context.classLayouts());
        record FunctionKey(long address, String lexicalName) { }
        var signatures = new HashMap<FunctionKey, FunctionSignature>();
        var emittedSignatures = new HashSet<FunctionSignature>();
        if (types != null) {
            for (var function : types.functions()) {
                control.checkCancelled();
                var key = new FunctionKey(function.address(), function.name());
                var previous = signatures.putIfAbsent(key, function);
                if (previous != null && !previous.equals(function)) {
                    throw new IllegalArgumentException("Conflicting signatures for " + function.name());
                }
            }
        }
        var procedures = new ArrayList<PdbContent.Procedure>();
        var owners = new HashMap<FunctionSymbol, PdbContent.Procedure>();
        var globals = new ArrayList<PdbContent.Data>();
        var publics = new ArrayList<PdbContent.Public>();
        var publicCode = new HashSet<Long>();
        var publicData = new HashSet<Long>();
        var allPublicNames = new ArrayList<>(model.program().publicNames());
        for (var layout : context.classLayouts()) {
            for (var method : layout.methods()) {
                control.checkCancelled();
                allPublicNames.add(new PublicName(method.decoratedName(), method.address(), true));
            }
        }
        var publicNames = allPublicNames.stream().distinct()
            .sorted(Comparator.comparing(PublicName::address, UNSIGNED).thenComparing(PublicName::name)
                .thenComparing(PublicName::function)).toList();
        for (var name : publicNames) {
            control.checkCancelled();
            if (!mapped(context, name.address(), 1, name.function())) {
                omissions.add(new Omission(name.name(), OptionalLong.of(name.address()), "public name",
                    "UNMAPPED_PUBLIC_ADDRESS", "The public address is outside the applicable original PE sections"));
                continue;
            }
            (name.function() ? publicCode : publicData).add(name.address());
            if (fitsName(name.name(), name.address(), "public name", MAX_DATA_OR_PUBLIC_NAME_BYTES, omissions)) {
                publics.add(new PdbContent.Public(name.name(), name.address(), name.function()));
            }
        }
        var functionOrder = Comparator.comparing(FunctionSymbol::address, UNSIGNED)
            .thenComparing(FunctionSymbol::qualifiedDisplayName);
        for (var symbol : model.program().functions().stream().sorted(functionOrder).toList()) {
            control.checkCancelled();
            String name = symbol.qualifiedDisplayName();
            if (!fitsName(name, symbol.address(), "procedure", MAX_PROCEDURE_NAME_BYTES, omissions)) continue;
            long size = 0;
            var separated = new ArrayList<PdbContent.Range>();
            for (var range : symbol.ranges()) {
                control.checkCancelled();
                long separateLength = range.size();
                if (range.contains(symbol.address())) {
                    separateLength = symbol.address() - range.address();
                    size = range.size() - separateLength;
                }
                if (separateLength == 0) continue;
                if (mapped(context, range.address(), separateLength, true)) {
                    separated.add(new PdbContent.Range(range.address(), range.address() + separateLength));
                }
                else omissions.add(rangeOmission(name, symbol.address(), range.address(), separateLength));
            }
            if (!mapped(context, symbol.address(), size, true)) {
                omissions.add(new Omission(name, OptionalLong.of(symbol.address()), "procedure",
                    "UNMAPPED_PROCEDURE", "The entry range does not fit one executable PE section and CodeView length"));
                continue;
            }
            var signature = signatures.get(new FunctionKey(symbol.address(), symbol.name()));
            var scope = PdbContent.Scope.EMPTY;
            PdbContent.Frame frame = null;
            String type = null;
            if (signature != null) {
                type = mapping.functionType(signature);
                var visible = new ArrayList<PdbContent.Range>();
                visible.add(new PdbContent.Range(symbol.address(), symbol.address() + size));
                visible.addAll(separated);
                var lexical = canonicalOwners.get(signature.address()).equals(signature) ? lexicalScopes.get(signature.address()) : null;
                List<PdbLocalPlan.AnchorRange> anchors = List.of();
                var evidence = context.procedureFrames().get(symbol.address());
                if (evidence != null && evidence.size() == size && separated.isEmpty()) {
                    frame = evidence.frame();
                    var verified = new ArrayList<PdbLocalPlan.AnchorRange>();
                    for (var interval : evidence.intervals()) {
                        control.checkCancelled();
                        verified.add(new PdbLocalPlan.AnchorRange(interval.range(),
                            new PdbStorageLowering.StackAnchor(interval.register(), interval.depth(), interval.role())));
                    }
                    anchors = verified;
                }
                scope = new PdbProcedureScopes(signature, lexical, statics.getOrDefault(signature, List.of()),
                    declarations, types.types(), context, control, anchors, frame).scope("", visible);
                emittedSignatures.add(signature);
            }
            var procedure = new PdbContent.Procedure(name, publicCode.contains(symbol.address()),
                symbol.address(), size, type, separated, frame, scope);
            procedures.add(procedure);
            owners.put(symbol, procedure);
        }
        if (types != null) {
            var globalOrder = Comparator.comparing(GlobalVariable::address, UNSIGNED).thenComparing(GlobalScopeNames::qualifiedName);
            for (var global : types.globals().stream().sorted(globalOrder).toList()) {
                control.checkCancelled();
                String name = GlobalScopeNames.qualifiedName(global);
                if (global.declaration()) {
                    omissions.add(new Omission(name, OptionalLong.empty(), "global", "DECLARATION_ONLY",
                        "The declaration has no in-image address"));
                }
                else if (!mapped(context, global.address(), global.size(), false)) {
                    omissions.add(new Omission(name, OptionalLong.of(global.address()), "global", "UNMAPPED_GLOBAL",
                        "The recovered object does not fit one original PE section"));
                }
                else if (fitsName(name, global.address(), "global", MAX_DATA_OR_PUBLIC_NAME_BYTES, omissions)) {
                    globals.add(new PdbContent.Data(name, publicData.contains(global.address()), global.address(), global.type().key()));
                }
            }
            for (var function : types.functions()) {
                control.checkCancelled();
                var address = OptionalLong.of(function.address());
                for (int index = 0; index < function.parameters().size(); index++) {
                    control.checkCancelled();
                    var parameter = function.parameters().get(index);
                    String identity = ExportInventory.parameterIdentity(index, parameter.name());
                    if (!emittedSignatures.contains(function)) {
                        omissions.add(new Omission(identity, address, "parameter", "NO_PROCEDURE_RECORD",
                            "The parameter's owning function has no emitted procedure record"));
                    }
                    else if (parameter.returnStorage()) {
                        omissions.add(new Omission(identity, address, "parameter", "HIDDEN_RETURN_STORAGE",
                            "The compiler uses this hidden carrier to return the source-level result"));
                    }
                }
                for (var local : function.locals()) {
                    control.checkCancelled();
                    if (!emittedSignatures.contains(function)) {
                        omissions.add(noNamedVariable(local.name(), address, "local"));
                    }
                }
            }
            for (var object : types.functionStatics()) {
                control.checkCancelled();
                if (!emittedSignatures.contains(canonicalOwners.get(object.ownerAddress()))) {
                    omissions.add(noNamedVariable(object.name(), OptionalLong.of(object.ownerAddress()), "function static"));
                }
            }
            declarations.reportUncoveredEvidence();
            declarations.reportFixedScopes(types, model.program().functions(), canonicalOwners);
        }
        control.checkCancelled();
        var identity = context.identity();
        var languageBasis = ModuleLanguageBasis.SYNTHETIC_C;
        if (model.moduleLanguage() == ExportModel.Language.CXX) languageBasis = ModuleLanguageBasis.MODEL_CXX;
        else if (!context.classLayouts().isEmpty()) languageBasis = ModuleLanguageBasis.MSVC_CLASS_LAYOUT;
        var lines = new ArrayList<PdbContent.Line>();
        for (var row : model.program().instructionLines()) {
            control.checkCancelled();
            var owner = owners.get(row.owner());
            if (owner == null || !(UnsignedAddress.contains(owner.address(), owner.length(), row.address(), row.byteLength()) ||
                    owner.separated().stream().anyMatch(range -> UnsignedAddress.contains(range.start(),
                        range.end() - range.start(), row.address(), row.byteLength())))) continue;
            int file = 0;
            int number = row.logicalLine();
            if (partitions != null) {
                var position = partitions.locate(number);
                file = position.file() - 1;
                number = position.line();
            }
            else if (files.size() != 1) {
                throw new IllegalArgumentException("Single-file instruction rows need one source file");
            }
            if (number > PdbContent.Line.LAST_LINE) {
                omissions.add(new Omission(owner.name(), OptionalLong.of(row.address()), "source line",
                    "UNREPRESENTABLE_LINE", "The file-local line exceeds the CodeView limit"));
                continue;
            }
            lines.add(new PdbContent.Line(files.get(file).name(), number, row.address(), row.address() + row.byteLength()));
        }
        var module = new PdbContent.Module(context.moduleName(), context.objectName(), languageBasis.language(),
            procedures, globals, files, lines);
        var procedureSizes = new HashMap<Long, Long>();
        for (var procedure : procedures) procedureSizes.put(procedure.address(), procedure.length());
        var frames = new ArrayList<PdbContent.FrameData>();
        int registerBits = model.target().addressBytes() * Byte.SIZE;
        for (var frame : model.frames()) {
            control.checkCancelled();
            if (!Long.valueOf(frame.size()).equals(procedureSizes.get(frame.address()))) continue;
            var rows = new ArrayList<PdbContent.FrameRow>();
            var stack = new PdbContent.Register(frame.stackRegister(), 0, registerBits);
            for (var row : frame.rows()) {
                control.checkCancelled();
                var saved = row.saved().stream().map(reg -> new PdbContent.SavedRegister(
                    new PdbContent.Register(reg.register(), 0, registerBits), reg.callerOffset())).toList();
                rows.add(new PdbContent.FrameRow(row.address(), row.cleanupBoundary() ? null : stack,
                    row.cleanupBoundary() ? 0 : row.callerOffset(), saved, row.localBytes(), null));
            }
            frames.add(new PdbContent.FrameData(frame.address(), frame.size(), frame.stackParameterBytes(),
                frame.prologueEnd(), rows));
        }
        var content = new PdbContent(new PdbIdentity(identity.guidWireBytes(), identity.age(), identity.signature()),
            context.machine(), context.preferredImageBase(), sections, List.of(module), publics, mapping.types(), frames);
        var counts = new PdbProcedureScopes.Counts();
        for (var procedure : procedures) counts.add(procedure.scope(), control);
        return new PdbSymbolPlan(content, new ExportInventory(procedures.size(), globals.size(),
            counts.parameters, counts.locals, counts.statics, omissions), locationCounts.finish(), languageBasis);
    }

    static boolean fitsName(String name, long address, String field, int maxBytes, List<Omission> omissions) {
        int bytes = name.getBytes(StandardCharsets.UTF_8).length;
        if (bytes <= maxBytes) return true;
        omissions.add(new Omission(name, OptionalLong.of(address), field, "CODEVIEW_NAME_TOO_LONG",
            "The %d-byte UTF-8 name exceeds the %d bytes available in the CodeView record".formatted(bytes, maxBytes)));
        return false;
    }

    private static boolean mapped(PeWriterContext context, long address, long length, boolean executable) {
        var result = PeImage.locate(context.sections(), context.preferredImageBase(), address, length);
        return result.isPresent() && (!executable || context.sections().get(result.get().sectionNumber() - 1).isExecutable());
    }

    private static Omission rangeOmission(String name, long entry, long address, long size) {
        return new Omission(name, OptionalLong.of(entry), "body range", "UNMAPPED_CODE_RANGE",
            "No executable PE section contains %d bytes at 0x%s".formatted(size, Long.toUnsignedString(address, 16)));
    }

    private static Omission noNamedVariable(String name, OptionalLong address, String field) {
        return new Omission(name, address, field, "NO_NAMED_VARIABLE_RECORD", "The PDB has no named local symbol or variable location for this field");
    }
}
