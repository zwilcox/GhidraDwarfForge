package ghidradwarfforge.pe;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HashMap;
import java.util.Map;
import java.util.List;
import java.util.OptionalLong;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.export.ExportInventory.Omission;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest.PublicName;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbSection;
import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.pdbmodel.PdbTypeMapper;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.types.ProgramTypeModel.FunctionSignature;
import ghidradwarfforge.types.ProgramTypeModel.GlobalVariable;

/** Lowers recovered names and checked preferred-image ranges into one synthetic PDB compiland. */
record PdbSymbolPlan(PdbContent content, ExportInventory inventory) {
    private static final Comparator<Long> UNSIGNED = Long::compareUnsigned;

    // With the length, kind, fixed fields and terminating NUL, S_[GL]PROC32 needs
    // 40 bytes besides the UTF-8 name. S_[GL]DATA32 and S_PUB32 each need 15.
    private static final int MAX_PROCEDURE_NAME_BYTES = 0xff00 - 40;
    private static final int MAX_DATA_OR_PUBLIC_NAME_BYTES = 0xff00 - 15;

    static PdbSymbolPlan build(PeWriterContext context, ExportModel model, ExportControl control) {
        var omissions = new ArrayList<Omission>();
        var sections = new ArrayList<PdbSection>();
        for (var original : context.sections()) {
            control.checkCancelled();
            sections.add(new PdbSection(original.headerBytes(), original.rva(), original.virtualExtent()));
        }
        var types = model.program().typeModel();
        var mapping = types == null ? new PdbTypeMapper.Mapping(PdbTypes.NONE, Map.of()) : PdbTypeMapper.map(types);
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
        var globals = new ArrayList<PdbContent.Data>();
        var publics = new ArrayList<PdbContent.Public>();
        var publicCode = new HashSet<Long>();
        var publicData = new HashSet<Long>();
        var publicNames = model.program().publicNames().stream().distinct()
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
            for (var range : symbol.ranges()) {
                control.checkCancelled();
                if (!range.contains(symbol.address())) {
                    omissions.add(rangeOmission(name, symbol.address(), range.address(), range.size()));
                    continue;
                }
                long prefix = symbol.address() - range.address();
                if (prefix != 0) omissions.add(rangeOmission(name, symbol.address(), range.address(), prefix));
                long size = range.size() - prefix;
                if (!mapped(context, symbol.address(), size, true) || size > 0xffff_ffffL) {
                    omissions.add(new Omission(name, OptionalLong.of(symbol.address()), "procedure",
                        "UNMAPPED_PROCEDURE", "The entry range does not fit one executable PE section and CodeView length"));
                    continue;
                }
                var signature = signatures.get(new FunctionKey(symbol.address(), symbol.name()));
                var scope = PdbContent.Scope.EMPTY;
                String type = null;
                if (signature != null) {
                    type = mapping.functionType(signature);
                    scope = formalScope(signature, control);
                    emittedSignatures.add(signature);
                }
                procedures.add(new PdbContent.Procedure(name, publicCode.contains(symbol.address()),
                    symbol.address(), size, type, scope));
            }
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
                    else {
                        omissions.add(new Omission(identity, address, "parameter location", "NO_LOCATION_RECORD",
                            "The parameter declaration was emitted without a value location"));
                    }
                }
                for (var local : function.locals()) {
                    control.checkCancelled();
                    omissions.add(noNamedVariable(local.name(), address, "local"));
                }
            }
            for (var local : types.functionStatics()) {
                control.checkCancelled();
                omissions.add(noNamedVariable(local.name(), OptionalLong.of(local.ownerAddress()), "function static"));
            }
        }
        control.checkCancelled();
        var identity = context.identity();
        var language = model.moduleLanguage() == ExportModel.Language.CXX ? PdbContent.Language.CXX : PdbContent.Language.C;
        var module = new PdbContent.Module(context.moduleName(), context.objectName(), language, procedures, globals);
        var content = new PdbContent(new PdbIdentity(identity.guidWireBytes(), identity.age(), identity.signature()),
            context.machine(), context.preferredImageBase(), sections, List.of(module), publics, mapping.types());
        int parameterCount = procedures.stream().mapToInt(procedure -> procedure.scope().locals().size()).sum();
        return new PdbSymbolPlan(content, new ExportInventory(procedures.size(), globals.size(), parameterCount, 0, 0, omissions));
    }

    private static PdbContent.Scope formalScope(FunctionSignature signature, ExportControl control) {
        var declared = new ArrayList<PdbContent.Local>();
        for (var parameter : signature.parameters()) {
            control.checkCancelled();
            if (!parameter.returnStorage()) {
                declared.add(new PdbContent.Local(parameter.name(), parameter.type().key(), true));
            }
        }
        return new PdbContent.Scope(declared);
    }

    private static boolean fitsName(String name, long address, String field, int maxBytes, List<Omission> omissions) {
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
        return new Omission(name, OptionalLong.of(entry), "body range", "SEPARATE_CODE_RANGE",
            "Single CodeView procedure cannot include %d bytes at 0x%s".formatted(size, Long.toUnsignedString(address, 16)));
    }

    private static Omission noNamedVariable(String name, OptionalLong address, String field) {
        return new Omission(name, address, field, "NO_NAMED_VARIABLE_RECORD", "The PDB has no named local symbol or variable location for this field");
    }
}
