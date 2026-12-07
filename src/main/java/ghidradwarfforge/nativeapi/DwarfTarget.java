package ghidradwarfforge.nativeapi;

import java.io.IOException;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import ghidradwarfforge.calls.CallSitePlan;
import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.elf.ElfFunctionModeCue;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.elf.ElfLocalFunctionSymbol;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionSymbol;
import ghidradwarfforge.types.ProgramTypeModel;

/**
 * Compatibility view of the table-driven DWARF target description derived from the original ELF.
 * Every decision is made by {@link ghidradwarfforge.elf.DwarfTarget}.
 */
public record DwarfTarget(String name, int addressBytes,
        boolean littleEndian, String ghidraProcessor) {
    public DwarfTarget {
        internal(name, addressBytes, littleEndian, ghidraProcessor);
    }

    public static DwarfTarget fromElf(ElfImage elf) {
        return of(ghidradwarfforge.elf.DwarfTarget.fromElf(elf));
    }

    /** A mixed-endian ELF can constrain instructions independently of data. */
    public ByteOrder requiredInstructionByteOrder(ElfImage elf) {
        return internal().requiredInstructionByteOrder(elf);
    }

    /** A program-default name is not proof of the original ELF consumer's ABI. */
    public String compilerSpecCallRestriction(String languageId, String compilerSpecId) {
        return internal().compilerSpecCallRestriction(languageId, compilerSpecId);
    }

    /** Metadata compatibility is not a claim that all instructions or signatures are supported. */
    public String elfAbiCallRestriction(ElfImage image) {
        return internal().elfAbiCallRestriction(image);
    }

    /** Target ABI guards preserve the signature while preventing unverified debugger calls. */
    public ProgramTypeModel applyCallRestrictions(ElfImage image, ProgramTypeModel model,
            BooleanSupplier cancelled, Consumer<String> diagnostic) throws IOException {
        return internal().applyCallRestrictions(image, model, cancelled, diagnostic);
    }

    /** Exact call-origin symbols currently share the audited integer call-site targets. */
    public List<ElfLocalFunctionSymbol> planCallOriginSymbols(ElfImage image, CallSitePlan calls,
            List<FunctionSymbol> functions, ProgramTypeModel model, List<ElfFunctionAlias> aliases,
            Set<String> reserved, BooleanSupplier cancelled, Consumer<String> diagnostic) throws IOException {
        return internal().planCallOriginSymbols(image, calls, FunctionSymbol.internal(functions), model,
            aliases, reserved, cancelled, diagnostic);
    }

    /** Direct code-address values only; tagged/descriptor ABIs need their own binding proof. */
    public List<ElfLocalFunctionSymbol> planFunctionAliases(ElfImage image,
            List<ElfFunctionAlias> aliases, List<FunctionSymbol> functions,
            List<ElfLocalFunctionSymbol> reserved, BooleanSupplier cancelled,
            Consumer<String> diagnostic) throws IOException {
        return internal().planFunctionAliases(image, aliases, FunctionSymbol.internal(functions), reserved,
            cancelled, diagnostic);
    }

    public List<ElfLocalFunctionSymbol> planFunctionAliases(ElfImage image,
            List<ElfFunctionAlias> aliases, List<FunctionSymbol> functions,
            List<ElfLocalFunctionSymbol> reserved, List<ElfFunctionModeCue> aliasModeCues,
            BooleanSupplier cancelled, Consumer<String> diagnostic) throws IOException {
        return internal().planFunctionAliases(image, aliases, FunctionSymbol.internal(functions), reserved,
            aliasModeCues, cancelled, diagnostic);
    }

    /** Target-specific ELF symbol semantics stay outside generic DWARF/address handling. */
    public List<ElfLocalFunctionSymbol> planFunctionModeSymbols(ElfImage image,
            List<ElfFunctionModeCue> cues, List<FunctionSymbol> functions, BooleanSupplier cancelled,
            Consumer<String> diagnostic) throws IOException {
        return internal().planFunctionModeSymbols(image, cues, FunctionSymbol.internal(functions),
            cancelled, diagnostic);
    }

    static DwarfTarget of(ghidradwarfforge.export.ExportModel.Target target) {
        return new DwarfTarget(target.name(), target.addressBytes(), target.littleEndian(), target.ghidraProcessor());
    }

    static DwarfTarget of(ghidradwarfforge.elf.DwarfTarget target) {
        return new DwarfTarget(target.name(), target.addressBytes(), target.littleEndian(),
            target.ghidraProcessor());
    }

    ghidradwarfforge.elf.DwarfTarget internal() {
        return internal(name, addressBytes, littleEndian, ghidraProcessor);
    }

    private static ghidradwarfforge.elf.DwarfTarget internal(String name, int addressBytes,
            boolean littleEndian, String ghidraProcessor) {
        return new ghidradwarfforge.elf.DwarfTarget(name, addressBytes, littleEndian, ghidraProcessor);
    }
}
