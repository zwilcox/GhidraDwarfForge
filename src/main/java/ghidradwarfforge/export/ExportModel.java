package ghidradwarfforge.export;

import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;

/** One immutable extraction, with all addresses expressed as preferred-image virtual addresses. */
public record ExportModel(Target target, String languageId, String compilerSpecId, Language moduleLanguage,
        ExportRequest program, String compilerDefaultConvention, List<FunctionFrameEvidence> frames) {
    public ExportModel(Target target, String languageId, String compilerSpecId, Language moduleLanguage,
            ExportRequest program, String compilerDefaultConvention) {
        this(target, languageId, compilerSpecId, moduleLanguage, program, compilerDefaultConvention, List.of());
    }

    public ExportModel(Target target, String languageId, String compilerSpecId, Language moduleLanguage,
            ExportRequest program) {
        this(target, languageId, compilerSpecId, moduleLanguage, program, "");
    }

    public enum Language { C, CXX }

    /**
     * Layout and ABI evidence from the original file or an explicitly selected firmware profile. Exporters compare
     * the model's target with the one they derive from the bound image. For ELF, only the ABI evidence carries
     * e_flags and OSABI, so it is what makes them reject an image whose flags or OS ABI differ.
     */
    public record Target(String name, int addressBytes, boolean littleEndian, String ghidraProcessor,
            OptionalLong preferredImageBase, String abiEvidence) {
        public Target {
            requireText(name, "target name");
            requireText(ghidraProcessor, "target processor");
            requireText(abiEvidence, "target ABI evidence");
            Objects.requireNonNull(preferredImageBase, "preferred image base");
            if ((addressBytes != 4 && addressBytes != 8) || (addressBytes == 4 && preferredImageBase.orElse(0) >>> 32 != 0)) {
                throw new IllegalArgumentException("Invalid target address width or preferred image base");
            }
        }
    }

    public ExportModel {
        Objects.requireNonNull(target, "target");
        requireText(languageId, "Ghidra language");
        requireText(compilerSpecId, "Ghidra compiler specification");
        Objects.requireNonNull(moduleLanguage, "module language");
        frames = List.copyOf(frames);
        Objects.requireNonNull(program, "recovered program");
        Objects.requireNonNull(compilerDefaultConvention, "compiler default convention");
    }

    private static void requireText(String text, String field) {
        if (text == null || text.isBlank()) throw new IllegalArgumentException("Missing " + field);
    }
}
