package ghidradwarfforge.export;

import java.util.Objects;
import java.util.OptionalLong;

/** One immutable extraction, with all addresses expressed as preferred-image virtual addresses. */
public record ExportModel(Target target, String languageId, String compilerSpecId, Language moduleLanguage,
        ExportRequest program) {
    public enum Language { C, CXX }

    /** Layout and ABI evidence from the original file or an explicitly selected firmware profile. */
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
        Objects.requireNonNull(program, "recovered program");
    }

    private static void requireText(String text, String field) {
        if (text == null || text.isBlank()) throw new IllegalArgumentException("Missing " + field);
    }
}
