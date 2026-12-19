package ghidradwarfforge.pe;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.source.SourcePartitionPlan;
import ghidradwarfforge.targets.MsvcClassHierarchy;

/** Original PE fields and published source identities supplied to the PDB backend. */
public record PeWriterContext(int machine, long preferredImageBase, PeImage.Identity identity,
        List<PeImage.Section> sections, String moduleName, String objectName, List<SourceFile> sources, Ownership ownership,
        SourcePartitionPlan partitions, List<MsvcClassHierarchy> classLayouts, Map<Long, PeProcedureFrame> procedureFrames) {
    /** A production export binds the marker to the original image and the exact staged source. */
    public record Ownership(String imageSha256, String sourceSha256) {
        public Ownership {
            if (imageSha256 == null || !imageSha256.matches("[0-9a-f]{64}") ||
                    sourceSha256 == null || !sourceSha256.matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("Invalid SHA-256 for a sealed PDB generation");
            }
        }
    }

    public PeWriterContext(int machine, long preferredImageBase, PeImage.Identity identity,
            List<PeImage.Section> sections, String moduleName, String objectName, List<SourceFile> sources) {
        this(machine, preferredImageBase, identity, sections, moduleName, objectName, sources, null);
    }

    public PeWriterContext(int machine, long preferredImageBase, PeImage.Identity identity,
            List<PeImage.Section> sections, String moduleName, String objectName, List<SourceFile> sources, Ownership ownership) {
        this(machine, preferredImageBase, identity, sections, moduleName, objectName, sources, ownership, null);
    }

    /** CodeView's SHA-256 checksum kind. */
    public static final int SHA256 = 3;

    public PeWriterContext(int machine, long preferredImageBase, PeImage.Identity identity,
            List<PeImage.Section> sections, String moduleName, String objectName, List<SourceFile> sources,
            Ownership ownership, SourcePartitionPlan partitions) {
        this(machine, preferredImageBase, identity, sections, moduleName, objectName, sources, ownership, partitions, List.of());
    }

    public PeWriterContext(int machine, long preferredImageBase, PeImage.Identity identity,
            List<PeImage.Section> sections, String moduleName, String objectName, List<SourceFile> sources,
            Ownership ownership, SourcePartitionPlan partitions, List<MsvcClassHierarchy> classLayouts) {
        this(machine, preferredImageBase, identity, sections, moduleName, objectName, sources, ownership, partitions,
            classLayouts, Map.of());
    }

    public record SourceFile(String logicalName, String recordedName, byte[] sha256) {
        public SourceFile {
            requireName(logicalName, "logical source name");
            requireName(recordedName, "recorded source name");
            if (!PeOutputName.portableLeaf(recordedName)) {
                throw new IllegalArgumentException("Recorded source name must be a published leaf filename");
            }
            if (sha256 == null || sha256.length != 32) throw new IllegalArgumentException("Expected SHA-256 checksum");
            sha256 = sha256.clone();
        }

        @Override public byte[] sha256() { return sha256.clone(); }
        public int checksumKind() { return SHA256; }
    }

    public PeWriterContext {
        if (machine <= 0 || machine > 0xffff) throw new IllegalArgumentException("Invalid COFF machine");
        Objects.requireNonNull(identity, "PDB identity");
        requireName(moduleName, "module name");
        requireName(objectName, "object name");
        sections = List.copyOf(sections);
        for (int index = 0; index < sections.size(); index++) {
            if (sections.get(index).number() != index + 1) {
                throw new IllegalArgumentException("Expected COFF sections in original file order");
            }
        }
        requireSourceFileCount(sources.size());
        sources = List.copyOf(sources);
        classLayouts = List.copyOf(classLayouts);
        procedureFrames = Map.copyOf(procedureFrames);
        if (partitions != null && partitions.parts().size() != sources.size()) {
            throw new IllegalArgumentException("Every published source part needs a file checksum");
        }
        var logicalNames = new HashSet<String>();
        var recordedNames = new HashSet<String>();
        for (var source : sources) {
            if (!logicalNames.add(source.logicalName()) || !recordedNames.add(source.recordedName())) {
                throw new IllegalArgumentException("Duplicate logical or recorded source name");
            }
        }
    }

    public static void requireSourceFileCount(int count) {
        if (count > PdbContent.Module.MAX_SOURCE_FILES) {
            throw new IllegalArgumentException("PE/PDB modules support at most " + PdbContent.Module.MAX_SOURCE_FILES +
                " source files, got " + count + "; increase --source-lines to create fewer parts");
        }
    }

    private static void requireName(String value, String description) {
        if (value == null || value.isBlank() || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid " + description);
        }
    }
}
