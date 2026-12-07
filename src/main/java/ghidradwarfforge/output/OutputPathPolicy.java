package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.function.Predicate;

import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeOutputName;

/** Resolves and validates the original ELF and its sidecar/source destinations. */
public final class OutputPathPolicy {
    public record ExportPaths(Path input, Path artifact, Path source,
            boolean defaultOutput) {
        public ExportPaths {
            Objects.requireNonNull(input, "input");
            Objects.requireNonNull(artifact, "artifact");
            Objects.requireNonNull(source, "source");
        }
    }

    private OutputPathPolicy() {
    }

    public static ExportPaths resolve(Path input, Path explicitOutput) throws IOException {
        return resolve(input, explicitOutput, Files::isWritable);
    }

    static ExportPaths resolve(Path input, Path explicitOutput,
            Predicate<Path> writableDirectory) throws IOException {
        return resolve(input, explicitOutput, writableDirectory, null);
    }

    public static ExportPaths resolvePe(Path input, Path explicitOutput, PeImage.Identity identity) throws IOException {
        Objects.requireNonNull(identity, "PE identity");
        return resolve(input, explicitOutput, Files::isWritable, identity);
    }

    private static ExportPaths resolve(Path input, Path explicitOutput, Predicate<Path> writableDirectory,
            PeImage.Identity peIdentity) throws IOException {
        Objects.requireNonNull(writableDirectory, "writableDirectory");
        String originalKind = peIdentity == null ? "original ELF" : "original PE";
        String artifactKind = peIdentity == null ? "DWARF sidecar" : "PDB";
        Path original;
        try {
            original = FileSystemPaths.resolveLeaf(input, originalKind + " path");
        }
        catch (IOException failure) {
            throw new IOException(failure.getMessage() +
                "; supply --input=<path> when Ghidra's executable path is stale", failure);
        }
        if (!Files.isRegularFile(original) || !Files.isReadable(original)) {
            throw new IOException(originalKind + " is missing, unreadable, or not a regular file: " +
                original + "; supply --input=<path> when Ghidra's executable path is stale");
        }

        boolean useDefault = explicitOutput == null;
        Path artifact;
        if (useDefault) {
            String module = original.getFileName().toString();
            String leaf = peIdentity == null ? module + ".dbg" : PeOutputName.forModule(module, peIdentity);
            artifact = original.resolveSibling(leaf);
        }
        else {
            artifact = FileSystemPaths.resolveLeaf(explicitOutput, artifactKind + " path");
        }
        Path source = artifact.resolveSibling(artifact.getFileName() + ".c");
        if (peIdentity != null && (!PeOutputName.portableLeaf(artifact.getFileName().toString()) ||
                !PeOutputName.portableLeaf(source.getFileName().toString()))) {
            throw new IOException("Invalid or reserved PE output filename");
        }
        validateDestination(original, artifact, artifactKind, originalKind, writableDirectory);
        validateDestination(original, source, "synthetic source", originalKind, writableDirectory);
        return new ExportPaths(original, artifact, source, useDefault);
    }

    private static void validateDestination(Path input, Path destination, String description,
            String originalKind, Predicate<Path> writableDirectory) throws IOException {
        if (FileSystemPaths.aliases(destination, input)) {
            throw new IOException(description + " path aliases the " + originalKind + ": " + destination);
        }
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent) ||
                !writableDirectory.test(parent)) {
            throw new IOException(description + " directory is missing or not writable: " + parent);
        }
        if (Files.exists(destination) &&
                (!Files.isRegularFile(destination) || !Files.isWritable(destination))) {
            throw new IOException(description + " cannot replace existing path: " + destination);
        }
    }

}
