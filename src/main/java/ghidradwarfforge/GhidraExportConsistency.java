package ghidradwarfforge;

import java.io.IOException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidra.program.model.listing.Program;
import ghidradwarfforge.output.FileDigests;

/** Optimistic evidence checks, not a filesystem snapshot or a Ghidra modification lock. */
public final class GhidraExportConsistency {
    private final Program program;
    private final String format;
    private final long modification;
    private final Path selected;
    private final FileDigests.Observation input;

    private GhidraExportConsistency(Program program, long modification, Path selected, FileDigests.Observation input) {
        this.program = program;
        this.format = ghidra.app.util.opinion.PeLoader.PE_NAME.equals(program.getExecutableFormat()) ? "PE" : "ELF";
        this.modification = modification;
        this.selected = selected;
        this.input = input;
    }

    public static GhidraExportConsistency capture(Program program, Path input, BooleanSupplier cancelled) throws IOException {
        checkCancelled(cancelled);
        if (program.isClosed()) throw new IOException("Ghidra program is closed");
        long modification = program.getModificationNumber();
        var result = new GhidraExportConsistency(program, modification, input, FileDigests.observe(input, cancelled));
        result.requireProgramUnchanged();
        checkCancelled(cancelled);
        return result;
    }

    public Path inputPath() { return input.path(); }

    public String inputSha256() { return input.digest().sha256(); }

    FileDigests.Observation observedInput() { return input; }

    public void requireImportedElf(BooleanSupplier cancelled) throws IOException {
        requireImportedExecutable(cancelled);
    }

    /** Compare original import metadata or retained FileBytes, including after analyst edits or rebasing. */
    public void requireImportedExecutable(BooleanSupplier cancelled) throws IOException {
        checkCancelled(cancelled);
        requireProgramUnchanged();
        String storedSha = program.getExecutableSHA256();
        var digest = input.digest();
        if (hasImportDigest(storedSha)) {
            if (!storedSha.equalsIgnoreCase(digest.sha256())) {
                throw new IOException("selected original " + format + " does not match Ghidra's imported executable SHA-256: " + selected);
            }
            return;
        }
        var originals = program.getMemory().getAllFileBytes();
        String storedMd5 = program.getExecutableMD5();
        boolean hasMd5 = hasImportDigest(storedMd5);
        if (originals.isEmpty() || (!hasMd5 && originals.size() != 1)) {
            throw new IOException("cannot establish original " + format + " identity: missing imported SHA-256 and unambiguous retained import bytes");
        }

        // Additional imports can have the same name and layout. Select a complete byte witness
        // using the stored MD5 when present, then require SHA-256 equality to the selected ELF.
        var sha = messageDigest("SHA-256");
        var md5 = hasMd5 ? messageDigest("MD5") : null;
        byte[] buffer = new byte[65536];
        boolean matched = false;
        for (var bytes : originals) {
            checkCancelled(cancelled);
            if (bytes.getFileOffset() != 0 || bytes.getSize() != digest.byteCount()) continue;
            sha.reset();
            if (md5 != null) md5.reset();
            for (long offset = 0; offset < bytes.getSize();) {
                checkCancelled(cancelled);
                int count = (int)Math.min(buffer.length, bytes.getSize() - offset);
                if (bytes.getOriginalBytes(offset, buffer, 0, count) != count) {
                    throw new IOException("incomplete Ghidra original " + format + " import bytes");
                }
                sha.update(buffer, 0, count);
                if (md5 != null) md5.update(buffer, 0, count);
                offset += count;
            }
            if (md5 != null && !storedMd5.equalsIgnoreCase(HexFormat.of().formatHex(md5.digest()))) continue;
            if (!digest.sha256().equals(HexFormat.of().formatHex(sha.digest()))) {
                throw new IOException("selected original " + format + " does not match Ghidra's retained import bytes: " + selected);
            }
            matched = true;
        }
        if (!matched) throw new IOException("cannot establish original " + format + " identity: no complete retained import bytes match the selected length and stored import metadata");
        requireProgramUnchanged();
        checkCancelled(cancelled);
    }

    private static boolean hasImportDigest(String value) {
        return value != null && !value.isBlank() && !value.equalsIgnoreCase("unknown");
    }

    private static MessageDigest messageDigest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        }
        catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("missing digest " + algorithm, impossible);
        }
    }

    /** Run after extraction and immediately before publishing the staged generation. */
    public void requireUnchanged(BooleanSupplier cancelled) throws IOException {
        checkCancelled(cancelled);
        requireProgramUnchanged();
        if (!selected.toRealPath().equals(input.path())) {
            throw new IOException("Original " + format + " selection changed during export: " + selected);
        }
        if (!input.digest().equals(FileDigests.read(input.path(), cancelled))) {
            throw new IOException("Original " + format + " changed during export: " + input.path());
        }
        requireProgramUnchanged();
        checkCancelled(cancelled);
    }

    private void requireProgramUnchanged() throws IOException {
        if (program.isClosed() || program.getModificationNumber() != modification) {
            throw new IOException("Ghidra program changed during export; retry with analysis and edits quiescent");
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("export consistency check cancelled");
    }
}
