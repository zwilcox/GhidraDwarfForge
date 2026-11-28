package ghidradwarfforge.nativeapi;

import ghidradwarfforge.output.FileDigests;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Verifies the installed validator supervisor against its platform manifest. */
public final class PackagedNativeLibraries {
    private static final String CHECKSUM_FILE = "SHA256SUMS";
    private static final Set<String> SUPPORTED_PLATFORMS = Set.of(
        "linux_x86_64", "win_x86_64");

    private PackagedNativeLibraries() {
    }

    public static Path resolveSupervisor(Path moduleRoot, String platformDirectory) throws IOException {
        if (!SUPPORTED_PLATFORMS.contains(platformDirectory)) {
            throw new IOException("validator supervisor is unavailable for host platform " + platformDirectory);
        }
        Path directory = moduleRoot.toRealPath().resolve("os").resolve(platformDirectory);
        Path checksumFile = directory.resolve(CHECKSUM_FILE);
        if (!Files.isRegularFile(checksumFile, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("packaged native metadata is missing from " + directory);
        }
        Map<String, String> expectedHashes = readChecksums(checksumFile);
        Set<String> actualFiles = new TreeSet<>();
        try (var files = Files.list(directory)) {
            files.filter(Files::isRegularFile)
                .map(path -> path.getFileName().toString())
                .filter(name -> !name.equals(CHECKSUM_FILE))
                .forEach(actualFiles::add);
        }
        if (!actualFiles.equals(new TreeSet<>(expectedHashes.keySet()))) {
            throw new IOException("packaged native file set does not match " + checksumFile);
        }
        for (Map.Entry<String, String> entry : expectedHashes.entrySet()) {
            Path file = directory.resolve(entry.getKey());
            String actualHash = sha256(file);
            if (!actualHash.equals(entry.getValue())) {
                throw new IOException("packaged native SHA-256 mismatch for " + file);
            }
        }
        String name = platformDirectory.equals("win_x86_64") ? "forge-validator-supervisor.exe" : "forge-validator-supervisor";
        Path helper = directory.resolve(name);
        if (!expectedHashes.containsKey(name) || !Files.isRegularFile(helper, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("packaged validator supervisor is missing: " + helper);
        }
        return helper;
    }

    private static Map<String, String> readChecksums(Path checksumFile) throws IOException {
        Map<String, String> result = new HashMap<>();
        for (String line : Files.readAllLines(checksumFile, StandardCharsets.UTF_8)) {
            if (line.isBlank()) {
                continue;
            }
            if (!line.matches("[0-9a-f]{64}  [^/\\\\]+")) {
                throw new IOException("invalid checksum line in " + checksumFile + ": " + line);
            }
            String hash = line.substring(0, 64);
            String name = line.substring(66);
            if (name.equals(CHECKSUM_FILE) || result.put(name, hash) != null) {
                throw new IOException("duplicate/invalid checksum entry " + name);
            }
        }
        if (result.isEmpty()) {
            throw new IOException("empty packaged native checksum manifest " + checksumFile);
        }
        return result;
    }

    private static String sha256(Path file) throws IOException {
        return FileDigests.read(file).sha256();
    }
}
