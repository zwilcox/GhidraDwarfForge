package ghidradwarfforge.supervisor;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

public final class PackagedSupervisorSmoke {
    private PackagedSupervisorSmoke() {
    }

    public static void main(String[] arguments) throws Exception {
        Path root = Files.createTempDirectory("forge-packaged-supervisor-");
        try {
            Path directory = root.resolve("lib");
            Files.createDirectories(directory);
            write(directory.resolve("GhidraDwarfForge.jar"), "supervisor");
            write(directory.resolve("GhidraDwarfForge-src.zip"), "Java sources");
            writeManifest(directory);
            require(PackagedSupervisor.resolveSupervisor(root, "linux_x86_64").equals(
                directory.resolve("GhidraDwarfForge.jar")), "supervisor resolution failed");

            write(directory.resolve("GhidraDwarfForge.jar"), "tampered helper");
            expectFailure(() -> PackagedSupervisor.resolveSupervisor(root, "linux_x86_64"), "SHA-256 mismatch");
            write(directory.resolve("GhidraDwarfForge.jar"), "supervisor");

            expectFailure(() -> PackagedSupervisor.resolveSupervisor(root, "linux_arm_64"),
                "unavailable for host platform");
            metadataControls(root, directory);

            require(PackagedSupervisor.resolveSupervisor(root, "win_x86_64").equals(
                directory.resolve("GhidraDwarfForge.jar")), "Windows supervisor resolution failed");
            SupervisorLaunchProtocolSmoke.check(root);
            CheckerArchiveLauncherSmoke.check(root);
            System.out.println("packaged-supervisor-smoke=PASS");
        }
        finally {
            deleteTree(root);
        }
        System.out.println("packaged-java-supervisor=PASS");
    }

    private static void metadataControls(Path root, Path directory) throws Exception {
        Path sums = directory.resolve("SHA256SUMS");
        String manifest = Files.readString(sums);
        Files.delete(sums);
        expectFailure(() -> PackagedSupervisor.resolveSupervisor(root, "linux_x86_64"), "metadata is missing");
        for (String invalid : java.util.List.of("", "\n \t\n", "bad checksum line\n", "a".repeat(64) + " file\n",
                "a".repeat(64) + "  ../outside\n", "a".repeat(64) + "  sub\\name\n",
                "a".repeat(64) + "  SHA256SUMS\n", manifest + manifest)) {
            write(sums, invalid);
            expectFailure(() -> PackagedSupervisor.resolveSupervisor(root, "linux_x86_64"),
                invalid.isBlank() ? "empty packaged" : invalid.contains("SHA256SUMS") || invalid.equals(manifest + manifest) ?
                    "duplicate/invalid checksum" : "invalid checksum line");
        }
        write(sums, "\n \t\n" + manifest + "\n");
        require(PackagedSupervisor.resolveSupervisor(root, "linux_x86_64").getParent().equals(directory.toRealPath()),
            "blank manifest lines changed supervisor resolution");
        Path extra = directory.resolve("unmanifested-library");
        write(extra, "not covered");
        expectFailure(() -> PackagedSupervisor.resolveSupervisor(root, "linux_x86_64"), "file set does not match");
        Files.delete(extra);
        Path supervisor = directory.resolve("GhidraDwarfForge.jar");
        Files.delete(supervisor);
        writeManifest(directory);
        expectFailure(() -> PackagedSupervisor.resolveSupervisor(root, "linux_x86_64"), "supervisor is missing");
        write(supervisor, "supervisor");
        writeManifest(directory);
        require(Files.readString(sums).equals(manifest), "retry changed deterministic package manifest");
    }

    private static void writeManifest(Path directory) throws Exception {
        StringBuilder manifest = new StringBuilder();
        try (var paths = Files.list(directory)) {
            for (Path path : paths.filter(Files::isRegularFile)
                    .filter(p -> !p.getFileName().toString().equals("SHA256SUMS")).sorted().toList()) {
                manifest.append(sha256(path)).append("  ")
                    .append(path.getFileName()).append('\n');
            }
        }
        write(directory.resolve("SHA256SUMS"), manifest.toString());
    }

    private static String sha256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(Files.readAllBytes(path));
        return HexFormat.of().formatHex(digest.digest());
    }

    private static void write(Path path, String value) throws Exception {
        Files.writeString(path, value, StandardCharsets.UTF_8);
    }

    private static void expectFailure(ThrowingAction action, String message) throws Exception {
        try {
            action.run();
            throw new AssertionError("expected failure containing: " + message);
        }
        catch (java.io.IOException expected) {
            require(expected.getMessage().contains(message),
                "unexpected failure: " + expected.getMessage());
        }
    }

    private static void deleteTree(Path root) throws Exception {
        if (!Files.exists(root)) {
            return;
        }
        try (var paths = Files.walk(root)) {
            for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    @FunctionalInterface
    private interface ThrowingAction {
        void run() throws Exception;
    }
}
