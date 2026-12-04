package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/** Per-output writer claims and a recovery inventory for an interrupted multi-name commit. */
final class PublicationJournal implements AutoCloseable {
    private static final String CLAIM_PREFIX = ".ghidra-dwarf-forge-publishing-";
    static final String INVENTORY = "generation.properties";
    static final String OWNER = "owner.properties";
    static final String LEASE = "publication.lock";
    private FileChannel lease;
    private final Path directory;
    private final Map<Path, Path> backupDirectories = new HashMap<>();
    private final List<Path> claims = new ArrayList<>();

    PublicationJournal(Path directory) {
        this.directory = directory;
        backupDirectories.put(directory.getParent(), directory);
    }

    static Path createDirectory(Path parent) throws IOException {
        if (System.getProperty("os.name").startsWith("Windows")) {
            return WindowsRecoveryAccess.createDirectory(parent.resolve(".forge-generation-" + java.util.UUID.randomUUID()));
        }
        return Files.createTempDirectory(parent, ".forge-generation-");
    }

    Path backup(int index, Path target) throws IOException {
        Path parent = target.getParent();
        Path backups = backupDirectories.get(parent);
        if (backups == null) {
            backups = createDirectory(parent);
            backupDirectories.put(parent, backups);
        }
        return backups.resolve("backup-" + index);
    }

    static Path claimPath(Path target) throws IOException {
        Path leaf = target.getFileName();
        try {
            leaf = target.toRealPath(LinkOption.NOFOLLOW_LINKS).getFileName();
        }
        catch (java.nio.file.NoSuchFileException missing) {
            // A new output uses its selected name.
        }
        // Case and normalization aliases must contend on filesystems that equate them.
        String name = Normalizer.normalize(leaf.toString().toLowerCase(Locale.ROOT), Normalizer.Form.NFC);
        try {
            byte[] key = MessageDigest.getInstance("SHA-256").digest(name.getBytes(StandardCharsets.UTF_8));
            return target.resolveSibling(CLAIM_PREFIX + HexFormat.of().formatHex(key));
        }
        catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }

    void prepare(Properties inventory, List<Path> targets) throws IOException {
        lease = createRecord(directory.resolve(LEASE));
        if (lease.tryLock() == null) throw new IOException("Cannot lock the new publication journal");
        inventory.setProperty("version", "2");
        inventory.setProperty("recovery", "Preview with ghidra-dwarf-forge-recover-export. Select this inventory and every public output in order. " +
            "Add --apply to restore the previous generation or retain a recorded commit. " +
            "Divergent files require inspection.");
        inventory.setProperty("pid", Long.toString(ProcessHandle.current().pid()));
        inventory.setProperty("count", Integer.toString(targets.size()));
        List<Path> required = new ArrayList<>();
        for (int index = 0; index < targets.size(); index++) {
            Path claim = claimPath(targets.get(index));
            inventory.setProperty("file." + index + ".claim", claim.toString());
            required.add(claim);
        }
        writeProperties(directory.resolve(INVENTORY), inventory);
        Properties owner = new Properties();
        owner.setProperty("inventory", directory.resolve(INVENTORY).toString());
        owner.setProperty("pid", inventory.getProperty("pid"));
        for (Path backups : backupDirectories.values()) {
            writeProperties(backups.resolve(OWNER), owner);
        }
        for (Path claim : required.stream().distinct().sorted().toList()) {
            try {
                FileSystemPaths.linkForPublication(claim, backupDirectories.get(claim.getParent()).resolve(OWNER));
            }
            catch (IOException busy) {
                if (!Files.exists(claim, LinkOption.NOFOLLOW_LINKS)) throw busy;
                throw new IOException("Another export is publishing here or needs recovery after interruption. " +
                    recoveryLocation(claim), busy);
            }
            claims.add(claim);
        }
    }

    private String recoveryLocation(Path claim) throws IOException {
        if (Files.isRegularFile(claim, LinkOption.NOFOLLOW_LINKS)) return "Inspect " + claim + " for the inventory to pass to ghidra-dwarf-forge-recover-export";
        Path legacyOwner = claim.resolve(OWNER);
        if (Files.isDirectory(claim, LinkOption.NOFOLLOW_LINKS) &&
                Files.isRegularFile(legacyOwner, LinkOption.NOFOLLOW_LINKS)) {
            return "Inspect " + legacyOwner + " before retrying";
        }
        // Older writers could stop between creating their claim directory and recording its owner.
        List<Path> candidates = new ArrayList<>();
        for (Path parent : backupDirectories.keySet()) {
            try (var siblings = Files.newDirectoryStream(parent, ".forge-generation-*")) {
                for (Path sibling : siblings) {
                    Path inventory = sibling.resolve(INVENTORY);
                    if (sibling.equals(directory) || !Files.isDirectory(sibling, LinkOption.NOFOLLOW_LINKS) ||
                            !Files.isRegularFile(inventory, LinkOption.NOFOLLOW_LINKS)) continue;
                    Properties previous = new Properties();
                    try (var stream = Files.newInputStream(inventory, LinkOption.NOFOLLOW_LINKS)) {
                        previous.load(stream);
                    }
                    catch (IOException | IllegalArgumentException unreadable) { continue; }
                    if (previous.stringPropertyNames().stream().anyMatch(key -> key.matches("file\\.\\d+\\.claim") &&
                            claim.toString().equals(previous.getProperty(key)))) candidates.add(inventory);
                }
            }
        }
        return "Preserve the incomplete claim " + claim + " and all stages and backups. " +
            (candidates.isEmpty() ? "No matching recovery inventory found in " + backupDirectories.keySet() :
                "Inspect matching recovery inventories " + candidates);
    }

    static FileChannel createRecord(Path path) throws IOException {
        var options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        if (Files.getFileAttributeView(path, PosixFileAttributeView.class) != null) {
            // The owner record also has a hard link beside each public output.
            // Set its mode at creation, before any link or descriptor can expose it.
            return FileChannel.open(path, options, PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rw-------")));
        }
        return FileChannel.open(path, options);
    }

    private static void writeProperties(Path path, Properties properties) throws IOException {
        try (FileChannel channel = createRecord(path)) {
            properties.store(Channels.newOutputStream(channel), "GhidraDwarfForge ordinary export recovery");
            channel.force(true);
        }
    }

    // A process interruption before this marker leaves both generations identifiable by hash.
    void committed() throws IOException {
        createRecord(directory.resolve("committed")).close();
    }

    @Override
    public void close() throws IOException {
        if (lease != null) lease.close();
    }

    void removeInventories() throws IOException {
        close();
        Files.deleteIfExists(directory.resolve(LEASE));
        Files.deleteIfExists(directory.resolve("committed"));
        Files.deleteIfExists(directory.resolve(INVENTORY));
        for (Path backups : backupDirectories.values()) {
            Files.deleteIfExists(backups.resolve(OWNER));
            if (!backups.equals(directory)) Files.delete(backups);
        }
    }

    void release() throws IOException {
        IOException failure = null;
        for (Path claim : claims.reversed()) {
            try {
                Properties record = new Properties();
                try (var input = Files.newInputStream(claim, LinkOption.NOFOLLOW_LINKS)) {
                    record.load(input);
                }
                catch (IllegalArgumentException malformed) {
                    throw new IOException("Unreadable publication claim at " + claim, malformed);
                }
                if (!directory.resolve(INVENTORY).toString().equals(record.getProperty("inventory"))) {
                    throw new IOException("Publication claim changed during export: " + claim);
                }
                Files.delete(claim);
            }
            catch (IOException problem) {
                if (failure == null) failure = problem;
                else failure.addSuppressed(problem);
            }
        }
        if (failure != null) throw failure;
    }
}
