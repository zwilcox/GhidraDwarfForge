package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.regex.Pattern;

/** Recovers the previous generation after an interrupted export, or keeps a recorded commit. */
public final class PublicationRecovery {
    // Includes the largest recorded POSIX ACL on ten old/new files, plus escaped paths.
    private static final int INVENTORY_LIMIT = 4 * 1024 * 1024;
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;
    private static final Pattern LINUX_FILE_KEY = Pattern.compile("\\(dev=[0-9a-f]{1,16},ino=(-?[0-9]{1,19})\\)");

    private PublicationRecovery() { }

    private record Entry(int index, Path namedTarget, Path target, Path namedBackup, Path backup, Path owner, Path claim,
            Path inventory, String pid, boolean directoryClaim) {
        String prefix() { return "file." + index; }
    }

    private static Properties read(Path path) throws IOException {
        if (!Files.isRegularFile(path, NOFOLLOW)) throw new IOException("Expected a regular recovery record: " + path);
        if (System.getProperty("os.name").startsWith("Windows")) {
            try (var held = WindowsRecoveryAccess.holdOwner(path, false)) { return readBounded(path); }
        }
        requireRecoveryOwner(path, false);
        return readBounded(path);
    }

    private static Properties readBounded(Path path) throws IOException {
        try (var input = Files.newInputStream(path, NOFOLLOW)) {
            byte[] bytes = input.readNBytes(INVENTORY_LIMIT + 1);
            if (bytes.length > INVENTORY_LIMIT) throw new IOException("Oversized recovery record: " + path);
            var record = new Properties();
            record.load(new ByteArrayInputStream(bytes));
            return record;
        }
        catch (IllegalArgumentException invalid) { throw new IOException("Invalid recovery record: " + path, invalid); }
    }

    private static void requireRecoveryOwner(Path path, boolean directory) throws IOException {
        String os = System.getProperty("os.name");
        if (os.equals("Linux")) PosixPublicationAccess.requireRecoveryOwner(path);
        else if (os.startsWith("Windows")) WindowsRecoveryAccess.requireOwner(path, directory);
        else throw new IOException("Cannot authenticate recovery ownership on " + os);
    }

    private static String field(Properties record, String key) throws IOException {
        var value = record.getProperty(key);
        if (value == null || value.isEmpty()) throw new IOException("Missing recovery field " + key);
        return value;
    }

    private static Path privateDirectory(RecoveryDirectories held, Path directory, Path parent) throws IOException {
        if (directory == null || !parent.equals(directory.getParent()) ||
                !directory.getFileName().toString().startsWith(".forge-generation-")) {
            throw new IOException("Expected a private generation directory in " + parent + ": " + directory);
        }
        Path throughParent = held.pin(parent, parent).resolve(directory.getFileName());
        Path pinned = held.pin(directory, throughParent);
        requireRecoveryOwner(pinned, true);
        return pinned;
    }

    static Properties readLegacyInventory(Path candidate) throws IOException {
        Path parent = candidate.getParent();
        try (var held = new RecoveryDirectories()) {
            Path pinned = privateDirectory(held, parent, parent.getParent());
            Path inventory = pinned.resolve(PublicationJournal.INVENTORY);
            if (!Files.isRegularFile(inventory, NOFOLLOW)) throw new IOException("Expected a regular inventory: " + candidate);
            Properties record = readBounded(inventory);
            held.verifyNames();
            return record;
        }
    }

    private static List<Entry> entries(RecoveryDirectories held, Path inventory, Properties record, List<Path> outputs) throws IOException {
        if (!Integer.toString(outputs.size()).equals(field(record, "count"))) {
            throw new IOException("Select every recorded output in publication order");
        }
        var entries = new ArrayList<Entry>();
        var distinct = new HashSet<Path>();
        for (int i = 0; i < outputs.size(); i++) {
            String prefix = "file." + i;
            if (!"regular".equals(field(record, prefix + ".new.type"))) throw new IOException("Invalid staged output type");
            Path target = FileSystemPaths.resolveLeaf(outputs.get(i), "selected output");
            Path backup = Path.of(field(record, prefix + ".backup"));
            Path local = privateDirectory(held, backup.getParent(), target.getParent());
            Path publicParent = held.pin(target.getParent(), target.getParent());
            Path publicTarget = publicParent.resolve(target.getFileName());
            Path claim = PublicationJournal.claimPath(publicTarget);
            if (!target.equals(Path.of(field(record, prefix + ".target"))) || !distinct.add(target) ||
                    !backup.getFileName().toString().equals("backup-" + i) ||
                    !target.resolveSibling(claim.getFileName()).equals(Path.of(field(record, prefix + ".claim"))) ||
                    (i == 0 && !inventory.getParent().equals(backup.getParent()))) {
                throw new IOException("Selected output or private recovery paths disagree at " + target);
            }
            Path owner = local.resolve(PublicationJournal.OWNER);
            boolean directoryClaim = "1".equals(record.getProperty("version")) && !exists(owner);
            String pid = field(record, "pid");
            if (!directoryClaim && !identifies(owner, inventory, pid)) {
                throw new IOException("Owner record belongs to another publication: " + owner);
            }
            entries.add(new Entry(i, target, publicTarget, backup, local.resolve(backup.getFileName()), owner, claim,
                inventory, pid, directoryClaim));
        }
        return entries;
    }

    private static boolean exists(Path path) throws IOException {
        try { Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW); return true; }
        catch (NoSuchFileException absent) { return false; }
    }

    private static boolean identifies(Path owner, Path inventory, String pid) throws IOException {
        if (!Files.isRegularFile(owner, NOFOLLOW)) return false;
        var record = read(owner);
        return inventory.toString().equals(field(record, "inventory")) && pid.equals(field(record, "pid"));
    }

    private static boolean sameClaim(Entry entry) throws IOException {
        return sameClaim(entry, entry.namedTarget().resolveSibling(entry.claim().getFileName()), entry.claim());
    }

    private static boolean sameClaim(Entry entry, Path name, Path claim) throws IOException {
        if (entry.directoryClaim()) {
            if (!Files.isDirectory(claim, NOFOLLOW)) return false;
            try (var held = new RecoveryDirectories()) {
                Path pinned = held.pin(name, claim);
                requireRecoveryOwner(pinned, true);
                return identifies(pinned.resolve(PublicationJournal.OWNER), entry.inventory(), entry.pid());
            }
        }
        return Files.isRegularFile(claim, NOFOLLOW) && Files.isSameFile(entry.owner(), claim);
    }

    private static boolean ownsClaim(Entry entry) throws IOException {
        if (!exists(entry.claim())) return false;
        if (!sameClaim(entry)) throw new IOException("Another publication owns " + entry.claim());
        return true;
    }

    private static void release(Entry entry) throws IOException {
        Path retained = entry.backup().resolveSibling("released-" + entry.backup().getFileName());
        Path name = entry.namedBackup().resolveSibling(retained.getFileName());
        if (!exists(retained) && !sameClaim(entry)) return;
        releaseClaim(entry.claim(), retained, entry.directoryClaim(), () -> sameClaim(entry, name, retained));
    }

    static void releaseWriterClaim(Path claim, Path owner, Path retained, Path inventory) throws IOException {
        if (!exists(retained) && (!Files.isRegularFile(claim, NOFOLLOW) || !Files.isSameFile(owner, claim))) {
            throw new IOException("Publication claim changed during export: " + claim);
        }
        releaseClaim(claim, retained, false, () -> Files.isRegularFile(retained, NOFOLLOW) &&
            Files.isSameFile(owner, retained) && identifies(retained, inventory, Long.toString(ProcessHandle.current().pid())));
    }

    @FunctionalInterface
    private interface CapturedOwner {
        boolean matches() throws IOException;
    }

    private static void releaseClaim(Path claim, Path retained, boolean keepDirectory, CapturedOwner captured) throws IOException {
        if (!exists(retained)) {
            // Only unlink the entry whose identity was verified inside the private directory.
            Files.move(claim, retained, StandardCopyOption.ATOMIC_MOVE);
        }
        boolean owned;
        try { owned = captured.matches(); }
        catch (IOException unreadable) {
            try { returnClaim(claim, retained); }
            catch (IOException occupied) { unreadable.addSuppressed(occupied); }
            throw unreadable;
        }
        if (owned) {
            // Keep the legacy claim directory and its owner record together for inspection.
            if (!keepDirectory) Files.delete(retained);
            return;
        }
        returnClaim(claim, retained);
        throw new IOException("Publication claim changed during release: " + claim);
    }

    private static void returnClaim(Path claim, Path retained) throws IOException {
        if (System.getProperty("os.name").equals("Linux")) {
            LinuxAtomicRename.forOutputExchange().publishNew(retained, claim);
        }
        else Files.move(retained, claim);
    }

    private static boolean matches(Properties record, String prefix, CompanionArtifactPublisher.State state)
            throws IOException {
        String type = field(record, prefix + ".type");
        if (type.equals("absent")) return state == null;
        if (!type.equals("regular") && !type.equals("symlink")) throw new IOException("Unknown recovery file type " + type);
        if (state == null) return false;
        var observed = new Properties();
        state.record(observed, prefix);
        for (String key : List.of("type", "size", "modified", type.equals("regular") ? "sha256" : "link")) {
            if (!field(record, prefix + "." + key).equals(observed.getProperty(prefix + "." + key))) return false;
        }
        for (String key : List.of("fileKey", "owner", "group", "permissions", "accessAcl")) {
            String expected = record.getProperty(prefix + "." + key);
            // Legacy records may predate ACL capture. With access metadata, absence of an ACL is significant.
            String actual = observed.getProperty(prefix + "." + key);
            if ((expected != null || (key.equals("accessAcl") && record.containsKey(prefix + ".permissions"))) &&
                    !Objects.equals(expected, actual) &&
                    !(key.equals("fileKey") && renumberedLinuxDevice(System.getProperty("os.name"), expected, actual))) {
                return false;
            }
        }
        return true;
    }

    /** Linux may assign a different device number on remount. All other recovery evidence still has to match. */
    static boolean renumberedLinuxDevice(String host, String expected, String actual) {
        if (!host.equals("Linux") || expected == null || actual == null) return false;
        var recordedKey = LINUX_FILE_KEY.matcher(expected);
        var currentKey = LINUX_FILE_KEY.matcher(actual);
        return recordedKey.matches() && currentKey.matches() && recordedKey.group(1).equals(currentKey.group(1));
    }

    private enum Action { KEEP, EXCHANGE, RETIRE, RESTORE_MISSING }

    /** Decide every output before the first repair. Repeat the decision just before each change. */
    private static Action action(Entry entry, Properties record, boolean committed) throws IOException {
        boolean claimed = ownsClaim(entry);
        var current = CompanionArtifactPublisher.observe(entry.target());
        String old = entry.prefix() + ".old";
        String next = entry.prefix() + ".new";
        if (matches(record, committed ? next : old, current)) return Action.KEEP;
        // The original directory-claim writer moved an old target to its backup before
        // moving the stage into place. Both private files identify that interruption window.
        boolean betweenMoves = !committed && claimed && entry.directoryClaim() && current == null;
        if (betweenMoves) {
            Path stage = Path.of(field(record, entry.prefix() + ".stage"));
            String stem = entry.inventory().getParent().getFileName() + "-stage-" + entry.index() + "-";
            betweenMoves = entry.namedTarget().getParent().equals(stage.getParent()) &&
                stage.getFileName().toString().startsWith(stem) && stage.getFileName().toString().endsWith(".staged") &&
                matches(record, next, CompanionArtifactPublisher.observe(entry.target().resolveSibling(stage.getFileName())));
        }
        if (committed || !claimed || (!betweenMoves && !matches(record, next, current))) {
            throw new IOException("Preserved divergent or unclaimed output: " + entry.target());
        }
        var backup = CompanionArtifactPublisher.observe(entry.backup());
        if (!matches(record, old, backup)) throw new IOException("Previous generation is unavailable: " + entry.backup());
        if (betweenMoves) return Action.RESTORE_MISSING;
        return backup == null ? Action.RETIRE : Action.EXCHANGE;
    }

    private static void restore(Entry entry, Properties record, Action action) throws IOException {
        if (action == Action.KEEP) return;
        String old = entry.prefix() + ".old";
        if (action == Action.RETIRE) {
            // The private slot was empty and the writer lease excludes cooperating recovery processes.
            Files.move(entry.target(), entry.backup(), StandardCopyOption.ATOMIC_MOVE);
            if (!matches(record, entry.prefix() + ".new", CompanionArtifactPublisher.observe(entry.backup()))) {
                FileSystemPaths.linkForPublication(entry.target(), entry.backup());
                throw new IOException("Preserved an independent save during recovery: " + entry.backup());
            }
        }
        else if (action == Action.RESTORE_MISSING) {
            FileSystemPaths.linkForPublication(entry.target(), entry.backup());
        }
        else {
            var exchange = PublicationExchange.open();
            exchange.exchange(entry.backup(), entry.target());
            if (!matches(record, entry.prefix() + ".new", CompanionArtifactPublisher.observe(entry.backup()))) {
                if (matches(record, old, CompanionArtifactPublisher.observe(entry.target()))) {
                    exchange.exchange(entry.backup(), entry.target());
                }
                throw new IOException("Independent save during recovery; inspect " + entry.target() + " and " + entry.backup());
            }
        }
    }

    static String recover(Path selectedInventory, List<Path> outputs, boolean apply, boolean legacyStopped)
            throws IOException {
        if (outputs.size() < 2 || outputs.size() > 5) throw new IOException("Select the two to five public outputs");
        Path first = FileSystemPaths.resolveLeaf(outputs.getFirst(), "selected first output");
        Path inventory = selectedInventory.toAbsolutePath();
        if (inventory.getFileName() == null || !inventory.getFileName().toString().equals(PublicationJournal.INVENTORY)) {
            throw new IOException("Select generation.properties");
        }
        Path parent = inventory.getParent();
        if (parent == null || Files.isSymbolicLink(parent)) throw new IOException("Invalid inventory directory");
        Path namedDirectory = FileSystemPaths.resolveLeaf(parent, "inventory directory");
        try (var held = new RecoveryDirectories()) {
            try {
                Path directory = privateDirectory(held, namedDirectory, first.getParent());
                return recover(held, namedDirectory.resolve(PublicationJournal.INVENTORY), directory, outputs, apply, legacyStopped);
            }
            catch (IOException failure) { throw held.describe(failure); }
        }
    }

    private static String recover(RecoveryDirectories held, Path inventory, Path directory, List<Path> outputs,
            boolean apply, boolean legacyStopped) throws IOException {
        Path heldInventory = directory.resolve(PublicationJournal.INVENTORY);
        Properties record = read(heldInventory);
        String version = field(record, "version");
        Path lock = directory.resolve(PublicationJournal.LEASE);
        if (version.equals("1")) {
            long pid;
            try { pid = Long.parseLong(field(record, "pid")); }
            catch (NumberFormatException malformed) { throw new IOException("Invalid legacy writer PID", malformed); }
            if (pid <= 0 || !legacyStopped || ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false)) {
                throw new IOException("Legacy journal: confirm the writer stopped on its original host; recorded PID " + pid);
            }
            // A v1 writer held no lease. A separate file keeps simultaneous rescuers serialized,
            // including on POSIX systems where closing another descriptor releases inode locks.
            try (var created = PublicationJournal.createRecord(lock)) { /* Created for this legacy journal. */ }
            catch (java.nio.file.FileAlreadyExistsException previousAttempt) { /* Reuse its lease. */ }
        }
        else if (!version.equals("2")) throw new IOException("Unsupported publication journal version: " + version);
        if (!Files.isRegularFile(lock, NOFOLLOW)) throw new IOException("Missing publication lock: " + lock);
        requireRecoveryOwner(lock, false);
        try (var channel = FileChannel.open(lock, StandardOpenOption.WRITE, NOFOLLOW);
                var lease = channel.tryLock(0, 1, false)) {
            if (lease == null) throw new IOException("Publication writer or recovery is active: " + inventory);
            if (!read(heldInventory).equals(record)) throw new IOException("Recovery inventory changed: " + inventory);
            var entries = entries(held, inventory, record, outputs);
            held.verifyNames();
            Path recovered = directory.resolve("recovered");
            boolean completed = marker(recovered);
            boolean committed = marker(directory.resolve("committed"));
            if (!completed) {
                for (var entry : entries) action(entry, record, committed);
                if (!apply) return committed ? "Verified committed generation" : "Ready to restore previous generation";
                for (var entry : entries.reversed()) {
                    held.verifyNames();
                    restore(entry, record, action(entry, record, committed));
                }
                for (var entry : entries) {
                    if (action(entry, record, committed) != Action.KEEP) throw new IOException("Incomplete recovery: " + entry.target());
                }
                PublicationJournal.createRecord(recovered).close();
            }
            if (apply) {
                for (var entry : entries) {
                    // A later export may have claimed an already-released name after a successful recovery.
                    held.verifyNames();
                    release(entry);
                }
            }
            String result = committed ? "Committed generation retained" : "Previous generation restored";
            if (completed) result = "Output recovery already recorded";
            return result + ". Recovery inventory and stages retained at " + inventory;
        }
        catch (OverlappingFileLockException busy) { throw new IOException("Publication writer or recovery is active: " + inventory, busy); }
    }

    private static boolean marker(Path path) throws IOException {
        if (!exists(path)) return false;
        if (!Files.isRegularFile(path, NOFOLLOW) || Files.size(path) != 0) throw new IOException("Unexpected recovery marker: " + path);
        requireRecoveryOwner(path, false);
        return true;
    }

    static String run(String... args) throws IOException {
        Path inventory = null;
        var outputs = new ArrayList<Path>();
        boolean apply = false;
        boolean legacy = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--apply" -> apply = true;
                case "--legacy-writer-stopped" -> legacy = true;
                case "--inventory", "--inventory-utf8-base64", "--output", "--output-utf8-base64" -> {
                    String option = args[i];
                    if (++i >= args.length) throw new IllegalArgumentException("Missing path for " + option);
                    String value = option.endsWith("-base64") ? EncodedPathArgument.decode(args[i]) : args[i];
                    if (value.isEmpty()) throw new IllegalArgumentException("Empty path for " + option);
                    Path path = Path.of(value);
                    if (option.startsWith("--output")) outputs.add(path);
                    else if (inventory == null) inventory = path;
                    else throw new IllegalArgumentException("Select exactly one inventory");
                }
                default -> throw new IllegalArgumentException("Unknown option " + args[i]);
            }
        }
        if (inventory == null) throw new IllegalArgumentException("Select the recovery inventory");
        return recover(inventory, outputs, apply, legacy);
    }

    public static void main(String[] args) {
        try {
            System.out.println(run(args));
        }
        catch (IOException | IllegalArgumentException error) {
            System.err.println("Export recovery: " + error.getMessage());
            System.exit(1);
        }
    }
}
