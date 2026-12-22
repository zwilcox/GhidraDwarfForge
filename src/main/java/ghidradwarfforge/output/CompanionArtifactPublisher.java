package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;

/** Recoverable publication of a sidecar/source generation with up to three companions. */
public final class CompanionArtifactPublisher {
    @FunctionalInterface
    public interface StagedWriter {
        void write(Path sidecar, Path source, Path companion) throws Exception;
    }

    @FunctionalInterface
    public interface GenerationWriter {
        void write(List<Path> stages) throws Exception;

        default void installSourceFiles(SourceBundleStore.Installer installer) throws Exception { }
    }

    /** Called while the journal holds both destination claims and the observed prior pair still exists. */
    @FunctionalInterface
    public interface PairOwnership {
        void verify(Path sidecar, String sidecarSha256, String sourceSha256) throws IOException;
    }

    @FunctionalInterface
    interface InstallHook {
        void afterInstall(int index) throws Exception;
    }

    record State(Object key, long size, FileTime modified, String sha256, Path link, PosixPublicationAccess access) {
        void record(Properties inventory, String prefix) {
            inventory.setProperty(prefix + ".type", link == null ? "regular" : "symlink");
            inventory.setProperty(prefix + (link == null ? ".sha256" : ".link"), link == null ? sha256 : link.toString());
            inventory.setProperty(prefix + ".size", Long.toString(size));
            inventory.setProperty(prefix + ".modified", modified.toString());
            if (access != null) access.record(inventory, prefix);
            if (key != null) inventory.setProperty(prefix + ".fileKey", key.toString());
        }
    }

    private static final class CheckFailure extends RuntimeException {
        private final Exception failure;

        CheckFailure(Exception failure) {
            super(failure);
            this.failure = failure;
        }
    }

    enum StagePermissions { EXPORT, PRESERVE }

    private CompanionArtifactPublisher() {
    }

    /** Preflight all destinations before staging, without following output leaves for replacement. */
    public static void validate(Path input, Path sidecar, Path source, Path companion,
            Path... additionalInputs) throws IOException {
        validate(input, List.of(sidecar, source, companion), additionalInputs);
    }

    public static void validate(Path input, List<Path> outputs, Path... additionalInputs) throws IOException {
        requireSupportedHost();
        List<Path> targets = resolve(input, outputs);
        for (Path additional : additionalInputs) {
            Path protectedPath = FileSystemPaths.resolveLeaf(additional, "protected input");
            for (Path target : targets) {
                if (FileSystemPaths.aliases(target, protectedPath)) {
                    throw new IOException("generation destination aliases a protected input: " + protectedPath);
                }
            }
        }
        // Open the exchange implementation early when replacing an existing output.
        for (Path target : targets) {
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                PublicationExchange.open();
                break;
            }
        }
    }

    public static void stageAndPublish(Path input, Path sidecar, Path source, Path companion,
            StagedWriter writer, ArtifactPairPublisher.PrePublishCheck check) throws Exception {
        stageAndPublish(input, sidecar, source, companion, writer, check, index -> { });
    }

    static void stageAndPublish(Path input, Path sidecar, Path source, Path companion,
            StagedWriter writer, ArtifactPairPublisher.PrePublishCheck check, InstallHook hook)
            throws Exception {
        logWarning(stageAndPublish(input, List.of(sidecar, source, companion),
            stages -> writer.write(stages.get(0), stages.get(1), stages.get(2)), check, hook));
    }

    /** First two paths are sidecar/source; remaining paths are generation-bound companions. */
    public static void stageAndPublish(Path input, List<Path> outputs,
            GenerationWriter writer, ArtifactPairPublisher.PrePublishCheck check) throws Exception {
        logWarning(stageAndPublish(input, outputs, writer, check, index -> { }));
    }

    private static void logWarning(Optional<IOException> warning) {
        warning.ifPresent(problem -> System.getLogger(CompanionArtifactPublisher.class.getName())
            .log(System.Logger.Level.WARNING, problem.getMessage(), problem));
    }

    /** A returned warning means all outputs were committed and private cleanup needs attention. */
    public static Optional<IOException> stageAndPublish(Path input, List<Path> outputs, GenerationWriter writer,
            ArtifactPairPublisher.PrePublishCheck check, ArtifactPairPublisher.PrePublishCheck pollCancellation)
            throws Exception {
        return stageAndPublish(input, outputs, writer, check, pollCancellation, index -> { });
    }

    /** Publish an attachment preparation only when both selected names are still available. */
    public static Optional<IOException> stageAndPublishNewPair(Path input, Path sidecar, Path source,
            GenerationWriter writer, ArtifactPairPublisher.PrePublishCheck check,
            ArtifactPairPublisher.PrePublishCheck pollCancellation) throws Exception {
        return publishResolved(resolve(input, List.of(sidecar, source)), true, StagePermissions.EXPORT, writer, check, pollCancellation, index -> { });
    }

    /** Create a new pair or verify ownership of both existing regular files before exchanging them. */
    public static Optional<IOException> stageAndPublishOwnedPair(Path input, Path sidecar, Path source,
            GenerationWriter writer, PairOwnership ownership, ArtifactPairPublisher.PrePublishCheck check,
            ArtifactPairPublisher.PrePublishCheck pollCancellation) throws Exception {
        return publishResolved(resolve(input, List.of(sidecar, source)), false, StagePermissions.EXPORT,
            writer, check, pollCancellation, index -> { }, Objects.requireNonNull(ownership));
    }

    static Optional<IOException> stageAndPublish(Path input, List<Path> outputs, GenerationWriter writer,
            ArtifactPairPublisher.PrePublishCheck check, InstallHook hook) throws Exception {
        // The original overload accepts one combined monitor/consistency callback.
        // Its callers can cancel during a long digest even before the writer starts.
        return stageAndPublish(input, outputs, writer, check, check, hook);
    }

    static Optional<IOException> stageAndPublish(Path input, List<Path> outputs, GenerationWriter writer,
            ArtifactPairPublisher.PrePublishCheck check, ArtifactPairPublisher.PrePublishCheck pollCancellation,
            InstallHook hook) throws Exception {
        return publishResolved(resolve(input, outputs), false, StagePermissions.EXPORT, writer, check, pollCancellation, hook);
    }

    /** Check host support without opening native libraries or touching output paths. */
    public static void requireSupportedHost() throws IOException {
        PublicationExchange.requireSupportedHost(System.getProperty("os.name"));
    }

    static Optional<IOException> publishResolved(List<Path> targets, boolean exclusive, StagePermissions permissions,
            GenerationWriter writer,
            ArtifactPairPublisher.PrePublishCheck check, ArtifactPairPublisher.PrePublishCheck pollCancellation,
            InstallHook hook) throws Exception {
        return publishResolved(targets, exclusive, permissions, writer, check, pollCancellation, hook, null);
    }

    private static Optional<IOException> publishResolved(List<Path> targets, boolean exclusive, StagePermissions permissions,
            GenerationWriter writer, ArtifactPairPublisher.PrePublishCheck check,
            ArtifactPairPublisher.PrePublishCheck pollCancellation, InstallHook hook, PairOwnership ownership)
            throws Exception {
        Objects.requireNonNull(writer, "writer");
        Objects.requireNonNull(pollCancellation, "pollCancellation");
        Objects.requireNonNull(check, "check");
        Objects.requireNonNull(hook, "hook");
        requireSupportedHost();
        check.check();
        List<State> previous = new ArrayList<>();
        for (Path target : targets) {
            State before = observe(target, pollCancellation);
            if (exclusive && before != null) throw new java.nio.file.FileAlreadyExistsException(target.toString());
            previous.add(before);
        }
        PublicationExchange exchange = previous.stream().anyMatch(Objects::nonNull) ? PublicationExchange.open() : null;
        Path directory = PublicationJournal.createDirectory(targets.get(0).getParent());
        Path[] stages = new Path[targets.size()];
        var journal = new PublicationJournal(directory);
        Path[] backupCandidates = new Path[targets.size()];
        Path[] backups = new Path[targets.size()];
        State[] installed = new State[targets.size()];
        State[] displaced = previous.toArray(State[]::new);
        boolean[] replaced = new boolean[targets.size()];
        boolean cleanupSafe = true;
        IOException cleanupWarning = null;
        Exception failure = null;
        try {
            var defaults = permissions == StagePermissions.EXPORT && Files.getFileAttributeView(directory, PosixFileAttributeView.class) != null
                ? PosixPublicationAccess.creationDefaults(directory) : null;
            State source = previous.get(1);
            var indexAccess = source == null || source.link() != null ? defaults : source.access();
            SourceBundleStore.Installer installSources = (plan, protectedPaths, cancelled) ->
                SourceBundleStore.install(targets.get(1), plan, protectedPaths, cancelled, (n, p) -> { }, indexAccess);
            if (ownership == null) writer.installSourceFiles(installSources);
            for (int index = 0; index < stages.length; index++) {
                // The existing line-table writer derives its source directory
                // from the stage parent. Keep stages beside the final files.
                stages[index] = Files.createTempFile(targets.get(index).getParent(),
                    directory.getFileName() + "-stage-" + index + "-", ".staged");
            }
            writer.write(List.of(stages));
            for (Path stage : stages) {
                if (!Files.isRegularFile(stage, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("generation writer did not produce a regular staged file");
                }
            }
            // GDB's source freshness check must not warn merely because source
            // generation finished after sidecar generation.
            FileTime sourceTime = Files.getLastModifiedTime(stages[1]);
            if (Files.getLastModifiedTime(stages[0]).compareTo(sourceTime) < 0) {
                Files.setLastModifiedTime(stages[0], sourceTime);
            }
            if (defaults != null) {
                for (int index = 0; index < stages.length; index++) {
                    State old = previous.get(index);
                    var access = old == null || old.link() != null ? defaults : old.access();
                    // The debugger executes optional Python companions with the analyst's privileges.
                    if (index >= 2 && targets.get(index).getFileName().toString().endsWith(".py")) {
                        access = defaults.ownerOnly();
                    }
                    Path staged = directory.resolve("stage-" + index);
                    move(stages[index], staged);
                    stages[index] = staged;
                    access.apply(staged, targets.get(index));
                }
            }
            Properties inventory = new Properties();
            for (int index = 0; index < targets.size(); index++) {
                String prefix = "file." + index;
                Path target = targets.get(index);
                backupCandidates[index] = journal.backup(index, target);
                inventory.setProperty(prefix + ".target", target.toString());
                inventory.setProperty(prefix + ".stage", stages[index].toString());
                inventory.setProperty(prefix + ".backup", backupCandidates[index].toString());
                if (previous.get(index) == null) inventory.setProperty(prefix + ".old.type", "absent");
                else previous.get(index).record(inventory, prefix + ".old");
                installed[index] = observe(stages[index], pollCancellation);
                if (installed[index] == null || installed[index].link() != null) {
                    throw new IOException("staged file disappeared or changed type: " + stages[index]);
                }
                installed[index].record(inventory, prefix + ".new");
            }
            // An Error can bypass ordinary rollback, including while rollback itself runs.
            // Keep the claims and both generations until commit or verified rollback finishes.
            cleanupSafe = false;
            journal.prepare(inventory, targets);
            check.check();
            for (int index = 0; index < targets.size(); index++) {
                requireUnchanged(targets.get(index), previous.get(index), pollCancellation);
            }
            if (ownership != null) {
                State artifact = previous.get(0);
                State sourceFile = previous.get(1);
                if (artifact != null || sourceFile != null) {
                    if (artifact == null || sourceFile == null || artifact.link() != null || sourceFile.link() != null) {
                        throw new IOException("Replacing an owned generation requires both previous regular files");
                    }
                    ownership.verify(targets.get(0), artifact.sha256(), sourceFile.sha256());
                }
                // Owned-pair writers can stage references before installing the source files.
                // Publish those files only after the journal holds both destinations and ownership passes.
                writer.installSourceFiles(installSources);
                check.check();
            }
            for (int index = 0; index < targets.size(); index++) {
                pollCancellation.check();
                Path target = targets.get(index);
                if (previous.get(index) != null) {
                    Path backup = backupCandidates[index];
                    FileSystemPaths.linkForPublication(backup, stages[index]);
                    backups[index] = backup;
                    pollCancellation.check();
                    // The backup name receives the actual occupant, even if an editor has
                    // replaced it since our check. Keep the staged inode at its own name.
                    exchange.exchange(backup, target);
                    replaced[index] = true;
                    State occupant = observe(backup, pollCancellation);
                    if (occupant == null) throw new IOException("displaced output disappeared: " + backup);
                    displaced[index] = occupant;
                    if (!occupant.equals(previous.get(index))) {
                        throw new IOException("generation destination changed concurrently: " + target);
                    }
                }
                else {
                    // The same no-replace rule applies to ordinary first exports.
                    FileSystemPaths.linkForPublication(target, stages[index]);
                    replaced[index] = true;
                }
                hook.afterInstall(index);
            }
            check.check();
            for (int index = 0; index < targets.size(); index++) {
                requireUnchanged(targets.get(index), installed[index], pollCancellation);
                if (backups[index] != null) requireUnchanged(backups[index], displaced[index], pollCancellation);
            }
            journal.committed();
            cleanupSafe = true;
        }
        catch (Exception problem) {
            failure = problem;
            boolean rolledBack = true;
            for (int index = targets.size() - 1; index >= 0; index--) {
                if (!replaced[index]) continue;
                try {
                    Path target = targets.get(index);
                    requireUnchanged(target, installed[index]);
                    if (backups[index] != null) {
                        requireUnchanged(backups[index], displaced[index]);
                        exchange.exchange(backups[index], target);
                        // A racing save after the precheck is now held under the private name.
                        if (!Objects.equals(observe(backups[index]), installed[index])) {
                            requireUnchanged(target, displaced[index]);
                            exchange.exchange(backups[index], target);
                            throw new IOException("preserved an independent save during rollback: " + target);
                        }
                    }
                    else {
                        Path retired = backupCandidates[index];
                        move(target, retired);
                        backups[index] = retired;
                        if (!Objects.equals(observe(retired), installed[index])) {
                            // An independent replacement won the race to the public name.
                            // Exclusive restoration also preserves any newer arrival there.
                            FileSystemPaths.linkForPublication(target, retired);
                            throw new IOException("preserved an independent save during rollback: " + target);
                        }
                    }
                }
                catch (Exception rollbackFailure) {
                    rolledBack = false;
                    problem.addSuppressed(rollbackFailure);
                }
            }
            cleanupSafe = rolledBack;
            if (!rolledBack) {
                problem.addSuppressed(new IOException("generation recovery files retained at " + directory +
                    "; uninstalled stages: " + java.util.Arrays.toString(stages)));
            }
            throw problem;
        }
        finally {
            try (journal) {
                if (cleanupSafe) {
                    try {
                        // No public names are changed after this point. Keep the inventory and
                        // backups reachable until every cooperating-writer claim is released.
                        journal.release();
                        for (Path stage : stages) {
                            if (stage != null) {
                                Files.deleteIfExists(stage);
                            }
                        }
                        for (Path backup : backups) {
                            if (backup != null) {
                                Files.deleteIfExists(backup);
                            }
                        }
                        journal.removeInventories();
                        Files.delete(directory);
                    }
                    catch (IOException | SecurityException cleanupFailure) {
                        if (failure != null) {
                            failure.addSuppressed(cleanupFailure);
                        }
                        else {
                            cleanupWarning = new IOException("Export committed. Staging cleanup failed at " +
                                directory + ": " + cleanupFailure, cleanupFailure);
                        }
                    }
                }
            }
        }
        return Optional.ofNullable(cleanupWarning);
    }

    private static List<Path> resolve(Path input, List<Path> outputs)
            throws IOException {
        Path original = FileSystemPaths.resolveLeaf(input, "original ELF");
        if (!Files.isRegularFile(original) || !Files.isReadable(original)) {
            throw new IOException("original ELF is not a readable regular file: " + original);
        }
        outputs = List.copyOf(outputs);
        if (outputs.size() < 2 || outputs.size() > 5) {
            throw new IllegalArgumentException("generation needs sidecar/source and at most three companions");
        }
        List<Path> targets = new ArrayList<>();
        for (int index = 0; index < outputs.size(); index++) {
            targets.add(FileSystemPaths.resolveLeaf(outputs.get(index), "generation output " + index));
        }
        List<Path> all = new ArrayList<>(targets);
        all.add(original);
        for (int first = 0; first < all.size(); first++) {
            for (int second = first + 1; second < all.size(); second++) {
                if (FileSystemPaths.aliases(all.get(first), all.get(second))) {
                    throw new IOException("generation paths alias one another: " + all.get(first) + " and " + all.get(second));
                }
            }
        }
        Path parent = targets.get(0).getParent();
        for (Path target : targets) {
            if (!parent.equals(target.getParent())) {
                throw new IOException("all generation outputs must share an output directory");
            }
            try {
                var attributes = Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!attributes.isRegularFile() && !attributes.isSymbolicLink()) {
                    throw new IOException("generation destination is not a regular file or symbolic link: " + target);
                }
            }
            catch (NoSuchFileException missing) {
                // A new destination is permitted after complete alias preflight.
            }
        }
        return targets;
    }

    static State observe(Path path) throws IOException {
        try {
            return observe(path, () -> { });
        }
        catch (IOException failure) {
            throw failure;
        }
        catch (Exception failure) {
            throw new IOException(failure);
        }
    }

    private static State observe(Path path, ArtifactPairPublisher.PrePublishCheck check) throws Exception {
        check.check();
        BasicFileAttributes attributes;
        try {
            attributes = readAttributes(path);
        }
        catch (NoSuchFileException missing) {
            return null;
        }
        if (!attributes.isRegularFile() && !attributes.isSymbolicLink()) {
            throw new IOException("generation destination is not a regular file or symbolic link: " + path);
        }
        var access = PosixPublicationAccess.read(path, attributes);
        String hash = null;
        if (attributes.isRegularFile()) {
            try {
                hash = FileDigests.read(path, () -> {
                    try {
                        check.check();
                        return false;
                    }
                    catch (Exception failure) {
                        throw new CheckFailure(failure);
                    }
                }).sha256();
            }
            catch (CheckFailure failure) {
                throw failure.failure;
            }
        }
        Path link = attributes.isSymbolicLink() ? Files.readSymbolicLink(path) : null;
        BasicFileAttributes after = readAttributes(path);
        if (!Objects.equals(attributes.fileKey(), after.fileKey()) || attributes.size() != after.size() ||
                !attributes.lastModifiedTime().equals(after.lastModifiedTime()) ||
                !Objects.equals(access, PosixPublicationAccess.read(path, after))) {
            throw new IOException("generation destination changed while observing it: " + path);
        }
        return new State(attributes.fileKey(), attributes.size(), attributes.lastModifiedTime(), hash, link, access);
    }

    private static BasicFileAttributes readAttributes(Path path) throws IOException {
        var view = Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        return view == null ? Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
            : view.readAttributes();
    }

    static void requireUnchanged(Path path, State expected) throws IOException {
        if (!Objects.equals(expected, observe(path))) {
            throw new IOException("generation destination changed concurrently: " + path);
        }
    }

    private static void requireUnchanged(Path path, State expected,
            ArtifactPairPublisher.PrePublishCheck check) throws Exception {
        if (!Objects.equals(expected, observe(path, check))) {
            throw new IOException("generation destination changed concurrently: " + path);
        }
    }

    private static void move(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
        catch (AtomicMoveNotSupportedException unsupported) {
            throw new IOException("output filesystem does not support atomic generation replacement", unsupported);
        }
    }
}
