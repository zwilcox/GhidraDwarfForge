package ghidradwarfforge.output;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

/** Pause a cooperating writer between public renames, including an abrupt process death. */
public final class PublicationInterruptionSmoke {
    private static final List<String> NAMES = List.of("image.dbg", "image.dbg.c", "image.dbg.gdb.py");

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]);
        if (args.length == 2 && args[1].equals("--recovery-access")) {
            PublicationRecoveryAccessSmoke.directoryHandle(root.toRealPath());
            recoveryBoundaries(root.resolve("access-check"), List.of("access"));
            System.out.println("publication-recovery-access=PASS");
            return;
        }
        CompanionArtifactPublisher.stageAndPublish(root.resolve("input"),
            NAMES.stream().map(root::resolve).toList(), stages -> {
                for (int i = 0; i < stages.size(); i++) Files.writeString(stages.get(i), "new " + NAMES.get(i));
            }, () -> { }, index -> {
                if (index == 0) {
                    Files.createFile(root.resolve("ready"));
                    await(root.resolve("continue"));
                }
            });
    }

    static void exercise(Path root) throws Exception {
        PublicationRecoveryAccessSmoke.directoryHandle(root.toRealPath());
        legacyClaim(root.resolve("legacy-claim"));
        independentClaimCopy(root.resolve("claim-copy"));
        interruptedWriterRelease(root.resolve("writer-release"));
        splitDirectoryPair(root.resolve("split-pair"));
        interruptedByError(root.resolve("error-before-install"), false);
        interruptedByError(root.resolve("error-after-install"), true);
        for (boolean kill : List.of(false, true)) {
            Path fixtures = Files.createDirectory(root.resolve(kill ? "interrupted" : "overlap"));
            Files.writeString(fixtures.resolve("input"), "original");
            for (String name : NAMES) Files.writeString(fixtures.resolve(name), "old " + name);
            String cp = classes(PublicationInterruptionSmoke.class) + File.pathSeparator +
                classes(CompanionArtifactPublisher.class) + File.pathSeparator + classes(FileDigests.class) +
                File.pathSeparator + classes(com.sun.jna.Native.class);
            Process child = new ProcessBuilder(ProcessHandle.current().info().command().orElseThrow(),
                "-cp", cp, PublicationInterruptionSmoke.class.getName(), fixtures.toString())
                .redirectErrorStream(true).redirectOutput(fixtures.resolve("child.log").toFile()).start();
            try {
                await(fixtures.resolve("ready"));
                Path owner = PublicationJournal.claimPath(fixtures.resolve(NAMES.get(0)));
                Path inventory = Path.of(properties(owner).getProperty("inventory"));
                if (Files.getFileAttributeView(inventory, PosixFileAttributeView.class) != null) {
                    for (Path recordPath : List.of(owner, inventory, inventory.resolveSibling(PublicationJournal.LEASE))) {
                        require(Files.getPosixFilePermissions(recordPath).equals(PosixFilePermissions.fromString("rw-------")),
                            "recovery record is accessible to another account: " + recordPath);
                    }
                }
                Properties record = properties(inventory);
                require(record.getProperty("count").equals("3"), "incomplete generation inventory");
                for (int i = 0; i < NAMES.size(); i++) {
                    String prefix = "file." + i;
                    Path target = Path.of(record.getProperty(prefix + ".target"));
                    Path backup = Path.of(record.getProperty(prefix + ".backup"));
                    Path stage = Path.of(record.getProperty(prefix + ".stage"));
                    Path expectedTarget = fixtures.resolve(NAMES.get(i));
                    require(target.getFileName().equals(expectedTarget.getFileName()) &&
                        Files.isSameFile(target.getParent(), fixtures) && Files.isSameFile(target, expectedTarget),
                        "wrong recovery target: " + target + ", expected " + expectedTarget);
                    Path oldFile = i == 0 ? backup : target;
                    Path newFile = i == 0 ? target : stage;
                    require(Files.readString(oldFile).equals("old " + NAMES.get(i)) &&
                        FileDigests.read(oldFile).sha256().equals(record.getProperty(prefix + ".old.sha256")),
                        "old generation cannot be recovered from inventory");
                    require(Files.readString(newFile).equals("new " + NAMES.get(i)) &&
                        FileDigests.read(newFile).sha256().equals(record.getProperty(prefix + ".new.sha256")),
                        "new generation cannot be identified");
                }
                var selected = NAMES.stream().map(fixtures::resolve).toList();
                recoveryRefuses(inventory, selected, "active");
                refuseCompetingPair(fixtures);
                FixtureArtifactPairPublisher.stageAndPublish(fixtures.resolve("unrelated.dbg"), fixtures.resolve("unrelated.c"),
                    p -> Files.writeString(p, "independent sidecar"), p -> Files.writeString(p, "independent source"),
                    () -> { });
                require(Files.readString(fixtures.resolve("unrelated.c")).equals("independent source"),
                    "unrelated generation in the same directory could not publish");
                if (kill) {
                    child.destroyForcibly();
                    require(child.waitFor(15, TimeUnit.SECONDS), "interrupted child did not terminate");
                    refuseCompetingPair(fixtures);
                    require(properties(inventory).equals(record), "successor changed the interrupted inventory");
                    require(!Files.exists(inventory.resolveSibling("committed")), "partial installation marked committed");
                    checkInvalidArguments(inventory);
                    incompleteInventory(inventory, selected);
                    if (System.getProperty("os.name").equals("Linux")) {
                        renumberRecordedDevice(inventory, selected);
                    }
                    String[] preview = recoveryArguments(inventory, selected, false);
                    require(PublicationRecovery.run(preview).contains("Ready"), "wrong preview");
                    PublicationRecovery.main(preview);
                    require(Files.readString(selected.getFirst()).equals("new " + NAMES.getFirst()) &&
                        Files.exists(owner), "preview changed interrupted generation");
                    recoveryRefuses(inventory, List.of(selected.get(0), selected.get(1)), "every recorded output");
                    recoveryRefuses(inventory, List.of(selected.get(0), selected.get(2), selected.get(1)), "disagree");
                    String applied = PublicationRecovery.run(recoveryArguments(inventory, selected, true));
                    require(applied.startsWith("Previous generation restored."), "wrong initial recovery result: " + applied);
                    for (Path target : selected) {
                        require(Files.readString(target).equals("old " + target.getFileName()), "mixed recovery result");
                        require(!Files.exists(PublicationJournal.claimPath(target)), "claim survived repair");
                    }
                    FixtureArtifactPairPublisher.stageAndPublish(selected.get(0), selected.get(1),
                        p -> Files.writeString(p, "later symbols"), p -> Files.writeString(p, "later source"), () -> { });
                    for (boolean apply : List.of(false, true)) {
                        String repeated = PublicationRecovery.recover(inventory, selected, apply, false);
                        require(repeated.startsWith("Output recovery already recorded."),
                            "retry reported a new restoration: " + repeated);
                    }
                    require(Files.readString(selected.get(0)).equals("later symbols") &&
                        Files.readString(selected.get(1)).equals("later source"), "retry changed a later publication");
                }
                else {
                    Files.createFile(fixtures.resolve("continue"));
                    require(child.waitFor(15, TimeUnit.SECONDS) && child.exitValue() == 0, "ordinary export failed");
                    for (String name : NAMES) require(Files.readString(fixtures.resolve(name)).equals("new " + name),
                        "overlap returned a mixed generation");
                    require(!Files.exists(owner) && !Files.exists(inventory), "successful export leaked its claim");
                }
                require(Files.readString(fixtures.resolve("input")).equals("original"), "publication changed input");
            }
            finally {
                if (child.isAlive()) {
                    child.destroyForcibly();
                    require(child.waitFor(15, TimeUnit.SECONDS), "test child could not be stopped");
                }
            }
        }
        recoveryBoundaries(root.resolve("recover-boundaries"), List.of("new", "divergent", "committed", "legacy",
            "legacy-directory", "symlink", "partial-claims", "split", "foreign-claim", "wrong-backup", "changed-backup",
            "held-lease", "access"));
        System.out.println("generation-overlap-and-process-interruption=PASS");
    }

    private static String[] recoveryArguments(Path inventory, List<Path> selected, boolean apply) throws IOException {
        var args = new ArrayList<String>();
        if (apply) args.add("--apply");
        args.add(apply ? "--inventory-utf8-base64" : "--inventory");
        args.add(apply ? EncodedPathArgument.encode(inventory.toString()) : inventory.toString());
        for (Path output : selected) {
            args.add(apply ? "--output-utf8-base64" : "--output");
            args.add(apply ? EncodedPathArgument.encode(output.toString()) : output.toString());
        }
        return args.toArray(String[]::new);
    }

    private static void checkInvalidArguments(Path inventory) throws IOException {
        String path = inventory.toString();
        for (var args : List.of(List.of("--apply"), List.of("--unknown"), List.of("--output"),
                List.of("--inventory", ""), List.of("--inventory", path, "--inventory", path))) {
            try {
                PublicationRecovery.run(args.toArray(String[]::new));
                throw new AssertionError("accepted incomplete or ambiguous recovery command " + args);
            }
            catch (IllegalArgumentException expected) {
                require(!expected.getMessage().isBlank(), "missing recovery argument diagnostic");
            }
        }
    }

    private static void incompleteInventory(Path inventory, List<Path> targets) throws Exception {
        // An interrupted generation may need recovery by a later installation of Forge.
        // Reject incomplete or unknown metadata before changing any of the selected files.
        byte[] saved = Files.readAllBytes(inventory);
        var original = properties(inventory);
        var expected = new ArrayList<FileDigests.Result>();
        for (Path target : targets) expected.add(FileDigests.read(target));
        recoveryRefuses(inventory, List.of(targets.get(0)), "two to five");
        recoveryRefuses(inventory, Collections.nCopies(6, targets.get(0)), "two to five");
        recoveryRefuses(inventory.resolveSibling("readme.txt"), targets, "generation.properties");
        record InvalidField(String key, String value, String diagnostic) { }
        try {
            for (var change : List.of(new InvalidField("version", null, "Missing recovery field version"),
                    new InvalidField("version", "3", "Unsupported publication journal version"),
                    new InvalidField("count", "", "Missing recovery field count"),
                    new InvalidField("file.2.new.type", "unknown", "Invalid staged output type"),
                    new InvalidField("pid", "0", "Owner record belongs to another publication"))) {
                var record = new Properties();
                record.putAll(original);
                if (change.value() == null) record.remove(change.key());
                else record.setProperty(change.key(), change.value());
                try (var stream = Files.newOutputStream(inventory)) { record.store(stream, null); }
                recoveryRefuses(inventory, targets, change.diagnostic());
            }
        }
        finally { Files.write(inventory, saved); }
        Path committed = inventory.resolveSibling("committed");
        try (var marker = PublicationJournal.createRecord(committed)) {
            marker.write(java.nio.ByteBuffer.wrap(new byte[] {1}));
        }
        try { recoveryRefuses(inventory, targets, "Unexpected recovery marker"); }
        finally { Files.delete(committed); }
        for (int i = 0; i < targets.size(); i++) {
            require(expected.get(i).equals(FileDigests.read(targets.get(i))), "invalid recovery metadata changed an output");
            require(Files.exists(PublicationJournal.claimPath(targets.get(i))), "lost recovery claim");
        }
    }

    private static void recoveryRefuses(Path inventory, List<Path> selected, String message) throws Exception {
        try {
            PublicationRecovery.recover(inventory, selected, true, false);
            throw new AssertionError("unexpected recovery for " + inventory);
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains(message)) throw expected;
        }
    }

    private static void renumberRecordedDevice(Path inventory, List<Path> targets) throws Exception {
        var record = properties(inventory);
        for (String name : record.stringPropertyNames()) {
            if (!name.endsWith(".fileKey")) continue;
            String key = record.getProperty(name);
            require(key.matches("\\(dev=[0-9a-f]+,ino=-?[0-9]+\\)"), "missing Linux device and inode identity");
            String replacement = key.startsWith("(dev=1,") ? "(dev=2," : "(dev=1,";
            record.setProperty(name, key.replaceFirst("^\\(dev=[0-9a-f]+,", replacement));
        }
        // A remount permits only the device component to change. Both negative cases preserve the journal and its claims.
        String identity = "file.0.new.fileKey";
        String key = record.getProperty(identity);
        require(key != null, "interruption fixture needs the installed file key");
        record.setProperty(identity, key.replaceFirst("ino=-?[0-9]+", key.endsWith("ino=1)") ? "ino=2" : "ino=1"));
        try (var stream = Files.newOutputStream(inventory)) { record.store(stream, null); }
        recoveryRefuses(inventory, targets, "divergent");
        record.setProperty(identity, key + " extra");
        try (var stream = Files.newOutputStream(inventory)) { record.store(stream, null); }
        recoveryRefuses(inventory, targets, "divergent");
        record.setProperty(identity, key);

        String digest = "file.0.new.sha256";
        String savedHash = record.getProperty(digest);
        record.setProperty(digest, "0".repeat(64));
        try (var stream = Files.newOutputStream(inventory)) { record.store(stream, null); }
        recoveryRefuses(inventory, targets, "divergent");
        record.setProperty(digest, savedHash);
        try (var stream = Files.newOutputStream(inventory)) { record.store(stream, null); }
    }

    private static void recoveryBoundaries(Path root, List<String> modes) throws Exception {
        Files.createDirectory(root);
        for (String mode : modes) {
            Path folder = Files.createDirectory(root.resolve(mode)).toRealPath();
            Path sourceFolder = mode.equals("split") ? Files.createDirectory(folder.resolve("other output directory")) : folder;
            Path original = Files.writeString(folder.resolve("original"), "keep input");
            var targets = List.of(folder.resolve("sidecar"), sourceFolder.resolve("source"));
            if (mode.equals("symlink")) {
                if (System.getProperty("os.name").startsWith("Windows")) continue;
                Files.createSymbolicLink(targets.get(0), Files.writeString(folder.resolve("saved-debug"), "prior symbols"));
            }
            if (mode.equals("changed-backup") || mode.equals("legacy-directory")) Files.writeString(targets.get(0), "old symbols");
            Files.writeString(targets.get(1), "old source");
            interruptGeneration(mode, folder, sourceFolder, original, targets);
            Path claim = PublicationJournal.claimPath(targets.get(0));
            Path otherClaim = PublicationJournal.claimPath(targets.get(1));
            Path inventory = Path.of(properties(claim).getProperty("inventory"));
            var record = properties(inventory);
            if (mode.equals("access")) {
                PublicationRecoveryAccessSmoke.interrupted(inventory, targets, original, claim, otherClaim);
            }
            if (mode.equals("held-lease")) {
                try (var channel = java.nio.channels.FileChannel.open(inventory.resolveSibling(PublicationJournal.LEASE),
                        java.nio.file.StandardOpenOption.WRITE); var lease = channel.lock()) {
                    recoveryRefuses(inventory, targets, "active");
                }
            }
            if (mode.equals("foreign-claim")) {
                Files.delete(otherClaim);
                Files.writeString(otherClaim, "foreign writer");
                recoveryRefuses(inventory, targets, "Another publication");
                require(Files.readString(otherClaim).equals("foreign writer") &&
                    Files.readString(targets.get(0)).equals("new sidecar"), "foreign claim or output changed");
                continue;
            }
            if (mode.equals("wrong-backup")) {
                record.setProperty("file.0.backup", original.toString());
                try (var output = Files.newOutputStream(inventory)) { record.store(output, null); }
                recoveryRefuses(inventory, targets, "private generation directory");
                require(Files.readString(original).equals("keep input") &&
                    Files.readString(targets.get(0)).equals("new sidecar"), "unexpected recovery destination accepted");
                continue;
            }
            if (mode.equals("changed-backup")) {
                Path backup = Path.of(record.getProperty("file.0.backup"));
                Files.writeString(backup, "external change");
                recoveryRefuses(inventory, targets, "Previous generation is unavailable");
                require(Files.readString(backup).equals("external change") &&
                    Files.readString(targets.get(0)).equals("new sidecar"), "divergent backup or output changed");
                continue;
            }
            if (mode.equals("divergent")) {
                Files.writeString(targets.get(1), "analyst edit");
                recoveryRefuses(inventory, targets, "divergent");
                require(Files.readString(targets.get(0)).equals("new sidecar") &&
                    Files.readString(targets.get(1)).equals("analyst edit") &&
                    Files.exists(claim) && Files.exists(otherClaim), "divergence led to a partial repair");
                continue;
            }
            if (mode.equals("partial-claims")) {
                Files.delete(otherClaim); // No installation occurred for this output.
            }
            if (mode.startsWith("legacy")) {
                legacyGeneration(mode, inventory, record, targets, claim, otherClaim);
                recoveryRefuses(inventory, targets, "Legacy journal");
            }
            if (mode.equals("committed")) PublicationJournal.createRecord(inventory.resolveSibling("committed")).close();
            if (mode.startsWith("legacy")) {
                var args = new ArrayList<>(List.of(recoveryArguments(inventory, targets, true)));
                args.add("--legacy-writer-stopped");
                PublicationRecovery.run(args.toArray(String[]::new));
            }
            else PublicationRecovery.recover(inventory, targets, true, false);
            if (mode.equals("committed")) {
                require(Files.readString(targets.get(0)).equals("new sidecar") &&
                    Files.readString(targets.get(1)).equals("new source"), "committed generation rolled back");
            }
            else if (mode.equals("legacy-directory")) {
                require(Files.readString(targets.get(0)).equals("old symbols") &&
                    Files.readString(targets.get(1)).equals("old source"), "old move-window state lost");
            }
            else {
                require(mode.equals("symlink") ? Files.isSymbolicLink(targets.get(0)) &&
                    Files.readSymbolicLink(targets.get(0)).equals(folder.resolve("saved-debug")) &&
                    Files.readString(targets.get(0)).equals("prior symbols") :
                    !Files.exists(targets.get(0), java.nio.file.LinkOption.NOFOLLOW_LINKS), "old sidecar state lost");
                require(Files.readString(targets.get(1)).equals("old source"), "old source lost");
            }
            require(!Files.exists(claim) && !Files.exists(otherClaim) && Files.readString(original).equals("keep input"),
                "retained claim or changed input");
            if (mode.equals("access")) {
                PublicationRecoveryAccessSmoke.interruptedClaimRelease(inventory, targets, claim);
            }
        }
    }

    private static void interruptGeneration(String mode, Path folder, Path sourceFolder, Path original,
            List<Path> targets) throws Exception {
        AssertionError stop = new AssertionError("stop publication");
        try {
            if (mode.equals("split")) {
                FixtureArtifactPairPublisher.publish(Files.writeString(folder.resolve("supplied-debug"), "new sidecar"),
                    targets.get(0), Files.writeString(sourceFolder.resolve("supplied-source"), "new source"),
                    targets.get(1), () -> { throw stop; });
                throw new AssertionError("pair publication ignored interruption");
            }
            CompanionArtifactPublisher.stageAndPublish(original, targets, stages -> {
                Files.writeString(stages.get(0), "new sidecar");
                Files.writeString(stages.get(1), "new source");
            }, () -> {}, () -> {}, index -> {
                if (index == (mode.equals("committed") ? 1 : 0)) throw stop;
            });
            throw new AssertionError("publication ignored interruption");
        }
        catch (AssertionError expected) { if (expected != stop) throw expected; }
    }

    private static void legacyGeneration(String mode, Path inventory, Properties record, List<Path> targets,
            Path claim, Path otherClaim) throws Exception {
        Process child = new ProcessBuilder(ProcessHandle.current().info().command().orElseThrow(), "-version")
            .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        require(child.waitFor(15, TimeUnit.SECONDS), "fixture child did not exit");
        String pid = Long.toString(child.pid());
        record.setProperty("version", "1");
        record.setProperty("pid", pid);
        var owner = properties(claim);
        owner.setProperty("pid", pid);
        for (Path owned : List.of(claim, otherClaim)) {
            if (mode.equals("legacy-directory")) {
                Files.delete(owned);
                if (Files.getFileAttributeView(owned, PosixFileAttributeView.class) != null) {
                    Files.createDirectory(owned, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
                }
                else WindowsRecoveryAccess.createDirectory(owned);
                owned = owned.resolve(PublicationJournal.OWNER);
                try (var channel = PublicationJournal.createRecord(owned)) {
                    owner.store(java.nio.channels.Channels.newOutputStream(channel), null);
                }
                continue;
            }
            try (var output = Files.newOutputStream(owned)) { owner.store(output, null); }
        }
        if (mode.equals("legacy-directory")) {
            Files.delete(inventory.resolveSibling(PublicationJournal.OWNER));
            // The old publisher had moved the old file to backup but had not moved its stage yet.
            Path stage = Files.createTempFile(targets.get(0).getParent(), inventory.getParent().getFileName() +
                "-stage-0-", ".staged");
            Files.delete(stage);
            Files.move(targets.get(0), stage);
            record.setProperty("file.0.stage", stage.toString());
        }
        try (var output = Files.newOutputStream(inventory)) { record.store(output, null); }
        Files.delete(inventory.resolveSibling(PublicationJournal.LEASE));
    }

    private static void legacyClaim(Path root) throws Exception {
        Files.createDirectory(root);
        Path target = root.toRealPath().resolve(NAMES.getFirst());
        Path claim = Files.createDirectory(PublicationJournal.claimPath(target));
        Path inventory = PublicationJournal.createDirectory(target.getParent())
            .resolve(PublicationJournal.INVENTORY);
        Properties legacy = new Properties();
        legacy.setProperty("file.0.claim", claim.toString());
        try (var out = Files.newOutputStream(inventory)) { legacy.store(out, null); }
        Path unrelated = PublicationJournal.createDirectory(target.getParent())
            .resolve(PublicationJournal.INVENTORY);
        Properties other = new Properties();
        other.setProperty("file.0.claim", PublicationJournal.claimPath(target.resolveSibling("other")).toString());
        other.setProperty("description", claim.toString());
        try (var out = Files.newOutputStream(unrelated)) { other.store(out, null); }
        Path malformed = PublicationJournal.createDirectory(target.getParent())
            .resolve(PublicationJournal.INVENTORY);
        Files.writeString(malformed, "file.0.claim=\\uZZZZ");
        Path oversized = PublicationJournal.createDirectory(target.getParent()).resolve(PublicationJournal.INVENTORY);
        try (var stream = Files.newOutputStream(oversized)) {
            legacy.store(stream, null);
            stream.write('#');
        }
        try (var file = new java.io.RandomAccessFile(oversized.toFile(), "rw")) {
            file.setLength(4 * 1024 * 1024 + 1);
        }
        Files.createDirectory(target.resolveSibling(".forge-generation-unrecorded"));
        String diagnostic = refusedLegacyClaim(target);
        require(diagnostic.contains(inventory.toString()) && !diagnostic.contains(unrelated.toString()) &&
            !diagnostic.contains(malformed.toString()) && !diagnostic.contains(oversized.toString()) && !diagnostic.contains("owner.properties"),
            "wrong recovery inventories selected: " + diagnostic);
        require(properties(inventory).equals(legacy) && properties(unrelated).equals(other) &&
            Files.readString(malformed).equals("file.0.claim=\\uZZZZ"), "retry modified prior recovery evidence");
        Files.delete(inventory);
        // Legacy discovery also rechecks the record after pinning the generation directory.
        Files.createDirectory(inventory);
        try {
            PublicationRecovery.readLegacyInventory(inventory);
            throw new AssertionError("accepted a directory as an inventory");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("Expected a regular inventory")) throw expected;
        }
        diagnostic = refusedLegacyClaim(target);
        require(diagnostic.contains("No matching recovery inventory") && diagnostic.contains(claim.toString()),
            "orphan claim lacked preservation instructions: " + diagnostic);
        Path owner = Files.writeString(claim.resolve("owner.properties"), "legacy owner");
        require(refusedLegacyClaim(target).contains(owner.toString()) && Files.readString(owner).equals("legacy owner"),
            "legacy owner was lost or omitted from retry instructions");
        require(Files.isDirectory(claim) && !Files.exists(target) && !Files.exists(target.resolveSibling(NAMES.get(1))),
            "retry removed the claim or published a partial generation");
    }

    private static void independentClaimCopy(Path selectedParent) throws Exception {
        // The public publisher resolves each existing parent before constructing the journal.
        Path root = Files.createDirectory(selectedParent).toRealPath();
        Path first = Files.writeString(root.resolve("image.dbg"), "existing sidecar");
        Path second = Files.writeString(root.resolve("image.dbg.c"), "existing source");
        Path directory = PublicationJournal.createDirectory(root);
        try (var journal = new PublicationJournal(directory)) {
            journal.backup(0, first);
            journal.backup(1, second);
            journal.prepare(new Properties(), List.of(first, second));
            Path claim = PublicationJournal.claimPath(first);
            Path independent = Files.copy(claim, root.resolve("copied-record"));
            Files.move(independent, claim, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            try {
                journal.release();
                throw new AssertionError("released an independently saved copy of the owner record");
            }
            catch (IOException expected) {
                if (!expected.getMessage().contains("claim changed")) throw expected;
            }
            require(Files.isRegularFile(claim) && !Files.isSameFile(claim, directory.resolve(PublicationJournal.OWNER)) &&
                Files.mismatch(claim, directory.resolve(PublicationJournal.OWNER)) == -1 &&
                !Files.exists(PublicationJournal.claimPath(second)) &&
                Files.readString(first).equals("existing sidecar") && Files.readString(second).equals("existing source"),
                "claim cleanup changed an independent save or the selected outputs");
        }
    }

    private static void interruptedWriterRelease(Path parent) throws Exception {
        Files.createDirectory(parent);
        for (String state : List.of("missing", "retained-copy", "retained-directory", "changed-pid", "missing-pid")) {
            Path root = Files.createDirectory(parent.resolve(state)).toRealPath();
            Path target = Files.writeString(root.resolve("image.dbg"), "keep symbols");
            Path source = Files.writeString(root.resolve("image.dbg.c"), "keep source");
            Path directory = PublicationJournal.createDirectory(root);
            Path owner = directory.resolve(PublicationJournal.OWNER);
            Path inventory = directory.resolve(PublicationJournal.INVENTORY);
            Path claim = PublicationJournal.claimPath(target);
            Path retained = directory.resolve("released-backup-0");
            try (var journal = new PublicationJournal(directory)) {
                journal.prepare(new Properties(), List.of(target, source));
                byte[] before = Files.readAllBytes(inventory);
                Files.delete(claim);
                switch (state) {
                    case "retained-copy" -> Files.copy(owner, retained);
                    case "retained-directory" -> Files.createDirectory(retained);
                    case "changed-pid", "missing-pid" -> {
                        Properties record = properties(owner);
                        if (state.equals("changed-pid")) record.setProperty("pid", "0");
                        else record.remove("pid");
                        try (var out = Files.newOutputStream(owner)) { record.store(out, null); }
                        Files.createLink(retained, owner);
                    }
                }
                try {
                    journal.release();
                    throw new AssertionError("accepted interrupted writer claim: " + state);
                }
                catch (IOException expected) {
                    String diagnostic = state.equals("missing-pid") ? "Missing recovery field pid" : "claim changed";
                    if (!expected.getMessage().contains(diagnostic)) throw expected;
                }
                switch (state) {
                    case "missing" -> require(!Files.exists(claim), "created a missing public claim");
                    case "retained-copy" -> require(Files.mismatch(claim, owner) == -1 &&
                        !Files.isSameFile(claim, owner), "lost the independent record");
                    case "retained-directory" -> require(Files.isDirectory(claim), "lost the retained directory");
                    default -> require(Files.isSameFile(claim, owner), "lost the changed owner record");
                }
                require(!Files.exists(retained) && java.util.Arrays.equals(before, Files.readAllBytes(inventory)) &&
                    Files.readString(target).equals("keep symbols") && Files.readString(source).equals("keep source"),
                    "writer release changed the inventory or outputs: " + state);
            }
        }
    }

    private static String refusedLegacyClaim(Path target) throws Exception {
        try {
            FixtureArtifactPairPublisher.stageAndPublish(target, target.resolveSibling(NAMES.get(1)),
                p -> Files.writeString(p, "sidecar"), p -> Files.writeString(p, "source"), () -> { });
            throw new AssertionError("export ignored an interrupted legacy claim");
        }
        catch (IOException expected) {
            return expected.getMessage();
        }
    }

    private static void splitDirectoryPair(Path root) throws Exception {
        Files.createDirectory(root);
        Path sources = Files.createDirectory(root.resolve("sources"));
        Path artifact = Files.writeString(root.resolve(NAMES.get(0)), "old symbols");
        Path source = Files.writeString(sources.resolve(NAMES.get(1)), "old source");
        for (boolean interrupt : List.of(true, false)) {
            Path artifactStage = Files.writeString(root.resolve("symbols.stage"), "new symbols");
            Path sourceStage = Files.writeString(sources.resolve("source.stage"), "new source");
            IOException stop = new IOException("interrupted before source install");
            try {
                FixtureArtifactPairPublisher.publish(artifactStage, artifact, sourceStage, source, () -> {
                    if (interrupt) throw stop;
                });
                require(!interrupt, "split-directory publication ignored interruption");
            }
            catch (IOException failure) {
                if (failure != stop || failure.getSuppressed().length != 0) throw failure;
            }
            String generation = interrupt ? "old" : "new";
            require(Files.readString(artifact).equals(generation + " symbols") &&
                Files.readString(source).equals(generation + " source"), "mixed split-directory generation");
            try (var all = Files.walk(root)) {
                require(all.count() == 4, "split-directory publication left recovery files");
            }
        }
    }

    private static void interruptedByError(Path root, boolean afterInstall) throws Exception {
        Files.createDirectory(root);
        Path original = Files.writeString(root.resolve("input"), "original");
        List<Path> targets = NAMES.stream().map(root::resolve).toList();
        for (Path target : targets) Files.writeString(target, "old " + target.getFileName());
        Path claim = PublicationJournal.claimPath(targets.getFirst());
        AssertionError failure = new AssertionError("simulated fatal installation error");
        try {
            CompanionArtifactPublisher.stageAndPublish(original, targets, stages -> {
                for (int i = 0; i < stages.size(); i++) Files.writeString(stages.get(i), "new " + NAMES.get(i));
            }, () -> {
                if (!afterInstall && Files.exists(claim)) throw failure;
            }, () -> { }, index -> { if (index == 0 && afterInstall) throw failure; });
            throw new AssertionError("publication swallowed the installation error");
        }
        catch (AssertionError observed) { if (observed != failure) throw observed; }
        Path inventory = Path.of(properties(claim).getProperty("inventory"));
        Properties record = properties(inventory);
        require(!Files.exists(inventory.resolveSibling("committed")), "incomplete publication marked committed");
        refuseCompetingPair(root);
        for (int i = 0; i < targets.size(); i++) {
            boolean installed = i == 0 && afterInstall;
            String prefix = "file." + i;
            Path old = installed ? Path.of(record.getProperty(prefix + ".backup")) : targets.get(i);
            Path next = installed ? targets.get(i) : Path.of(record.getProperty(prefix + ".stage"));
            require(Files.readString(old).equals("old " + NAMES.get(i)) &&
                Files.readString(next).equals("new " + NAMES.get(i)), "fatal error discarded a generation");
        }
        require(Files.readString(original).equals("original"), "fatal error changed the original");
    }

    private static void refuseCompetingPair(Path root) throws Exception {
        root = root.toRealPath();
        try {
            FixtureArtifactPairPublisher.stageAndPublish(root.resolve(NAMES.get(0)), root.resolve(NAMES.get(1)),
                path -> Files.writeString(path, "competitor sidecar"), path -> Files.writeString(path, "competitor source"),
                () -> { });
            throw new AssertionError("competing writer replaced a claimed generation");
        }
        catch (IOException expected) {
            require(expected.getMessage().contains(PublicationJournal.claimPath(root.resolve(NAMES.get(0))).toString()) ||
                expected.getMessage().contains(PublicationJournal.claimPath(root.resolve(NAMES.get(1))).toString()),
                "missing recovery location: " + expected);
        }
    }

    private static Path classes(Class<?> type) throws Exception {
        return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
    }

    static Properties properties(Path file) throws IOException {
        Properties result = new Properties();
        try (var input = Files.newInputStream(file)) { result.load(input); }
        return result;
    }

    private static void await(Path file) throws Exception {
        long started = System.nanoTime();
        while (!Files.exists(file)) {
            if (System.nanoTime() - started > TimeUnit.SECONDS.toNanos(30)) throw new IOException("timed out waiting for " + file);
            Thread.sleep(20);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
