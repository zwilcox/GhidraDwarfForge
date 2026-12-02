package ghidradwarfforge.output;

import com.google.gson.GsonBuilder;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.win32.StdCallLibrary;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CancellationException;

/** Actual store/host integration in an isolated JVM, using exclusively owned files. */
public final class WindowsAttachmentHostSmoke {
    private static int checks;

    // Same pinned CreateFileW/CloseHandle signatures as WindowsFileRename's
    // native-first contract. This owned test handle omits FILE_SHARE_DELETE.
    private interface Kernel extends StdCallLibrary {
        Pointer CreateFileW(WString path, int access, int share, Pointer security,
            int disposition, int flags, Pointer template);
        int CloseHandle(Pointer handle);
    }
    private static final class SharingLock implements AutoCloseable {
        private final Kernel kernel = Native.load("kernel32", Kernel.class);
        private final Pointer handle;
        SharingLock(Path path) throws IOException {
            handle = kernel.CreateFileW(new WString("\\\\?\\" + path.toAbsolutePath()), 0x80, 3, null, 3, 0x00200000, null);
            if (handle == null || Pointer.nativeValue(handle) == -1L) {
                throw new IOException("owned sharing-lock open failed: " + Native.getLastError());
            }
        }
        @Override public void close() throws IOException {
            if (kernel.CloseHandle(handle) == 0) throw new IOException("owned sharing-lock close failed: " + Native.getLastError());
        }
    }

    public static void main(String[] args) throws Exception {
        if (!System.getProperty("os.name").startsWith("Windows")) throw new IllegalStateException("requires Windows");
        if (args.length != 1) throw new IllegalArgumentException("fresh evidence directory required");
        Path root = Files.createDirectory(Path.of(args[0]).toAbsolutePath());
        var facts = new LinkedHashMap<String, Object>();
        try (var privilege = new WindowsFileSecurityProbe.OwnPrivilege(true)) {
            var host = new WindowsAttachmentHost();
            var metadata = new WindowsAttachmentMetadata();
            sameContentReplacement(root, host, facts);
            publishToReusedName(root, host, facts);
            Path target = root.resolve("original target");
            Path stageParent = Files.createDirectory(root.resolve("owned stage"));
            Path stage = stageParent.resolve("candidate");
            Files.writeString(target, "original complete executable sentinel", StandardOpenOption.CREATE_NEW);
            Files.writeString(stage, "different complete candidate sentinel with a different length", StandardOpenOption.CREATE_NEW);
            // Creation in adjacent calls can produce identical Windows timestamps.
            // Different contents/lengths are not preservation metadata: make the
            // metadata-refusal precondition explicit before observing either file.
            Files.setLastModifiedTime(target, FileTime.fromMillis(1_700_000_000_000L));
            Files.setLastModifiedTime(stage, FileTime.fromMillis(1_700_000_060_000L));
            var original = AttachmentFileStore.observe(target, host, () -> false);
            var unpreparedStage = AttachmentFileStore.observe(stage, host, () -> false);
            var originalMetadata = metadata.inspect(target, () -> false);
            require(!metadata.inspect(stage, () -> false).preservation().equals(originalMetadata.preservation()),
                "metadata-refusal fixture has identical preservation metadata");
            facts.put("original", original);
            facts.put("originalMetadata", originalMetadata);
            var backup = AttachmentFileStore.backup(original, root.resolve("retained backup"), host, () -> false);
            facts.put("backup", backup);
            require(!backup.fingerprint().identity().equals(original.fingerprint().identity()), "backup aliases original");
            require(backup.digest().sha256().equals(original.digest().sha256()), "backup bytes differ");
            reject(() -> AttachmentFileStore.backup(original, backup.path(), host, () -> false), "exists");
            AttachmentFileStore.unchanged(original, host, () -> false);
            AttachmentFileStore.unchanged(backup, host, () -> false);

            reject(() -> host.replaceAtomic(stage, target), "would change metadata");
            AttachmentFileStore.unchanged(original, host, () -> false);
            AttachmentFileStore.unchanged(unpreparedStage, host, () -> false);
            try (var channel = FileChannel.open(stage, StandardOpenOption.WRITE)) {
                host.preserveMetadata(target, original.fingerprint(), stage);
                channel.force(true);
            }
            host.syncDirectory(stageParent);
            var candidate = AttachmentFileStore.observe(stage, host, () -> false);
            facts.put("candidate", candidate);
            facts.put("candidateMetadata", metadata.inspect(stage, () -> false));
            try {
                AttachmentTargetStore.replace(original, candidate, host, () -> true);
                throw new AssertionError("cancelled replacement succeeded");
            }
            catch (CancellationException expected) { checks++; }
            AttachmentFileStore.unchanged(original, host, () -> false);
            AttachmentFileStore.unchanged(candidate, host, () -> false);
            // Windows opens a real handle without FILE_SHARE_DELETE. Metadata
            // reads remain possible, but replacing its directory entry must fail.
            try (var lock = new SharingLock(target)) {
                try {
                    AttachmentTargetStore.replace(original, candidate, host, () -> false);
                    throw new AssertionError("sharing-locked target was replaced");
                }
                catch (AttachmentTargetStore.ReplacementFailure expected) {
                    Throwable reason = expected;
                    boolean sharingViolation = false;
                    while (reason != null) {
                        sharingViolation |= reason.getMessage() != null &&
                            (reason.getMessage().contains("FileRenameInfo failed (error=32)") ||
                             reason.getMessage().contains("FileRenameInfo failed (error=5)"));
                        reason = reason.getCause();
                    }
                    require(sharingViolation, "replacement failed for an unrelated reason: " + expected);
                    facts.put("sharingLockRefusal", expected.toString());
                }
                AttachmentFileStore.unchanged(original, host, () -> false);
                AttachmentFileStore.unchanged(candidate, host, () -> false);
                AttachmentFileStore.unchanged(backup, host, () -> false);
            }
            var installed = AttachmentTargetStore.replace(original, candidate, host, () -> false);
            require(installed.digest().sha256().equals(candidate.digest().sha256()), "installed bytes differ");
            require(installed.fingerprint().equals(candidate.fingerprint()), "installed metadata or identity differs");
            require(!Files.exists(stage), "stage remains after replacement");
            facts.put("installed", installed);
            facts.put("installedMetadata", metadata.inspect(target, () -> false));
            AttachmentFileStore.unchanged(backup, host, () -> false);
            var restored = AttachmentTargetStore.restore(installed, backup, root.resolve("owned restore"), host, () -> false);
            require(restored.digest().sha256().equals(original.digest().sha256()), "restore bytes differ");
            require(restored.fingerprint().metadataSha256().equals(original.fingerprint().metadataSha256()), "restore metadata differs");
            require(!restored.fingerprint().identity().equals(backup.fingerprint().identity()), "restore consumed backup");
            AttachmentFileStore.unchanged(backup, host, () -> false);
            facts.put("restored", restored);
            facts.put("restoredMetadata", metadata.inspect(target, () -> false));
            facts.put("directory", host.directoryIdentity(root));
            facts.put("contract", host.contract());
            facts.put("durability", host.durability());
            // Receipt-store fixture only: these sentinel files are not an ELF
            // export or validator approval. Test phase updates and native metadata.
            var claims = new LinkedHashMap<String, AttachmentReceipt.Artifact>();
            claims.put("targetBefore", original.artifact());
            var afterArtifact = installed.artifact();
            claims.put("targetAfter", afterArtifact);
            claims.put("originalBackup", backup.artifact());
            for (String role : new String[] { "sidecar", "source", "exportReport", "validationEvidence" }) {
                Path file = root.resolve("receipt-fixture-" + role);
                Files.writeString(file, "receipt-store fixture " + role, StandardOpenOption.CREATE_NEW);
                claims.put(role, AttachmentFileStore.observe(file, host, () -> false).artifact());
            }
            Path receiptPath = root.resolve("receipt-store-only.json");
            var receipt = new AttachmentReceipt(UUID.randomUUID().toString(), AttachmentReceipt.Mode.INITIAL,
                AttachmentReceipt.Phase.PREPARED, receiptPath.toString(), "owned-append-v1",
                host.contract(), host.durability(), 0, claims, null);
            var prepared = AttachmentReceiptStore.prepare(receiptPath, receipt, host, () -> false);
            var receiptMetadata = metadata.inspect(receiptPath, () -> false);
            var committed = AttachmentReceiptStore.advance(prepared, AttachmentReceipt.Phase.COMMITTED, null, host, () -> false);
            require(committed.fingerprint().metadataSha256().equals(prepared.fingerprint().metadataSha256()),
                "receipt update changed preservation metadata");
            require(!committed.fingerprint().identity().equals(prepared.fingerprint().identity()), "receipt did not replace owned stage");
            require(metadata.inspect(receiptPath, () -> false).preservation().equals(receiptMetadata.preservation()),
                "receipt update changed raw security descriptor");
            require(AttachmentReceiptStore.read(receiptPath, host, () -> false).equals(committed), "receipt readback differs");
            facts.put("receiptStoreOnly", Map.of("prepared", prepared, "committed", committed));
            var observer = new WindowsFileMetadata();
            for (int i = 0; i < 32; i++) host.inspect(target);
            long handles = observer.processHandleCount();
            for (int i = 0; i < 128; i++) {
                require(host.inspect(target).equals(restored.fingerprint()), "repeated host fingerprint changed");
                require(observer.processHandleCount() == handles, "host inspection leaked handles");
            }
            facts.put("handleCycles", 128);
            facts.put("handleCount", handles);
        }
        try (var privilege = new WindowsFileSecurityProbe.OwnPrivilege(false)) {
            var host = new WindowsAttachmentHost();
            try {
                host.inspect(root.resolve("original target"));
                throw new AssertionError("complete metadata accepted without security privilege");
            }
            catch (IOException expected) {
                require(expected.getMessage().contains("error=1314"), "unexpected missing-privilege refusal: " + expected);
                facts.put("missingPrivilege", expected.getMessage());
            }
        }
        facts.put("checks", checks);
        facts.put("scope", "Native Host with backup/replace/restore stores; not public attachment or power-loss recovery acceptance");
        var json = new GsonBuilder().registerTypeHierarchyAdapter(Path.class,
            (com.google.gson.JsonSerializer<Path>) (value, type, context) -> new com.google.gson.JsonPrimitive(value.toString()))
            .setPrettyPrinting().create();
        Files.writeString(root.resolve("result.json"), json.toJson(facts),
            StandardOpenOption.CREATE_NEW);
        System.out.println("windows-attachment-host=PASS checks=" + checks);
    }

    private static void publishToReusedName(Path root, WindowsAttachmentHost host,
            Map<String, Object> facts) throws IOException {
        Path stage = Files.writeString(root.resolve("timestamp stage"), "staged data", StandardOpenOption.CREATE_NEW);
        Path target = Files.writeString(root.resolve("timestamp target"), "prior data", StandardOpenOption.CREATE_NEW);
        Files.setAttribute(stage, "basic:creationTime", FileTime.fromMillis(1_700_000_000_000L));
        Files.setAttribute(target, "basic:creationTime", FileTime.fromMillis(1_600_000_000_000L));
        var before = AttachmentFileStore.observe(stage, host, () -> false);
        Files.delete(target);
        host.publishNew(stage, target);
        var after = AttachmentFileStore.observe(target, host, () -> false);
        require(Files.notExists(stage) && after.digest().equals(before.digest()) &&
            after.fingerprint().equals(before.fingerprint()), "reused destination changed the stage");
        facts.put("reusedDestination", after);
    }

    private static void sameContentReplacement(Path root, WindowsAttachmentHost host,
            Map<String, Object> facts) throws IOException {
        Path target = Files.writeString(root.resolve("identity target"), "unchanged bytes",
            StandardOpenOption.CREATE_NEW);
        var original = AttachmentFileStore.observe(target, host, () -> false);
        var replacement = AttachmentFileStore.backup(original, root.resolve("identity replacement"), host, () -> false);
        var candidate = AttachmentFileStore.backup(original, root.resolve("identity candidate"), host, () -> false);
        Path retained = Files.move(target, root.resolve("identity retained"));
        Files.move(replacement.path(), target);
        var current = AttachmentFileStore.observe(target, host, () -> false);
        require(current.digest().equals(original.digest()), "identity fixture changed bytes");
        require(Files.getLastModifiedTime(target).equals(Files.getLastModifiedTime(retained)),
            "identity fixture changed modification time");
        require(current.fingerprint().metadataSha256().equals(original.fingerprint().metadataSha256()),
            "identity fixture changed preservation metadata");
        require(!current.fingerprint().identity().equals(original.fingerprint().identity()),
            "native host missed replaced identity");
        reject(() -> AttachmentFileStore.unchanged(original, host, () -> false), "no longer matches its observation");
        reject(() -> AttachmentTargetStore.replace(original, candidate, host, () -> false), "no longer matches its observation");
        AttachmentFileStore.unchanged(current, host, () -> false);
        AttachmentFileStore.unchanged(candidate, host, () -> false);
        require(Files.readString(retained).equals("unchanged bytes"), "retained original changed");
        facts.put("sameContentIdentityRefusal", Map.of("original", original, "replacement", current,
            "candidate", candidate, "retained", retained));
    }

    @FunctionalInterface private interface Action { void run() throws IOException; }
    private static void reject(Action action, String reason) throws IOException {
        try { action.run(); throw new AssertionError("accepted " + reason); }
        catch (IOException expected) {
            require(expected.getMessage().contains(reason), "unexpected refusal: " + expected);
        }
    }
    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
        checks++;
    }
}
