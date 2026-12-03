package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashMap;
import java.util.concurrent.CancellationException;

/** Recovery selection/claims admission only, with no native authority or mutation. */
public final class AttachmentRecoveryInvocationSmoke {
    private static int checks;

    public static void main(String[] args) throws Exception {
        if (args.length == 0 && !UnicodeFileSystemFixture.available()) return;
        Path selectedRoot = Files.createTempDirectory("forge-recovery-invocation-λ ");
        // Production receipts record resolved host paths. Windows temp paths
        // may arrive via RUNNER~1; preserve that selection spelling below, but
        // never fabricate a noncanonical production receipt from it.
        Path root = selectedRoot.toRealPath();
        try {
            for (var mode : AttachmentReceipt.Mode.values()) {
                Path directory = Files.createDirectory(root.resolve(mode.name()));
                var template = AttachmentProtocolSmoke.fixture(mode);
                var artifacts = new HashMap<String, AttachmentReceipt.Artifact>();
                var paths = new HashMap<String, Path>();
                for (var entry : template.files().entrySet()) {
                    Path selected = directory.resolve(entry.getKey());
                    paths.put(entry.getKey(), selected);
                    if (!entry.getKey().equals("targetAfter")) Files.writeString(selected, entry.getKey());
                    var old = entry.getValue();
                    artifacts.put(entry.getKey(), new AttachmentReceipt.Artifact(directory.resolve(
                        entry.getKey().equals("targetAfter") ? "targetBefore" : entry.getKey()).toString(),
                        old.sha256(), old.bytes(), old.identity(), old.metadataSha256()));
                }
                for (String role : new String[] {"receipt", "recoveryReceipt", "restoreImage"}) paths.put(role, directory.resolve(role));
                var prepared = new AttachmentReceipt(template.operationId(), mode, AttachmentReceipt.Phase.PREPARED,
                    paths.get("receipt").toString(), template.backend(), template.hostContract(), template.durability(),
                    template.debuglinkCrc32(), artifacts, null);
                selectionBoundaries(paths, directory);
                for (var phase : new AttachmentReceipt.Phase[] {AttachmentReceipt.Phase.PREPARED, AttachmentReceipt.Phase.COMMITTED}) {
                    var record = phase == AttachmentReceipt.Phase.PREPARED ? prepared : prepared.advance(phase, null);
                    Files.writeString(paths.get("receipt"), record.toJson());
                    var invocation = new AttachmentRecoveryInvocation(paths, FileDigests.read(paths.get("receipt"), () -> false).sha256());
                    String json = invocation.toJson();
                    equal(invocation, read(json));
                    var transaction = invocation.transaction(() -> false);
                    equal(prepared, transaction.prepared());
                    var originalSelections = new HashMap<String, Path>();
                    for (var entry : paths.entrySet()) {
                        originalSelections.put(entry.getKey(), selectedRoot.resolve(root.relativize(entry.getValue())));
                    }
                    equal(prepared, new AttachmentRecoveryInvocation(originalSelections,
                        invocation.receiptSha256()).transaction(() -> false).prepared());
                    Path requestFile = directory.resolve("request.json");
                    Files.writeString(requestFile, json);
                    invocation.preflight(transaction, requestFile).recheck();
                    checks++;
                    deferredCandidatePreview(invocation, requestFile, directory);
                    rejects(() -> invocation.preflight(transaction, paths.get("targetBefore")));
                    var aliases = new HashMap<>(paths);
                    aliases.put("targetAfter", paths.get("targetBefore"));
                    var aliased = new AttachmentRecoveryInvocation(aliases, invocation.receiptSha256());
                    rejects(() -> aliased.preflight(aliased.transaction(() -> false), requestFile));
                    aliases.put("source", directory.resolve("wrong-source"));
                    rejects(() -> new AttachmentRecoveryInvocation(aliases, invocation.receiptSha256()).transaction(() -> false));
                    rejects(() -> new AttachmentRecoveryInvocation(paths, "0".repeat(64)).transaction(() -> false));
                    for (String invalid : new String[] {
                            json.replace("\"schemaVersion\":1", "\"schemaVersion\":2"),
                            json.replace("\"schemaVersion\":1", "\"schemaVersion\":\"1\""),
                            json.replace("\"RECOVER\"", "\"ATTACH\""),
                            json.replaceFirst("\\{", "{\"operation\":\"RECOVER\","),
                            json.replaceFirst("\\{", "{\"elevate\":1,"),
                            json.replace("\"receiptSha256\":", "\"unknown\":"),
                            json.replace("\"paths\":{", "\"paths\":{\"extra\":\"/unused\","),
                            json.replace("\"paths\":{", "\"paths\":{\"targetBefore\":0,"),
                            json.replace("\"targetBefore\":\"", "\"targetBefore\":\"relative"),
                            json + "{}", "\ufeff" + json, json + " ".repeat(256 * 1024)}) rejects(() -> read(invalid));
                    var cancelled = new ClosingInput(json);
                    try { AttachmentRecoveryInvocation.read(cancelled, () -> true); throw new AssertionError("ignored cancellation"); }
                    catch (CancellationException expected) { checks++; }
                    equal(true, cancelled.closed);
                    var malformed = new ClosingInput("{}");
                    rejects(() -> AttachmentRecoveryInvocation.read(malformed, () -> false));
                    equal(true, malformed.closed);
                    equal(record.toJson(), Files.readString(paths.get("receipt")));
                    equal(false, Files.exists(paths.get("recoveryReceipt")));
                    equal(false, Files.exists(paths.get("restoreImage")));
                    transactionBoundaries(invocation, record, directory);
                    Files.writeString(paths.get("receipt"), prepared.advance(AttachmentReceipt.Phase.ROLLED_BACK, "test-only").toJson());
                    var terminal = new AttachmentRecoveryInvocation(paths, FileDigests.read(paths.get("receipt"), () -> false).sha256());
                    rejects(() -> terminal.transaction(() -> false));
                }
            }
            System.out.println("attachment-recovery-invocation-smoke=PASS checks=" + checks + " admission-only=true");
        }
        finally {
            try (var paths = Files.walk(root)) {
                for (var path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    private static void selectionBoundaries(java.util.Map<String, Path> paths, Path directory) throws Exception {
        int before = checks;
        String sha = "a".repeat(64);
        String committed = "b".repeat(64);
        for (String bad : new String[] {null, "", "a".repeat(63), "a".repeat(65), "A".repeat(64), "g".repeat(64)}) {
            rejectsMessage(() -> new AttachmentRecoveryInvocation(paths, bad, committed),
                "recovery requires every explicit role and the selected receipt SHA-256");
            rejectsMessage(() -> new AttachmentRecoveryInvocation(paths, sha, bad),
                "recovery requires every explicit role and the selected receipt SHA-256");
        }
        for (String role : paths.keySet()) {
            var missing = new HashMap<>(paths);
            missing.remove(role);
            rejectsMessage(() -> new AttachmentRecoveryInvocation(missing, sha, committed),
                "recovery requires every explicit role and the selected receipt SHA-256");
        }
        var unrelated = new HashMap<>(paths);
        unrelated.put("unrecognized", directory.resolve("unused"));
        rejectsMessage(() -> new AttachmentRecoveryInvocation(unrelated, sha, committed),
            "recovery requires every explicit role and the selected receipt SHA-256");
        var valid = new AttachmentRecoveryInvocation(paths, sha, committed);
        equal(true, valid.acceptsReceiptSha256(sha));
        equal(true, valid.acceptsReceiptSha256(committed));
        equal(false, valid.acceptsReceiptSha256("c".repeat(64)));
        equal(false, valid.acceptsReceiptSha256(null));
        equal(valid, read(valid.toJson()));

        // These are transport inputs, never paths to create on the host filesystem.
        String prefix = directory.toString() + java.io.File.separator;
        var boundary = new HashMap<>(paths);
        Path maximum = Path.of(prefix + "x".repeat(16384 - prefix.length()));
        boundary.put("source", maximum);
        var accepted = new AttachmentRecoveryInvocation(boundary, sha, committed);
        equal(maximum, read(accepted.toJson()).paths().get("source"));
        boundary.put("source", Path.of(maximum.toString() + "x"));
        rejectsMessage(() -> new AttachmentRecoveryInvocation(boundary, sha, committed),
            "recovery selections require bounded absolute paths");
        boundary.put("source", Path.of("relative-source"));
        rejectsMessage(() -> new AttachmentRecoveryInvocation(boundary, sha, committed),
            "recovery selections require bounded absolute paths");
        var oversized = new HashMap<String, Path>();
        for (String role : paths.keySet()) {
            oversized.put(role, directory.resolve(role + "λ".repeat(15000)));
        }
        var boundedStrings = new AttachmentRecoveryInvocation(oversized, sha, committed);
        rejectsMessage(boundedStrings::toJson, "recovery request exceeds transport limit");
        System.out.println("recovery-selection-boundaries=PASS checks=" + (checks - before));
    }

    private static void transactionBoundaries(AttachmentRecoveryInvocation invocation,
            AttachmentReceipt record, Path directory) throws Exception {
        int before = checks;
        Path receipt = invocation.paths().get("receipt");
        byte[] original = Files.readAllBytes(receipt);
        var differentRoles = new HashMap<>(invocation.paths());
        for (String role : new String[] {"previousReceipt", "previousSidecar", "previousSource", "priorTargetBackup"}) {
            if (record.mode() == AttachmentReceipt.Mode.INITIAL) differentRoles.put(role, directory.resolve(role));
            else differentRoles.remove(role);
        }
        var mismatch = new AttachmentRecoveryInvocation(differentRoles, invocation.receiptSha256());
        rejectsMessage(() -> mismatch.transaction(() -> false),
            "selected recovery roles or receipt path differ from the recorded operation");

        Path copied = Files.write(directory.resolve("receipt-copy.json"), original);
        var otherReceipt = new HashMap<>(invocation.paths());
        otherReceipt.put("receipt", copied);
        var moved = new AttachmentRecoveryInvocation(otherReceipt, invocation.receiptSha256());
        rejectsMessage(() -> moved.transaction(() -> false),
            "selected recovery roles or receipt path differ from the recorded operation");
        equal(record.toJson(), Files.readString(copied));
        Files.delete(copied);

        // A valid recovery receipt cannot become the starting point of another normal recovery.
        var artifact = new AttachmentReceipt.Artifact(directory.resolve("prior-receipt.json").toString(),
            invocation.receiptSha256(), original.length, "prior-receipt-identity", "c".repeat(64));
        var prepared = record.phase() == AttachmentReceipt.Phase.PREPARED ? record :
            new AttachmentReceipt(record.operationId(), record.mode(), AttachmentReceipt.Phase.PREPARED,
                record.receiptPath(), record.backend(), record.hostContract(), record.durability(),
                record.debuglinkCrc32(), record.files(), null);
        Files.writeString(receipt, prepared.forRecovery(record.receiptPath(), artifact, null).toJson());
        var recursive = new AttachmentRecoveryInvocation(invocation.paths(), FileDigests.read(receipt, () -> false).sha256());
        rejectsMessage(() -> recursive.transaction(() -> false),
            "select a normal interrupted PREPARED or COMMITTED receipt");
        Files.write(receipt, original);
        equal(record.toJson(), Files.readString(receipt));
        equal(prepared, invocation.transaction(() -> false).prepared());
        equal(false, Files.exists(invocation.paths().get("recoveryReceipt")));
        equal(false, Files.exists(invocation.paths().get("restoreImage")));
        System.out.println("recovery-transaction-boundaries=PASS checks=" + (checks - before));
    }

    private static void deferredCandidatePreview(AttachmentRecoveryInvocation original,
            Path requestFile, Path directory) throws Exception {
        Path obstruction = Files.writeString(directory.resolve("candidate-parent-file"), "not a directory");
        try {
            checkDeferredCandidate(original, requestFile, obstruction.resolve("candidate"));
        }
        finally { Files.delete(obstruction); }
        if (Files.getFileAttributeView(directory, java.nio.file.attribute.PosixFileAttributeView.class) != null) {
            Path privateDirectory = Files.createDirectory(directory.resolve("private-candidate-directory"));
            var permissions = Files.getPosixFilePermissions(privateDirectory);
            Path candidate = Files.writeString(privateDirectory.resolve("candidate.elf"), "private candidate");
            try {
                Files.setPosixFilePermissions(privateDirectory, java.util.Set.of());
                if (Files.isReadable(candidate)) {
                    System.out.println("private candidate permission-denial check skipped: this account can read through mode 000");
                }
                else checkDeferredCandidate(original, requestFile, candidate);
            }
            finally {
                Files.setPosixFilePermissions(privateDirectory, permissions);
                Files.delete(candidate);
                Files.delete(privateDirectory);
            }
        }
        Files.writeString(requestFile, original.toJson());
    }

    private static void checkDeferredCandidate(AttachmentRecoveryInvocation original,
            Path requestFile, Path candidate) throws Exception {
        var paths = new HashMap<>(original.paths());
        paths.put("targetAfter", candidate);
        var invocation = new AttachmentRecoveryInvocation(paths, original.receiptSha256(), original.committedReceiptSha256());
        Files.writeString(requestFile, invocation.toJson());
        String targetBefore = FileDigests.read(paths.get("targetBefore"), () -> false).sha256();
        var transaction = invocation.transaction(() -> false);
        invocation.preview(transaction, requestFile).recheck();
        checks++;
        rejects(() -> invocation.preflight(transaction, requestFile));
        String hash = FileDigests.read(requestFile, () -> false).sha256();
        var output = new java.io.ByteArrayOutputStream();
        equal(0, AttachmentHelper.run(new String[] {"--recover", "--preview", "--request", requestFile.toString(),
            "--request-sha256", hash}, () -> false, new java.io.PrintStream(output)));
        var response = com.google.gson.JsonParser.parseString(output.toString(StandardCharsets.UTF_8)).getAsJsonObject();
        equal("PREVIEW", response.get("outcome").getAsString());
        equal("targetAfter", response.getAsJsonArray("deferredPathChecks").get(0).getAsString());
        output.reset();
        equal(1, AttachmentHelper.run(new String[] {"--recover", "--confirm-target-change", "--request",
            requestFile.toString(), "--request-sha256", hash}, () -> false, new java.io.PrintStream(output)));
        equal("FAILED", com.google.gson.JsonParser.parseString(output.toString(StandardCharsets.UTF_8))
            .getAsJsonObject().get("outcome").getAsString());
        equal(targetBefore, FileDigests.read(paths.get("targetBefore"), () -> false).sha256());
        equal(false, Files.exists(paths.get("recoveryReceipt")));
        equal(false, Files.exists(paths.get("restoreImage")));
        equal(original.receiptSha256(), FileDigests.read(paths.get("receipt"), () -> false).sha256());
    }

    private static AttachmentRecoveryInvocation read(String value) throws IOException {
        return AttachmentRecoveryInvocation.read(new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8)), () -> false);
    }
    private static final class ClosingInput extends ByteArrayInputStream {
        boolean closed;
        ClosingInput(String text) { super(text.getBytes(StandardCharsets.UTF_8)); }
        @Override public void close() throws IOException { closed = true; super.close(); }
    }
    @FunctionalInterface private interface Action { void run() throws Exception; }
    private static void rejects(Action action) throws Exception {
        try { action.run(); throw new AssertionError("invalid recovery accepted"); }
        catch (IOException | IllegalArgumentException expected) { checks++; }
    }
    private static void rejectsMessage(Action action, String message) throws Exception {
        try { action.run(); throw new AssertionError("accepted invalid recovery: " + message); }
        catch (IOException | IllegalArgumentException expected) { equal(message, expected.getMessage()); }
    }
    private static void equal(Object expected, Object actual) {
        if (!expected.equals(actual)) throw new AssertionError("expected " + expected + " but got " + actual);
        checks++;
    }
}
