package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CancellationException;

/** Transport/path admission only; no host privileges, validators or target mutation. */
public final class AttachmentInvocationSmoke {
    private static int checks;

    public static void main(String[] args) throws Exception {
        if (args.length == 0 && !UnicodeFileSystemFixture.available()) return;
        Path root = Files.createTempDirectory("forge-invocation-λ ");
        try {
            transportBoundaries(root);
            for (String name : new String[] { "target", "sidecar", "source", "exportReport", "previousReceipt",
                    "previousSidecar", "previousSource", "retainedBackup", "helper", "readelf", "llvm", "strict" }) {
                Files.writeString(root.resolve(name), "owned sentinel " + name);
            }
            var tools = new HashMap<String, Path>();
            for (String name : new String[] { "helper", "readelf", "llvm", "strict" }) tools.put(name, root.resolve(name));
            for (boolean refresh : new boolean[] { false, true }) {
                var prior = refresh ? new AttachmentOperation.Refresh(root.resolve("previousReceipt"),
                    root.resolve("previousSidecar"), root.resolve("previousSource"), root.resolve("prior.backup")) : null;
                var request = new AttachmentOperation.Request(root.resolve("target"), root.resolve("sidecar"), root.resolve("source"),
                    root.resolve("exportReport"), root.resolve(refresh ? "retainedBackup" : "original.backup"),
                    root.resolve("validation.json"), root.resolve("receipt.json"), root.resolve("recovery.json"), root.resolve("restore"), prior);
                var invocation = new AttachmentInvocation(request, tools, root.resolve("saved-recovery.json"));
                String json = invocation.toJson();
                equal(invocation, read(json));
                equal(json, read(json).toJson());
                Path transport = root.resolve(refresh ? "refresh.json" : "initial.json");
                Files.writeString(transport, json);
                equal(invocation, AttachmentInvocation.read(transport, () -> false));
                var before = snapshot(root);
                invocation.preflight(transport).recheck();
                rejects(() -> new AttachmentInvocation(request, tools, transport).preflight(transport));
                rejects(() -> new AttachmentInvocation(request, tools, request.source()).preflight(transport));
                equal(before, snapshot(root));
                rejects(() -> invocation.preflight(root.resolve("source")));
                equal(before, snapshot(root));
                var aliases = new HashMap<>(tools);
                aliases.put("helper", root.resolve("target"));
                rejects(() -> new AttachmentInvocation(request, aliases, root.resolve("saved-recovery.json")).preflight(transport));
                Path link = root.resolve("tool-link-" + refresh);
                Files.createLink(link, root.resolve("target"));
                aliases.put("helper", link);
                rejects(() -> new AttachmentInvocation(request, aliases, root.resolve("saved-recovery.json")).preflight(transport));
                Files.delete(link);
                equal(before, snapshot(root));
                aliases.put("helper", Path.of("relative-tool"));
                rejects(() -> new AttachmentInvocation(request, aliases, root.resolve("saved-recovery.json")));
                aliases.put("helper", root.resolve("x".repeat(16384)));
                rejects(() -> new AttachmentInvocation(request, aliases, root.resolve("saved-recovery.json")));
                rejects(() -> AttachmentInvocation.read(root, () -> false));
                malformed(json);
            }
            System.out.println("attachment-invocation-smoke=PASS checks=" + checks + " targets-unmodified=true helper-execution=false");
        }
        finally {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    private static void malformed(String valid) throws Exception {
        for (String invalid : new String[] {
                valid.replace("\"schemaVersion\":1", "\"schemaVersion\":2"),
                valid.replace("\"schemaVersion\":1", "\"schemaVersion\":1.0"),
                valid.replace("\"schemaVersion\":1", "\"schemaVersion\":\"1\""),
                valid.replaceFirst("\\{", "{\"schemaVersion\":1,"),
                valid.replaceFirst("\\{", "{\"unknown\":null,"),
                valid.replaceFirst("\\{", "{\"elevate\":1,"),
                valid.contains("\"operation\":\"ATTACH\"") ?
                    valid.replace("\"operation\":\"ATTACH\"", "\"operation\":\"REFRESH\"") :
                    valid.replace("\"operation\":\"REFRESH\"", "\"operation\":\"ATTACH\""),
                valid.replace("\"operation\":\"ATTACH\"", "\"operation\":\"RECOVER\"")
                    .replace("\"operation\":\"REFRESH\"", "\"operation\":\"RECOVER\""),
                valid.replace("\"paths\":{", "\"paths\":{\"target\":\"/ignored\","),
                valid.replace("\"helper\":", "\"unknownTool\":"),
                valid.replace("\"helper\":\"", "\"helper\":\"relative"),
                valid.replace("\"paths\":{", "\"paths\":{\"extra\":\"/ignored\","),
                valid.replace("\"validatorTools\":{", "\"validatorTools\":{\"helper\":0,"),
                valid.replace("\"target\":\"", "\"target\":\"\\ud800"),
                valid.replace("\"target\":\"", "\"target\":\"\\u0000"),
                "\ufeff" + valid, valid + "{}", valid.substring(0, valid.length() - 2),
                valid + " ".repeat(256 * 1024) }) {
            rejects(() -> read(invalid));
        }
        byte[] malformedUtf8 = valid.getBytes(StandardCharsets.UTF_8);
        malformedUtf8[3] = (byte) 0xff;
        var invalid = new ClosingInput(malformedUtf8);
        rejects(() -> AttachmentInvocation.read(invalid, () -> false));
        equal(true, invalid.closed);
        var cancelled = new ClosingInput(valid.getBytes(StandardCharsets.UTF_8));
        try {
            AttachmentInvocation.read(cancelled, () -> true);
            throw new AssertionError("cancellation ignored");
        }
        catch (CancellationException expected) { checks++; }
        equal(true, cancelled.closed);
        var successful = new ClosingInput(valid.getBytes(StandardCharsets.UTF_8));
        AttachmentInvocation.read(successful, () -> false);
        equal(true, successful.closed);
    }

    private static void transportBoundaries(Path root) throws Exception {
        var initial = snapshot(root);
        for (boolean refresh : new boolean[] {false, true}) {
            int count = refresh ? 18 : 14;
            var paths = new ArrayList<Path>();
            for (int i = 0; i < count; i++) paths.add(root.resolve("path" + i));
            var selected = fromPaths(refresh, paths);
            // Transport parsing alone grants no filesystem authority: these
            // paths intentionally do not exist, and are never opened here.
            for (int i = 0; i < count; i++) {
                var invalid = new ArrayList<>(paths);
                invalid.set(i, Path.of("relative"));
                rejects(() -> fromPaths(refresh, invalid));
            }
            rejects(() -> new AttachmentInvocation(selected.operation(), Map.of(), selected.recoveryInvocation()));
            var extra = new HashMap<>(selected.validatorTools());
            extra.put("extra", root.resolve("extra"));
            rejects(() -> new AttachmentInvocation(selected.operation(), extra, selected.recoveryInvocation()));
            rejects(() -> new AttachmentInvocation(selected.operation(), selected.validatorTools(), null));

            int limit = 256 * 1024;
            int missing = limit - selected.toJson().getBytes(StandardCharsets.UTF_8).length;
            int last = -1;
            for (int i = 0; i < paths.size() && missing > 0; i++) {
                String old = paths.get(i).toString();
                int extraBytes = Math.min(missing, (16384 - old.length()) * 2);
                String padding = "λ".repeat(extraBytes / 2) + (extraBytes % 2 == 0 ? "" : "x");
                paths.set(i, Path.of(old + padding));
                missing -= extraBytes;
                last = i;
            }
            equal(0, missing);
            String exact;
            try { exact = fromPaths(refresh, paths).toJson(); }
            catch (IllegalArgumentException refused) { throw new AssertionError("exact byte-limit request refused", refused); }
            equal(limit, exact.getBytes(StandardCharsets.UTF_8).length);
            equal(fromPaths(refresh, paths), read(exact));
            // One extra ASCII byte, while every path stays within its own
            // UTF-16 limit, isolates the aggregate UTF-8 transport bound.
            if (paths.get(last).toString().length() >= 16384) throw new AssertionError("no boundary padding room");
            paths.set(last, Path.of(paths.get(last) + "x"));
            rejects(() -> fromPaths(refresh, paths).toJson());
            rejects(() -> read(exact + " "));

            Path missingFile = root.resolve("not-created.json");
            try {
                AttachmentInvocation.read(missingFile, () -> true);
                throw new AssertionError("path cancellation ignored");
            }
            catch (CancellationException expected) { checks++; }
            // A cancellation must win over nonexistent-file rejection.
            equal(false, Files.exists(missingFile));
        }
        equal(initial, snapshot(root));
    }

    private static AttachmentInvocation fromPaths(boolean refresh, List<Path> paths) {
        var prior = refresh ? new AttachmentOperation.Refresh(paths.get(14), paths.get(15),
            paths.get(16), paths.get(17)) : null;
        var request = new AttachmentOperation.Request(paths.get(0), paths.get(1), paths.get(2),
            paths.get(3), paths.get(4), paths.get(5), paths.get(6), paths.get(7), paths.get(8), prior);
        var tools = new HashMap<String, Path>();
        String[] names = {"helper", "readelf", "llvm", "strict"};
        for (int i = 0; i < names.length; i++) tools.put(names[i], paths.get(10 + i));
        return new AttachmentInvocation(request, tools, paths.get(9));
    }

    private static AttachmentInvocation read(String json) throws IOException {
        return AttachmentInvocation.read(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), () -> false);
    }

    private static Map<Path, String> snapshot(Path root) throws IOException {
        var result = new HashMap<Path, String>();
        try (var paths = Files.list(root)) {
            for (Path path : paths.toList()) result.put(path, Files.readString(path));
        }
        return result;
    }

    private static final class ClosingInput extends ByteArrayInputStream {
        boolean closed;
        ClosingInput(byte[] bytes) { super(bytes); }
        @Override public void close() throws IOException { closed = true; super.close(); }
    }

    @FunctionalInterface private interface Action { void run() throws Exception; }
    private static void rejects(Action action) throws Exception {
        try { action.run(); throw new AssertionError("invalid invocation accepted"); }
        catch (IOException | IllegalArgumentException expected) { checks++; }
    }

    private static void equal(Object expected, Object actual) {
        if (!expected.equals(actual)) throw new AssertionError("expected " + expected + " but got " + actual);
        checks++;
    }
}
