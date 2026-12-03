package ghidradwarfforge.output;

import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

/** Admission is read-only. Native helper/validator/GDB acceptance runs in CI. */
public final class AttachmentHelperSmoke {
    private static int checks;

    public static void main(String[] args) throws Exception {
        if (args.length == 0 && !UnicodeFileSystemFixture.available()) return;
        pathArguments();
        Path root = Files.createTempDirectory("forge-helper-λ ");
        try {
            ValidatorObservationBoundarySmoke.exercise(Files.createDirectory(root.resolve("observation")));
            try (var paths = Files.walk(root.resolve("observation"))) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
            for (String role : new String[] {"target", "sidecar", "source", "report", "helper", "readelf", "llvm", "strict"}) {
                Files.writeString(root.resolve(role), "owned input " + role);
            }
            authorizedValidators(root);
            var request = new AttachmentOperation.Request(root.resolve("target"), root.resolve("sidecar"), root.resolve("source"),
                root.resolve("report"), root.resolve("original.backup"), root.resolve("validation.json"),
                root.resolve("receipt.json"), root.resolve("recovery.json"), root.resolve("restore"), null);
            var tools = new HashMap<String, Path>();
            for (String role : new String[] {"helper", "readelf", "llvm", "strict"}) tools.put(role, root.resolve(role));
            var invocation = new AttachmentInvocation(request, tools, root.resolve("saved-recovery.json"));
            Path selection = root.resolve("request.json");
            Files.writeString(selection, invocation.toJson());
            String[] command = {"--request", selection.toString(), "--request-sha256", digest(selection), "--confirm-target-change"};
            var before = snapshot(root);
            var admitted = AttachmentHelper.admit(AttachmentHelper.command(command), () -> false);
            equal(invocation, admitted.invocation());
            admitted.plan().recheck();
            String[] encodedCommand = command.clone();
            encodedCommand[0] = "--request-utf8-base64";
            encodedCommand[1] = AttachmentPathArgument.encode(selection.toString());
            equal(invocation, AttachmentHelper.admit(AttachmentHelper.command(encodedCommand), () -> false).invocation());
            var encodedOutput = new ByteArrayOutputStream();
            equal(0, AttachmentHelper.run(append(Arrays.copyOf(encodedCommand, 4), "--preview"),
                () -> false, new PrintStream(encodedOutput)));
            equal("PREVIEW", JsonParser.parseString(encodedOutput.toString(StandardCharsets.UTF_8))
                .getAsJsonObject().get("outcome").getAsString());
            equal(before, snapshot(root));
            var previewOutput = new ByteArrayOutputStream();
            equal(0, AttachmentHelper.run(append(Arrays.copyOf(command, 4), "--preview"), () -> false, new PrintStream(previewOutput)));
            var preview = JsonParser.parseString(previewOutput.toString(StandardCharsets.UTF_8)).getAsJsonObject();
            equal("PREVIEW", preview.get("outcome").getAsString());
            equal(JsonParser.parseString(invocation.toJson()), preview.get("selection"));
            equal(false, preview.has("recoverySelection"));
            previewOutput.reset();
            equal(0, AttachmentHelper.run(append(Arrays.copyOf(command, 4), "--preview", "--enable-security-privilege"),
                () -> false, new PrintStream(previewOutput)));
            equal("PREVIEW", JsonParser.parseString(previewOutput.toString(StandardCharsets.UTF_8)).getAsJsonObject().get("outcome").getAsString());
            equal(before, snapshot(root));
            previewBoundaries(root, command);
            stdinCancellation(command);
            for (String[] rejected : new String[][] {
                    {}, {"--confirm-target-change"}, {"--request"}, {"--request-utf8-base64"},
                    {"--request-sha256"}, Arrays.copyOf(command, 4),
                    {"--request", selection.toString(), "--confirm-target-change"},
                    {"--request", "relative", "--request-sha256", digest(selection), "--confirm-target-change"},
                    {"--request", selection.toString(), "--request-sha256", "0".repeat(64), "--confirm-target-change"},
                    {"--request", selection.toString(), "--request-sha256", "invalid", "--confirm-target-change"},
                    append(command, "--confirm-target-change"), append(command, "--elevate"),
                    append(command, "--request", selection.toString()), append(command, "--request"),
                    append(command, "--request-utf8-base64", AttachmentPathArgument.encode(selection.toString())),
                    append(encodedCommand, "--request", selection.toString()),
                    {"--request-utf8-base64", "%%%", "--request-sha256", digest(selection), "--preview"},
                    {"--request-utf8-base64", AttachmentPathArgument.encode("relative"),
                        "--request-sha256", digest(selection), "--preview"},
                    append(command, "--request-sha256", digest(selection)),
                    append(command, "--recover"), append(command, "--recover", "--recover"),
                    append(command, "--preview", "--preview"),
                    append(command, "--enable-security-privilege", "--enable-security-privilege"),
                    append(command, "--cancel-on-stdin", "--cancel-on-stdin") }) {
                failure(rejected, false, "FAILED", 1);
                equal(before, snapshot(root));
            }
            failure(command, true, "CANCELLED", 130);
            equal(before, snapshot(root));
            equal(true, AttachmentHelper.command(append(command, "--cancel-on-stdin")).cancelOnStdin());
            cancellationFile(root, command);
            equal(before, snapshot(root));

            // A changed request of the same size and mtime must fail its content pin.
            var mtime = Files.getLastModifiedTime(selection);
            String initial = Files.readString(selection);
            Files.writeString(selection, initial.replace("restore", "changed"));
            Files.setLastModifiedTime(selection, mtime);
            failure(command, false, "FAILED", 1);
            Files.writeString(selection, initial);
            Files.setLastModifiedTime(selection, mtime);
            admitted.plan().recheck();
            // Changing only a selected tool is detected by the retained path plan.
            Files.writeString(root.resolve("helper"), "different validator helper contents");
            try { admitted.plan().recheck(); throw new AssertionError("changed helper admitted"); }
            catch (IOException expected) { checks++; }

            // A transport that aliases a target cannot be used even with a fresh digest.
            Files.writeString(root.resolve("target"), initial);
            String[] alias = {"--request", root.resolve("target").toString(), "--request-sha256",
                digest(root.resolve("target")), "--confirm-target-change"};
            failure(alias, false, "FAILED", 1);
            // A large request is bounded before JSON parsing and before native work.
            Files.writeString(selection, " ".repeat(256 * 1024 + 1));
            command[3] = digest(selection);
            failure(command, false, "FAILED", 1);
            var help = new ByteArrayOutputStream();
            equal(0, AttachmentHelper.run(new String[] {"--help"}, () -> false, new PrintStream(help)));
            equal(true, help.toString(StandardCharsets.UTF_8).contains("changes the selected executable"));
            validatorInputs(root);
            System.out.println("attachment-helper-smoke=PASS checks=" + checks +
                " admission-only=true native-attachment=false cancellation-native-identity=" + com.sun.jna.Platform.isWindows());
        }
        finally {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    private static void authorizedValidators(Path root) throws Exception {
        var runtime = Files.createDirectory(root.resolve("admin-runtime"));
        var validators = Files.createDirectory(runtime.resolve("validators"));
        Path archive = Files.copy(root.resolve("helper"), runtime.resolve("GhidraDwarfForge.jar"));
        var runtimeTool = new AttachmentPaths.Selection("toolhelper", archive, AttachmentPaths.Kind.INPUT);
        Path runtimeAlias = runtime.resolve(".");
        var outside = new AttachmentPaths.Selection("originalBackup", root.resolve("admin-runtime-backup"),
            AttachmentPaths.Kind.NEW_FILE);
        AttachmentHelper.protectRuntime(AttachmentPaths.preflight(java.util.List.of(runtimeTool, outside)), runtimeAlias);
        var backup = new AttachmentPaths.Selection("originalBackup", validators.resolve("new"), AttachmentPaths.Kind.NEW_FILE);
        try {
            AttachmentHelper.protectRuntime(AttachmentPaths.preflight(java.util.List.of(runtimeTool, backup)), runtimeAlias);
            throw new AssertionError("admitted transaction output in authorized runtime");
        }
        catch (IOException expected) { equal(true, expected.getMessage().contains("originalBackup")); }
        var observed = new HashMap<String, ValidatorInput.Snapshot>();
        observed.put("toolhelper", ValidatorInput.observe(root.resolve("helper"), () -> false));
        equal(Map.of("helper", archive), AttachmentValidator.authorizedTools(archive, observed, () -> false));
        String suffix = System.getProperty("os.name").startsWith("Windows") ? ".exe" : "";
        for (String role : new String[] {"readelf", "llvm", "strict"}) {
            Files.copy(root.resolve(role), validators.resolve(role + suffix));
            observed.put("tool" + role, ValidatorInput.observe(root.resolve(role), () -> false));
        }
        var bound = AttachmentValidator.authorizedTools(archive, observed, () -> false);
        for (String role : new String[] {"readelf", "llvm", "strict"}) {
            equal(validators.resolve(role + suffix), bound.get(role));
            var swapped = new HashMap<>(observed);
            swapped.put("tool" + role, observed.get("toolhelper"));
            try {
                AttachmentValidator.authorizedTools(archive, swapped, () -> false);
                throw new AssertionError("selected wrong bytes for authorized " + role);
            }
            catch (IOException expected) {
                equal(true, expected.getMessage().contains("administrator-installed " + role));
            }
        }
        Files.delete(validators.resolve("strict" + suffix));
        try {
            AttachmentValidator.authorizedTools(archive, observed, () -> false);
            throw new AssertionError("accepted missing administrator-installed validator");
        }
        catch (IOException expected) { equal(true, expected.getMessage().contains("administrator-installed strict")); }
        Files.writeString(archive, "another version");
        try {
            AttachmentValidator.authorizedTools(archive, observed, () -> false);
            throw new AssertionError("accepted supervisor of a different version");
        }
        catch (IOException expected) { equal(true, expected.getMessage().contains("administrator-installed helper")); }
        try (var files = Files.walk(runtime)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
        }
    }

    private static void stdinCancellation(String[] command) {
        var output = new ByteArrayOutputStream();
        var read = new java.util.concurrent.CountDownLatch(1);
        var control = new java.io.InputStream() {
            @Override public int read() {
                read.countDown();
                return -1;
            }
        };
        var preview = append(Arrays.copyOf(command, 4), "--preview");
        equal(0, AttachmentHelper.run(preview, () -> false, new PrintStream(output), control));
        equal(1, AttachmentHelper.run(append(preview, "--cancel-on-stdin", "--bad-option"),
            () -> false, new PrintStream(output), control));
        equal(1L, read.getCount());
        output.reset();
        equal(130, AttachmentHelper.run(append(preview, "--cancel-on-stdin"), () -> {
            try {
                if (!read.await(5, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("stdin was never read");
            }
            catch (InterruptedException failure) { throw new AssertionError(failure); }
            return false;
        }, new PrintStream(output), control));
        equal("CANCELLED", JsonParser.parseString(output.toString(StandardCharsets.UTF_8)).getAsJsonObject()
            .get("outcome").getAsString());
    }

    private static void previewBoundaries(Path root, String[] command) throws Exception {
        var original = snapshot(root);
        String[] preview = append(Arrays.copyOf(command, 4), "--preview");
        int[] polls = {0};
        equal("PREVIEW", response(preview, () -> { polls[0]++; return false; }, 0).get("outcome").getAsString());
        equal(true, polls[0] > 0);
        for (int stop = 1; stop <= polls[0]; stop++) {
            int selected = stop;
            int[] current = {0};
            var result = response(preview, () -> ++current[0] == selected, 130);
            equal("CANCELLED", result.get("outcome").getAsString());
            equal(false, result.has("recoverySelection"));
            equal(original, snapshot(root));
        }
        String[] wrongPin = preview.clone();
        wrongPin[3] = "0".repeat(64);
        equal("FAILED", response(wrongPin, () -> false, 1).get("outcome").getAsString());
        // Losing the result stream must not look like successful user review.
        try (var broken = new PrintStream(new java.io.OutputStream() {
                @Override public void write(int value) throws IOException { throw new IOException("closed review channel"); }
            }, true, StandardCharsets.UTF_8)) {
            equal(1, AttachmentHelper.run(new String[] {"--help"}, () -> false, broken));
            equal(1, AttachmentHelper.run(preview, () -> false, broken));
            equal(1, AttachmentHelper.run(command, () -> true, broken));
            equal(1, AttachmentHelper.run(append(command, "--recover"), () -> true, broken));
        }
        equal("CANCELLED", response(append(command, "--recover"), () -> true, 130).get("outcome").getAsString());
        equal(original, snapshot(root));

        Path selected = Path.of(command[1]);
        byte[] bytes = Files.readAllBytes(selected);
        var time = Files.getLastModifiedTime(selected);
        try {
            for (String malformed : new String[] {"", "{", "[]", "null"}) {
                Files.writeString(selected, malformed);
                String[] changed = preview.clone();
                changed[3] = digest(selected);
                var before = snapshot(root);
                equal("FAILED", response(changed, () -> false, 1).get("outcome").getAsString());
                equal(before, snapshot(root));
            }
            byte[] boundary = Arrays.copyOf(bytes, 256 * 1024);
            Arrays.fill(boundary, bytes.length, boundary.length, (byte) ' ');
            Files.write(selected, boundary);
            String[] changed = preview.clone();
            changed[3] = digest(selected);
            var before = snapshot(root);
            equal("PREVIEW", response(changed, () -> false, 0).get("outcome").getAsString());
            equal(before, snapshot(root));
            Files.writeString(selected, " ", java.nio.file.StandardOpenOption.APPEND);
            changed[3] = digest(selected);
            before = snapshot(root);
            var rejected = response(changed, () -> false, 1);
            equal("FAILED", rejected.get("outcome").getAsString());
            equal(true, rejected.get("error").getAsString().contains("exceeds limit"));
            equal(before, snapshot(root));
        }
        finally {
            Files.write(selected, bytes);
            Files.setLastModifiedTime(selected, time);
        }
        equal("PREVIEW", response(preview, () -> false, 0).get("outcome").getAsString());
        equal(original, snapshot(root));
        System.out.println("attachment-preview-boundaries=PASS cancellation-checkpoints=" + polls[0]);
    }

    private static com.google.gson.JsonObject response(String[] args,
            java.util.function.BooleanSupplier cancelled, int status) {
        var output = new ByteArrayOutputStream();
        equal(status, AttachmentHelper.run(args, cancelled, new PrintStream(output, true, StandardCharsets.UTF_8)));
        var result = JsonParser.parseString(output.toString(StandardCharsets.UTF_8)).getAsJsonObject();
        equal(1, result.get("schemaVersion").getAsInt());
        equal(status, result.get("exitCode").getAsInt());
        return result;
    }

    private static void validatorInputs(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("validator-input-controls"));
        Path tool = Files.writeString(directory.resolve("tool λ"), "original");
        Path alias = Files.createLink(directory.resolve("tool-hardlink"), tool);
        var original = ValidatorInput.observe(tool, () -> false);
        equal(2L, original.observation().links());
        equal(original.observation(), ValidatorInput.observe(alias, () -> false).observation());
        ValidatorInput.unchanged(original, () -> false);
        var modified = Files.getLastModifiedTime(tool);
        Files.writeString(alias, "modified");
        Files.setLastModifiedTime(alias, modified);
        try { ValidatorInput.unchanged(original, () -> false); throw new AssertionError("aliased tool edit accepted"); }
        catch (IOException expected) { checks++; }
        Files.writeString(tool, "original");
        Files.setLastModifiedTime(tool, modified);
        var restored = ValidatorInput.observe(tool, () -> false);
        // Replace one link with equal bytes/mtime while keeping the old inode
        // alive through the other link. Identity must detect the substitution.
        Files.delete(tool);
        Files.writeString(tool, "original");
        Files.setLastModifiedTime(tool, modified);
        equal(restored.digest(), ValidatorInput.observe(tool, () -> false).digest());
        try { ValidatorInput.unchanged(restored, () -> false); throw new AssertionError("same-content replacement accepted"); }
        catch (IOException expected) { checks++; }
        var beforeLink = ValidatorInput.observe(tool, () -> false);
        Path another = Files.createLink(directory.resolve("another-link"), tool);
        try { ValidatorInput.unchanged(beforeLink, () -> false); throw new AssertionError("link-count change accepted"); }
        catch (IOException expected) { checks++; }
        // Tool hardlinks remain subject to all-role preflight: selecting the
        // same underlying file as a protected target is never allowed.
        try {
            AttachmentPaths.preflight(java.util.List.of(
                new AttachmentPaths.Selection("target", tool, AttachmentPaths.Kind.TARGET),
                new AttachmentPaths.Selection("toolReadelf", another, AttachmentPaths.Kind.INPUT)));
            throw new AssertionError("tool/target hardlink alias accepted");
        }
        catch (IOException expected) { checks++; }
        for (Path bad : java.util.List.of(directory, directory.resolve("missing"))) {
            try { ValidatorInput.observe(bad, () -> false); throw new AssertionError("invalid validator input accepted"); }
            catch (IOException expected) { checks++; }
        }
        try { ValidatorInput.observe(tool, () -> true); throw new AssertionError("cancelled input observation succeeded"); }
        catch (java.util.concurrent.CancellationException expected) { checks++; }
        System.out.println("validator-input-controls=PASS hardlink=true native-windows-identity=" + com.sun.jna.Platform.isWindows());
    }

    private static void pathArguments() throws Exception {
        for (String literal : new String[] {"/tmp/λ 空 😀 [literal] $() ` ;.json", "C:\\path with spaces\\λ.json",
                "a".repeat(16384), "空".repeat(16384)}) {
            String encoded = AttachmentPathArgument.encode(literal);
            equal(true, encoded.chars().allMatch(value -> value < 128));
            equal(literal, AttachmentPathArgument.decode(encoded));
        }
        // Fixed external UTF-8/Base64 vector, also consumed by the PowerShell test.
        equal("L3RtcC/OuyDnqbog8J+YgC5qc29u", AttachmentPathArgument.encode("/tmp/λ 空 😀.json"));
        for (String invalid : new String[] {null, "", "bad\0path", "a".repeat(16385), "\uD800"}) {
            try { AttachmentPathArgument.encode(invalid); throw new AssertionError("invalid literal admitted"); }
            catch (IOException expected) { checks++; }
        }
        for (String invalid : new String[] {null, "", "%%%", "YQ", "YR==", "YQ==\n", "AA==", "/w==",
                "7aCA", "QQ==".repeat(16385), java.util.Base64.getEncoder().encodeToString(
                    "a".repeat(16385).getBytes(StandardCharsets.UTF_8))}) {
            try { AttachmentPathArgument.decode(invalid); throw new AssertionError("invalid transport admitted"); }
            catch (IOException expected) { checks++; }
        }
    }

    private static void failure(String[] args, boolean cancelled, String outcome, int status) {
        var output = new ByteArrayOutputStream();
        equal(status, AttachmentHelper.run(args, () -> cancelled, new PrintStream(output)));
        var result = JsonParser.parseString(output.toString(StandardCharsets.UTF_8)).getAsJsonObject();
        equal(outcome, result.get("outcome").getAsString());
        equal(status, result.get("exitCode").getAsInt());
        equal(false, result.has("recoverySelection"));
    }

    private static void cancellationFile(Path root, String[] command) throws Exception {
        Path file = root.resolve("cancel λ [literal]");
        Files.createFile(file);
        try {
            var channel = new AttachmentCancellationFile(file);
            equal(false, channel.getAsBoolean());
            var arguments = append(command, "--cancel-file", file.toString());
            var encodedArguments = append(command, "--cancel-file-utf8-base64", AttachmentPathArgument.encode(file.toString()));
            equal(file, AttachmentHelper.command(encodedArguments).cancelFile());
            AttachmentHelper.admit(AttachmentHelper.command(encodedArguments), () -> false).plan().recheck();
            var output = new ByteArrayOutputStream();
            equal(0, AttachmentHelper.run(append(encodedArguments, "--preview"), () -> false, new PrintStream(output)));
            output.reset();
            equal(0, AttachmentHelper.run(append(arguments, "--preview"), () -> false, new PrintStream(output)));
            equal(0L, Files.size(file));
            AttachmentHelper.admit(AttachmentHelper.command(arguments), () -> false).plan().recheck();
            Files.writeString(file, "cancel");
            equal(true, channel.getAsBoolean());
            failure(arguments, false, "CANCELLED", 130);
            failure(encodedArguments, false, "CANCELLED", 130);
            Files.writeString(file, "");
            equal(true, channel.getAsBoolean()); // A request cannot be withdrawn.
            var removed = new AttachmentCancellationFile(file);
            Files.delete(file);
            equal(true, removed.getAsBoolean());
            Files.createFile(file);
            equal(true, removed.getAsBoolean());
            var replaced = new AttachmentCancellationFile(file);
            Path retained = root.resolve("retained-cancel");
            Files.move(file, retained);
            try {
                Files.createFile(file);
                Files.setLastModifiedTime(file, Files.getLastModifiedTime(retained));
                equal(true, replaced.getAsBoolean());
            }
            finally { Files.delete(retained); }
            for (String[] invalid : new String[][] {
                    append(arguments, "--cancel-file", file.toString()),
                    append(arguments, "--cancel-file-utf8-base64", AttachmentPathArgument.encode(file.toString())),
                    append(encodedArguments, "--cancel-file", file.toString()),
                    append(command, "--cancel-file-utf8-base64", "%%%"),
                    append(command, "--cancel-file-utf8-base64", AttachmentPathArgument.encode("relative")),
                    append(command, "--cancel-file"), append(command, "--cancel-file", "relative"),
                    append(command, "--cancel-file", root.toString()),
                    append(command, "--cancel-file", root.resolve("absent").toString()) }) {
                failure(invalid, false, "FAILED", 1);
            }
            // All-role admission rejects the control path aliasing any artifact,
            // independently of whether its bytes would also request cancellation.
            try {
                AttachmentHelper.admit(AttachmentHelper.command(append(command, "--cancel-file", root.resolve("target").toString())), () -> false);
                throw new AssertionError("accepted target as cancellation channel");
            }
            catch (IOException expected) { checks++; }
        }
        finally { Files.deleteIfExists(file); }
    }

    private static String[] append(String[] args, String... additional) {
        var result = new ArrayList<>(Arrays.asList(args));
        result.addAll(Arrays.asList(additional));
        return result.toArray(String[]::new);
    }

    private static String digest(Path path) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
    }

    private static Map<String, String> snapshot(Path root) throws Exception {
        var result = new HashMap<String, String>();
        try (var paths = Files.list(root)) {
            for (var path : paths.toList()) result.put(path.toString(), digest(path));
        }
        return result;
    }

    private static void equal(Object expected, Object actual) {
        if (!expected.equals(actual)) throw new AssertionError("expected " + expected + " but got " + actual);
        checks++;
    }
}
