package ghidradwarfforge.validation;

import com.google.gson.JsonParser;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.regex.Pattern;

/** Run the shared independent-reader fixtures in the measured Java test JVM. */
final class StrictDwarfCorpusSmoke {
    private static final Pattern COMPLETE = Pattern.compile("^forge-dwarf-check 1 units=([0-9]+) .* frame_alignment=[0-9]+$", Pattern.MULTILINE);

    static void verify(Path corpus) throws Exception {
        checkInvocation(new String[]{"--version"}, 0, StrictDwarfChecker.VERSION);
        for (String[] invalid : new String[][]{{}, {"--verify"}, {"--version", "extra"}, {"--other", "file"},
                {"--verify", "first", "second"}}) {
            checkInvocation(invalid, 2, "usage: forge-dwarf-check");
        }
        var digest = MessageDigest.getInstance("SHA-256");
        int accepted = 0;
        int rejected = 0;
        try (var reader = Files.newBufferedReader(corpus.resolve("results.json"))) {
            for (var element : JsonParser.parseReader(reader).getAsJsonArray()) {
                var fixture = element.getAsJsonObject();
                String name = fixture.get("case").getAsString();
                Path path = corpus.resolve(fixture.get("file").getAsString());
                String expectedHash = fixture.get("sha256").getAsString();
                String mode = fixture.has("mode") ? fixture.get("mode").getAsString() : "--verify";
                if (!hash(path, digest).equals(expectedHash)) throw new AssertionError("fixture hash mismatch: " + name);
                var stdout = new ByteArrayOutputStream();
                var stderr = new ByteArrayOutputStream();
                int status;
                try (var out = new PrintStream(stdout, true, StandardCharsets.UTF_8);
                        var err = new PrintStream(stderr, true, StandardCharsets.UTF_8)) {
                    status = StrictDwarfChecker.run(new String[] {mode, path.toString()}, out, err);
                }
                String output = stdout.toString(StandardCharsets.UTF_8);
                String error = stderr.toString(StandardCharsets.UTF_8);
                if (fixture.get("diagnostic").isJsonNull()) {
                    var complete = COMPLETE.matcher(output);
                    if (status != 0 || !error.isEmpty() || !complete.find() ||
                        (!mode.equals("--verify-original") && complete.group(1).equals("0"))) {
                        throw new AssertionError(name + " did not validate: " + error + output);
                    }
                    if (fixture.has("expected_counts")) {
                        var fields = java.util.List.of(output.strip().split("\\s+"));
                        for (var count : fixture.getAsJsonObject("expected_counts").entrySet()) {
                            String expected = count.getKey() + "=" + count.getValue().getAsInt();
                            if (!fields.contains(expected)) throw new AssertionError(name + " expected " + expected + ", got " + output);
                        }
                    }
                    accepted++;
                }
                else {
                    String expected = fixture.get("diagnostic").getAsString();
                    if (status != 1 || !output.isEmpty() || !Pattern.compile(expected, Pattern.CASE_INSENSITIVE).matcher(error).find()) {
                        throw new AssertionError(name + " expected diagnostic " + expected + ", got " + error + output);
                    }
                    rejected++;
                }
                if (!hash(path, digest).equals(expectedHash)) throw new AssertionError("checker changed fixture: " + name);
            }
        }
        if (accepted == 0 || rejected == 0) throw new AssertionError("missing positive or negative checker fixtures");
        System.out.println("java-strict-checker-corpus=PASS accepted=" + accepted + " rejected=" + rejected);
    }

    private static void checkInvocation(String[] args, int expectedStatus, String text) {
        var stdout = new ByteArrayOutputStream();
        var stderr = new ByteArrayOutputStream();
        try (var out = new PrintStream(stdout, true, StandardCharsets.UTF_8);
                var err = new PrintStream(stderr, true, StandardCharsets.UTF_8)) {
            int status = StrictDwarfChecker.run(args, out, err);
            String output = stdout.toString(StandardCharsets.UTF_8).strip();
            String error = stderr.toString(StandardCharsets.UTF_8).strip();
            boolean message = expectedStatus == 0 ? output.equals(text) && error.isEmpty() :
                error.startsWith(text) && output.isEmpty();
            if (status != expectedStatus || !message) throw new AssertionError("checker invocation: " + status + " " + output + error);
        }
    }

    private static String hash(Path file, MessageDigest digest) throws java.io.IOException {
        return HexFormat.of().formatHex(digest.digest(Files.readAllBytes(file)));
    }
}
