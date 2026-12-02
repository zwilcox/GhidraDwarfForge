package ghidradwarfforge.output;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;

// Loaded only from the trusted stand-in JAR in the Windows broker transport test.
class AttachmentHelper {
    public static void main(String[] args) throws Exception {
        Path base = Path.of("").toRealPath();
        Path temporary = Path.of(System.getProperty("java.io.tmpdir")).toRealPath();
        if (!temporary.getParent().equals(base.resolve("temp")) ||
                !Boolean.getBoolean("ghidradwarfforge.authorizedAttachment")) {
            throw new AssertionError("wrong JVM directory or attachment mode");
        }
        for (String name : List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "FORGE_CALLER_ENV")) {
            if (System.getenv(name) != null) throw new AssertionError("inherited " + name);
        }
        if (!List.of(args).equals(List.of("--request-utf8-base64", args[1], "--request-sha256", "a".repeat(64),
                "--confirm-target-change", "--enable-security-privilege", "--recover", "--cancel-file-utf8-base64", args[8]))) {
            throw new AssertionError("wrong broker arguments");
        }
        var decoder = Base64.getDecoder();
        Files.write(base.resolve("observed.txt"), List.of(
            new String(decoder.decode(args[1]), StandardCharsets.UTF_8),
            new String(decoder.decode(args[8]), StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
        System.exit(17);
    }
}
