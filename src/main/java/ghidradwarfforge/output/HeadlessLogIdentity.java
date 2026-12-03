package ghidradwarfforge.output;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Checks an existing headless log against the wrapper's stream of protected file names. */
public final class HeadlessLogIdentity {
    private static final int MAX_PATH_CHARACTERS = 32767;

    private HeadlessLogIdentity() {}

    public static void main(String[] args) {
        try (var paths = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII))) {
            if (hasAlias(paths)) System.exit(64);
        }
        catch (IOException | IllegalArgumentException failure) {
            System.err.println("Cannot verify log file identity: " + failure.getMessage());
            System.exit(2);
        }
    }

    static boolean hasAlias(BufferedReader paths) throws IOException {
        Path log = Path.of(AttachmentPathArgument.decode(paths.readLine(), MAX_PATH_CHARACTERS));
        boolean alias = false;
        String line;
        while ((line = paths.readLine()) != null) {
            if (line.equals("END.")) {
                if (paths.readLine() != null) throw new IOException("unexpected path after the protected file list");
                return alias;
            }
            Path candidate = Path.of(AttachmentPathArgument.decode(line, MAX_PATH_CHARACTERS));
            if (Files.isSameFile(log, candidate)) alias = true;
        }
        throw new IOException("incomplete protected file list");
    }
}
