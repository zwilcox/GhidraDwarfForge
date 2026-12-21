package ghidradwarfforge.output;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.regex.Pattern;

/** Release provenance from the installed module that supplied the report writer. */
final class ReleaseVersion {
    /** MAJOR.N, as numbered_assets.py assigns; any major, so a new series stays readable. */
    private static final Pattern NUMBER = Pattern.compile("[1-9][0-9]*\\.(?:0|[1-9][0-9]*)");
    private static final int MAX_FILE_BYTES = 64;
    private static final String INSTALLED_NUMBER = readInstalledNumber();

    private ReleaseVersion() { }

    static String installedNumber() { return INSTALLED_NUMBER; }

    static boolean valid(String value) {
        return value.length() < MAX_FILE_BYTES && NUMBER.matcher(value).matches();
    }

    private static String readInstalledNumber() {
        var source = ReleaseVersion.class.getProtectionDomain().getCodeSource();
        if (source == null) return null;
        var jarLocation = source.getLocation();
        if (jarLocation == null) return null;
        try {
            var location = jarLocation.toURI();
            if (!"file".equals(location.getScheme())) return null;
            Path jar = Path.of(location);
            Path lib = jar.getParent();
            if (lib == null || lib.getParent() == null || !lib.endsWith("lib") ||
                    !jar.endsWith("GhidraDwarfForge.jar")) return null;
            Path stamp = lib.getParent().resolve("VERSION");
            if (!Files.isRegularFile(stamp, LinkOption.NOFOLLOW_LINKS)) return null;
            try (var input = Files.newInputStream(stamp, LinkOption.NOFOLLOW_LINKS)) {
                byte[] bytes = input.readNBytes(MAX_FILE_BYTES);
                if (bytes.length == MAX_FILE_BYTES) return null;
                String number = new String(bytes, StandardCharsets.US_ASCII).strip();
                return valid(number) ? number : null;
            }
        }
        catch (IOException | URISyntaxException | IllegalArgumentException | SecurityException unavailable) {
            return null;
        }
    }
}
