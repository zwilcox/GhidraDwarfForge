package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Locale;

/** The published leaf selected by the recorded CodeView filename or the original module stem. */
public final class PeOutputName {
    private PeOutputName() { }

    public static String forModule(String moduleLeaf, PeImage.Identity identity) throws IOException {
        String leaf;
        byte[] path = identity.recordedPathBytes();
        if (identity.source() != PeImage.IdentitySource.IMAGE_SHA256 && path.length != 0) {
            int start = 0;
            for (int i = 0; i < path.length; i++) if (path[i] == '/' || path[i] == '\\') start = i + 1;
            try {
                leaf = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(path, start, path.length - start)).toString();
            }
            catch (CharacterCodingException invalid) {
                throw new IOException("The recorded PDB filename cannot be decoded as UTF-8", invalid);
            }
        }
        else {
            int extension = moduleLeaf.lastIndexOf('.');
            leaf = (extension > 0 ? moduleLeaf.substring(0, extension) : moduleLeaf) + ".pdb";
        }
        if (!portableLeaf(leaf)) throw new IOException("Invalid or reserved PDB filename");
        return leaf;
    }

    /** Print the default leaf for launcher log-path checks, including on non-UTF-8 consoles. */
    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("An original PE path is required");
        Path module = Path.of(args[0]);
        var identity = PeImage.read(module, () -> false).identity();
        String name = forModule(module.getFileName().toString(), identity);
        System.out.println(Base64.getEncoder().encodeToString(name.getBytes(StandardCharsets.UTF_8)));
    }

    public static boolean portableLeaf(String name) {
        if (name == null || name.isBlank() || name.endsWith(" ") || name.endsWith(".") || name.length() > 255 ||
                name.getBytes(StandardCharsets.UTF_8).length > 255 ||
                name.chars().anyMatch(c -> c < 32 || "<>:\"/\\|?*".indexOf(c) >= 0)) return false;
        int dot = name.indexOf('.');
        String base = (dot < 0 ? name : name.substring(0, dot)).stripTrailing().toUpperCase(Locale.ROOT);
        return !base.matches("CON|PRN|AUX|NUL|CONIN\\$|CONOUT\\$|(?:COM|LPT)[1-9¹²³]");
    }
}
