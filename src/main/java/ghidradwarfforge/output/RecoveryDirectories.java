package ghidradwarfforge.output;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import java.io.Closeable;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.LinkedHashMap;
import java.util.Map;

/** Keeps directory identities stable from authentication through the last recovery operation. */
final class RecoveryDirectories implements AutoCloseable {
    private interface Linux extends Library {
        Linux C = Native.load("c", Linux.class, Map.of(Library.OPTION_STRING_ENCODING, System.getProperty("sun.jnu.encoding")));
        Pointer opendir(String name);
        int dirfd(Pointer directory);
        int closedir(Pointer directory);
    }

    private record Held(Path path, Closeable handle) { }
    private final LinkedHashMap<Path, Held> directories = new LinkedHashMap<>();

    /** The caller supplies the canonical public name and, for a child, its path through the held parent. */
    Path pin(Path name, Path throughParent) throws IOException {
        Held previous = directories.get(name);
        if (previous != null) return previous.path();
        Held opened;
        String os = System.getProperty("os.name");
        if (os.equals("Linux")) opened = openLinux(throughParent);
        else if (os.startsWith("Windows")) {
            // Without delete sharing on each ancestor the absolute path stays bound to these directories.
            if (name.getParent() != null) pin(name.getParent(), name.getParent());
            opened = new Held(name, WindowsRecoveryAccess.pinDirectory(name));
        }
        else throw new IOException("Recovery directory handles are unavailable on " + os);
        directories.put(name, opened);
        return opened.path();
    }

    private static Held openLinux(Path path) throws IOException {
        if (!Path.of(path.toString()).equals(path)) throw new IOException("Unrepresentable recovery directory: " + path);
        Pointer stream = Linux.C.opendir(path.toString());
        if (stream == null) throw new IOException("Cannot open recovery directory " + path + " (errno " + Native.getLastError() + ")");
        try {
            int fd = Linux.C.dirfd(stream);
            if (fd < 0) throw new IOException("Cannot identify open recovery directory: " + path);
            Path held = Path.of("/proc/self/fd", Integer.toString(fd), ".");
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            var opened = Files.readAttributes(held, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isDirectory() || attributes.fileKey() == null || !attributes.fileKey().equals(opened.fileKey())) {
                throw new IOException("Selected recovery directory changed or is a link: " + path);
            }
            return new Held(held, () -> Linux.C.closedir(stream));
        }
        catch (IOException | RuntimeException | Error failure) {
            Linux.C.closedir(stream);
            throw failure;
        }
    }

    void verifyNames() throws IOException {
        for (var item : directories.entrySet()) {
            if (!Files.isSameFile(item.getKey(), item.getValue().path())) {
                throw new IOException("Selected recovery directory moved: " + item.getKey());
            }
        }
    }

    IOException describe(IOException failure) {
        String message = failure.getMessage();
        if (message == null) return failure;
        for (var item : directories.entrySet()) {
            message = message.replace(item.getValue().path().toString(), item.getKey().toString());
        }
        return message.equals(failure.getMessage()) ? failure : new IOException(message, failure);
    }

    @Override
    public void close() throws IOException {
        for (Held held : directories.reversed().values()) held.handle().close();
    }
}
