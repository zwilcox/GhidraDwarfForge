import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.zip.DeflaterOutputStream;

/** Measure the selected JDK's default zlib stream independently of Forge's section writer. */
public final class FrameDeflateSize {
    public static void main(String[] args) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var zlib = new DeflaterOutputStream(bytes)) {
            System.in.transferTo(zlib);
        }
        System.out.println(bytes.size());
    }
}
