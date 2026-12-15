package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.function.IntFunction;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PublicationHostDiagnosticsTest {
    @Test
    void keepsTheOriginalErrnoWhenLibcCannotDescribeIt() {
        Path stage = Path.of("stage");
        Path destination = Path.of("destination");
        List<IntFunction<String>> unavailable = List.of(error -> null, error -> "  ", error -> {
            throw new UnsatisfiedLinkError("strerror is unavailable");
        }, error -> {
            throw new IllegalStateException("strerror failed");
        });
        for (var description : unavailable) {
            var failure = assertDoesNotThrow(() ->
                LinuxAtomicRename.failedRename(stage, destination, "exchange", 2, description));
            assertEquals("Linux atomic exchange rename failed (errno=2) from stage to destination", failure.getMessage());
        }
        var described = LinuxAtomicRename.failedRename(stage, destination, "exchange", 2, error -> "error " + error);
        assertEquals("Linux atomic exchange rename failed (errno=2: error 2) from stage to destination",
            described.getMessage());
    }

    @Test
    void wrapsWindowsNativeInitializationWithoutFallingBack() throws Exception {
        PublicationExchange nativeExchange = (privateName, publicName) -> { };
        assertSame(nativeExchange, PublicationExchange.open("Windows 11", () -> nativeExchange));
        for (var cause : List.of(new UnsatisfiedLinkError("KtmW32 is unavailable"),
                new IllegalStateException("native exchange unavailable"))) {
            var failure = assertThrows(IOException.class, () -> PublicationExchange.open("Windows 11", () -> {
                if (cause instanceof LinkageError linkage) throw linkage;
                throw (RuntimeException) cause;
            }));
            assertEquals("Windows transactional rename is unavailable", failure.getMessage());
            assertSame(cause, failure.getCause());
        }
        var unsupported = assertThrows(IOException.class, () -> PublicationExchange.open("Darwin", () -> {
            throw new AssertionError("unsupported host attempted to load a publication backend");
        }));
        assertEquals("GhidraDwarfForge export requires a Linux or Windows host (found Darwin)",
            unsupported.getMessage());
    }
}
