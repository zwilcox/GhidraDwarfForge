package ghidradwarfforge;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GhidraExportHostTest {
    @TempDir Path temporary;

    @Test
    @ResourceLock(Resources.SYSTEM_PROPERTIES)
    void previewsOnAnUnsupportedHostAndRefusesExportBeforeReadingTheInput() {
        var messages = new ArrayList<String>();
        var diagnostics = new ArrayList<String>();
        var script = new GhidraScript() {
            @Override protected void run() { throw new AssertionError("expected the production export command"); }
            @Override public void println(String message) { messages.add(message); }
            @Override public void printerr(String message) { diagnostics.add(message); }
        };
        var program = (Program) Proxy.newProxyInstance(Program.class.getClassLoader(), new Class<?>[]{Program.class},
            (proxy, method, arguments) -> switch (method.getName()) {
                case "getExecutablePath", "getImageBase" -> null;
                case "getExecutableFormat" -> "Executable and Linking Format (ELF)";
                case "getName" -> "host preflight";
                case "getLanguageID" -> new LanguageID("x86:LE:64:default");
                case "getDefaultPointerSize" -> 8;
                default -> throw new AssertionError("unexpected program access: " + method.getName());
            });
        Path output = temporary.resolve("refused.dbg");
        String host = System.getProperty("os.name");
        String expected = "GhidraDwarfForge export requires a Linux or Windows host (found unsupported test host)";
        try {
            System.setProperty("os.name", "unsupported test host");
            script.setScriptArgs(new String[0]);
            assertDoesNotThrow(() -> GhidraExportCommand.run(script, null, program, TaskMonitor.DUMMY));
            assertTrue(messages.stream().anyMatch(message -> message.contains("Symbol export was not requested")));

            script.setScriptArgs(new String[]{"--export", "--output=" + output});
            var failure = assertThrows(IOException.class,
                () -> GhidraExportCommand.run(script, null, program, TaskMonitor.DUMMY));
            assertEquals(expected, failure.getMessage());
        }
        finally {
            System.setProperty("os.name", host);
        }
        assertEquals(1, diagnostics.size());
        assertTrue(diagnostics.getFirst().contains(expected));
        assertTrue(Files.notExists(output));
    }
}
