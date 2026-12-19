package ghidradwarfforge.pe;

import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.targets.WindowsAmd64Frames;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WindowsAmd64FrameAdmissionTest {
    private static final int DATA_DIRECTORY = 0x80 + 24 + 112 + 3 * 8;
    private static final int TABLE = 0x300;
    private static final int UNWIND = 0x340;
    private static final int START = 0x1040;
    private static final int END = START + 32;
    private static final long PREFERRED_BASE = 0x140000000L;
    private static final long ENTRY = PREFERRED_BASE + START;
    private static final FunctionSymbol FUNCTION = new FunctionSymbol("original", ENTRY, END - START);
    private static final AddressSpace RAM = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
    private static final Program PROGRAM = (Program) Proxy.newProxyInstance(Program.class.getClassLoader(),
        new Class<?>[]{Program.class}, (proxy, method, args) -> {
            if (method.getName().equals("getImageBase")) return RAM.getAddress(PREFERRED_BASE);
            throw new AssertionError("Rejected frame evidence should not query " + method.getName());
        });

    @TempDir Path temporary;

    @Test
    void rejectsInvalidRuntimeFunctionTablesBeforeConsultingGhidraFunctions() throws Exception {
        for (int size : new int[]{13, 12_000_012}) {
            assertEquals(List.of("Omitted AMD64 frames: invalid AMD64 runtime function table size"),
                rejected(fixture(size), FUNCTION));
        }
        var overlapping = fixture(24);
        overlapping.putInt(TABLE + 12, START + 1).putInt(TABLE + 16, END + 10);
        for (var invalid : List.of(overlapping, fixture(12).putInt(TABLE + 4, START),
                fixture(12).putInt(TABLE + 4, 0x3001))) {
            assertEquals(List.of("Omitted AMD64 frames: unsorted or overlapping AMD64 runtime function table"),
                rejected(invalid, FUNCTION));
        }
    }

    @Test
    void omitsUnverifiedUnwindRecordsAndNonMatchingFunctionExtents() throws Exception {
        assertTrue(rejected(fixture(12).putInt(TABLE + 8, 0), FUNCTION).isEmpty());
        assertTrue(rejected(fixture(12).putInt(TABLE + 8, 0x1142), FUNCTION).isEmpty());
        assertTrue(rejected(fixture(12).put(UNWIND + 1, (byte) 32), FUNCTION).isEmpty());
        assertTrue(rejected(fixture(12), new FunctionSymbol("shorter", ENTRY, 9)).isEmpty());
        assertTrue(rejected(fixture(12), new FunctionSymbol("interior-entry", ENTRY,
            List.of(new FunctionRange(ENTRY - 1, 32)))).isEmpty());
        assertTrue(rejected(fixture(12), new FunctionSymbol("split", ENTRY,
            List.of(new FunctionRange(ENTRY, 5), new FunctionRange(ENTRY + 6, 20)))).isEmpty());
        var missing = rejected(fixture(12).putInt(TABLE + 8, 0x2040), FUNCTION);
        assertEquals(1, missing.size());
        assertTrue(missing.getFirst().startsWith("Omitted AMD64 frame for original:"));
    }

    private List<String> rejected(ByteBuffer fixture, FunctionSymbol function) throws Exception {
        Path input = Files.write(temporary.resolve("frame-evidence.exe"), fixture.array());
        var original = FileDigests.observe(input, () -> false);
        var image = PeImage.readObserved(original, () -> false);
        var diagnostics = new ArrayList<String>();
        assertTrue(WindowsAmd64Frames.extract(PROGRAM, image, original, List.of(function),
            TaskMonitor.DUMMY, diagnostics::add).isEmpty());
        assertArrayEquals(fixture.array(), Files.readAllBytes(input));
        return diagnostics;
    }

    private static ByteBuffer fixture(int tableSize) {
        var image = PeImageTest.fixture(true, true);
        image.putInt(DATA_DIRECTORY, 0x1100).putInt(DATA_DIRECTORY + 4, tableSize);
        image.putInt(TABLE, START).putInt(TABLE + 4, END).putInt(TABLE + 8, 0x1140);
        image.put(UNWIND, new byte[]{1, 4, 1, 0, 4, 0x42, 0, 0});
        return image;
    }
}
