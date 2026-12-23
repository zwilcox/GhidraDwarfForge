package ghidradwarfforge.nativeapi;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionSymbol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The Java API must not report success for an original that it could not describe. */
class DamagedOriginalTest {
    private static final byte[] NAMES = "\0.text\0.shstrtab\0".getBytes(StandardCharsets.US_ASCII);
    private static final int NAME_INDEX = 62;

    @TempDir
    Path directory;

    @Test
    void objectFile() throws Exception {
        Path input = Files.write(directory.resolve("object.o"), elf(false));
        Path output = directory.resolve("object.dbg");
        require(export(input, output, 0).isEmpty(), "valid object file caused a warning");
        require(ElfImage.read(output).sections().stream().anyMatch(section -> section.name().equals(".text") &&
            section.size() == 16), "object sidecar lost its code section");
        Files.delete(output);

        damage(input);
        try {
            export(input, output, 0);
            throw new AssertionError("export reported success for a damaged object file");
        }
        catch (IllegalArgumentException expected) {
            require(expected.getMessage().contains("name table index"), "wrong failure: " + expected);
        }
        require(Files.notExists(output), "refused export left a sidecar");
    }

    @Test
    void executable() throws Exception {
        Path input = Files.write(directory.resolve("program"), elf(true));
        Path output = directory.resolve("program.dbg");
        require(export(input, output, 0x401000).isEmpty(), "valid executable caused a warning");

        damage(input);
        var warnings = export(input, output, 0x401000);
        require(warnings.size() == 1 && warnings.getFirst().startsWith("Original ELF section table was not used (") &&
            warnings.getFirst().contains("name table index"), "damaged section table was not reported once: " + warnings);
        require(ElfImage.read(output).sections().stream().anyMatch(section -> section.virtualAddress() == 0x401000 &&
            section.size() == 16), "sidecar lost the code that its program headers describe");
    }

    private static List<String> export(Path input, Path output, long function) throws Exception {
        var warnings = new ArrayList<String>();
        new MinimalDwarfSidecarExporter().export(input, output, List.of(new FunctionSymbol("work", function, 16)), null,
            null, "work.c", () -> false, List.of(), warnings::add);
        return warnings;
    }

    private static void damage(Path input) throws Exception {
        byte[] bytes = Files.readAllBytes(input);
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putShort(NAME_INDEX, (short) 0xfeff);
        Files.write(input, bytes);
    }

    /** An x86-64 file with 16 bytes of code, either as an object or as an executable with one PT_LOAD. */
    private static byte[] elf(boolean executable) {
        int code = 128;
        int names = code + 16;
        int sections = 192;
        long address = executable ? 0x401000 : 0;
        var file = ByteBuffer.allocate(sections + 3 * 64).order(ByteOrder.LITTLE_ENDIAN);
        file.put(new byte[] { 0x7f, 'E', 'L', 'F', 2, 1, 1 }).position(16);
        file.putShort((short) (executable ? 2 : 1)).putShort((short) 62).putInt(1);
        file.putLong(address).putLong(executable ? 64 : 0).putLong(sections).putInt(0);
        file.putShort((short) 64).putShort((short) 56).putShort((short) (executable ? 1 : 0));
        file.putShort((short) 64).putShort((short) 3).putShort((short) 2);
        if (executable) {
            file.putInt(1).putInt(5).putLong(code).putLong(address).putLong(address).putLong(16).putLong(16).putLong(1);
        }
        byte[] instructions = new byte[16];
        Arrays.fill(instructions, (byte) 0x90);
        instructions[15] = (byte) 0xc3;
        file.position(code).put(instructions).put(NAMES);
        section(file.position(sections + 64), 1, 1, 6, address, code, 16);
        section(file.position(sections + 128), 7, 3, 0, 0, names, NAMES.length);
        return file.array();
    }

    private static void section(ByteBuffer file, int name, int type, long flags, long address, long offset, long size) {
        file.putInt(name).putInt(type).putLong(flags).putLong(address).putLong(offset).putLong(size)
            .putInt(0).putInt(0).putLong(1).putLong(0);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
