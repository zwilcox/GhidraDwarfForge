package ghidradwarfforge;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.Objects;

import ghidra.app.util.opinion.BinaryLoader;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.listing.Program;
import ghidradwarfforge.export.ExportBackend.Format;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeTarget;

/** Chooses the symbol backend by file bytes and checks it against the analyzed program. */
public final class ExporterPreflight {
    private ExporterPreflight() { }

    /** Explicit raw firmware has independent byte and target witnesses in its firmware session. */
    static Format select(String loader, FileDigests.Observation original, boolean rawFirmware) throws IOException {
        if (rawFirmware) {
            if (!BinaryLoader.BINARY_NAME.equals(loader)) throw new IOException("Raw firmware requires a Raw Binary program");
            return Format.ELF_DWARF;
        }
        var path = original.path();
        original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        byte[] magic;
        try (var input = Files.newInputStream(path)) {
            magic = input.readNBytes(4);
        }
        Format format;
        String expectedLoader;
        if (Arrays.equals(magic, new byte[] {0x7f, 'E', 'L', 'F'})) {
            format = Format.ELF_DWARF;
            expectedLoader = ElfLoader.ELF_NAME;
        }
        else if (magic.length >= 2 && magic[0] == 'M' && magic[1] == 'Z') {
            // PeImage verifies the PE signature, optional header and section table before staging.
            format = Format.PE_PDB;
            expectedLoader = PeLoader.PE_NAME;
        }
        else {
            throw new IOException("Unsupported executable format for " + path + " (Ghidra loader: " + loader + ")");
        }
        if (!expectedLoader.equals(loader)) {
            throw new IOException("Executable format mismatch: original requires " + expectedLoader + ", Ghidra reports " + loader);
        }
        return format;
    }

    static ExportModel.Target requirePeAgreement(Program program, PeImage image) {
        var target = PeTarget.fromImage(image);
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var language = program.getLanguage();
        if (!target.ghidraProcessor().equals(language.getProcessor().toString()) ||
                program.getDefaultPointerSize() != target.addressBytes() || language.isBigEndian() ||
                space.getSize() != target.addressBytes() * Byte.SIZE || !space.isMemorySpace() ||
                space.isOverlaySpace() || !space.equals(program.getImageBase().getAddressSpace())) {
            throw new IllegalArgumentException("PE/Ghidra target mismatch: COFF machine 0x%04x and %s, language %s".formatted(
                image.machine(), image.is64Bit() ? "PE32+" : "PE32", language.getLanguageID()));
        }
        return target;
    }

    public static String describe(Program program) {
        Objects.requireNonNull(program, "program");
        String executablePath = program.getExecutablePath();
        if (executablePath == null || executablePath.isBlank()) executablePath = "<unavailable>";
        String loader = program.getExecutableFormat();
        String backend;
        if (ElfLoader.ELF_NAME.equals(loader)) backend = "ELF/DWARF";
        else if (PeLoader.PE_NAME.equals(loader)) backend = "PE/PDB";
        else if (BinaryLoader.BINARY_NAME.equals(loader)) backend = "ELF/DWARF with explicit raw firmware profile";
        else backend = "unsupported executable format";
        return String.join(System.lineSeparator(),
            "GhidraDwarfForge preflight",
            "  program: " + program.getName(),
            "  executable path: " + executablePath,
            "  executable format: " + loader,
            "  backend for loader: " + backend,
            "  language: " + program.getLanguageID(),
            "  pointer size: " + program.getDefaultPointerSize(),
            "  image base: " + program.getImageBase());
    }
}
