package ghidradwarfforge;

import java.util.Objects;

import ghidra.program.model.listing.Program;

/** Checks the selected program before starting a GUI or headless export. */
public final class ExporterPreflight {

    private ExporterPreflight() {
    }

    public static String describe(Program program) {
        Objects.requireNonNull(program, "program");

        String executablePath = program.getExecutablePath();
        if (executablePath == null || executablePath.isBlank()) {
            executablePath = "<unavailable>";
        }

        return String.join(System.lineSeparator(),
            "GhidraDwarfForge preflight",
            "  program: " + program.getName(),
            "  executable path: " + executablePath,
            "  executable format: " + program.getExecutableFormat(),
            "  language: " + program.getLanguageID(),
            "  pointer size: " + program.getDefaultPointerSize(),
            "  image base: " + program.getImageBase());
    }
}
