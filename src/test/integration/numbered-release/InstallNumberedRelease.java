import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.framework.project.extensions.ExtensionInstaller;

public class InstallNumberedRelease extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path extensions = Application.getApplicationLayout().getExtensionInstallationDirs()
            .get(0).getFile(false).getCanonicalFile().toPath();
        if (!extensions.startsWith(Path.of(args[1]).toRealPath())) {
            throw new IllegalStateException("Ghidra selected settings outside the test directory");
        }
        if (!ExtensionInstaller.install(new File(args[0]))) {
            throw new IllegalStateException("Ghidra rejected the release ZIP");
        }
        Path module = extensions.resolve("GhidraDwarfForge").toRealPath();
        Files.writeString(Path.of(args[2]), module.toString());
    }
}
