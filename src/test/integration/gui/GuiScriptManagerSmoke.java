import java.awt.Component;
import java.awt.GraphicsEnvironment;
import java.awt.Rectangle;
import java.awt.Robot;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import javax.swing.JTable;

import docking.ComponentProvider;
import docking.widgets.table.AbstractSortedTableModel;
import docking.widgets.table.GTable;
import docking.widgets.table.GTableFilterPanel;
import docking.widgets.table.RowObjectTableModel;
import docking.widgets.tree.GTree;
import ghidra.GhidraApplicationLayout;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.services.ConsoleService;
import ghidra.app.services.ProgramManager;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.GhidraApplicationConfiguration;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.SwingUpdateManager;

/** Uses the installed Script Manager table and Run task, not direct script construction. */
public final class GuiScriptManagerSmoke {
    private static final boolean WITH_UNWIND = "1".equals(System.getenv("GHIDRA_GUI_UNWIND"));
    private static final String UNWIND_EXPORT = "ExportGhidraDwarfForgeWithUnwind.java";
    private static final String PREFLIGHT = "GhidraDwarfForge.java";
    private static final boolean WITH_COMPRESSION = "1".equals(System.getenv("GHIDRA_GUI_COMPRESSION"));
    private static final String EXPORT = WITH_COMPRESSION ? "ExportCompressedGhidraDwarfForge.java" :
        "ExportGhidraDwarfForge.java";
    private static final String LOADER_EXPORT = "ExportGhidraDwarfForgeWithGdbLoader.java";
    private static final String CONTEXT_EXPORT = "ExportGhidraDwarfForgeWithContext.java";
    private static final String MULTIFILE_EXPORT = "ExportGhidraDwarfForgeMultiFile.java";
    private static final boolean WITH_LOADER = "1".equals(System.getenv("GHIDRA_GUI_GDB_LOADER"));
    private static final String GUI_EQUATE = "GUI_EQUATE_VALUE";
    private static final long GUI_EQUATE_VALUE = 0x31415926L;

    private static String annotation(ghidra.program.model.listing.CommentType category) {
        return "GUI_ANNOTATION_" + category.name() + " λ */ \\";
    }

    private static final class ProbeFrontEnd extends FrontEndTool {
        ProbeFrontEnd(ProjectManager manager) {
            super(manager);
        }

        @Override
        protected void shutdown() {
            // The harness owns the process exit status and project cleanup.
        }
    }

    private static final class ProbeTool extends PluginTool {
        ProbeTool(Project project) {
            super(project, "GhidraDwarfForge Script Manager validation", true, true, false);
        }

        void disposeForTest() {
            super.dispose();
        }
    }

    public static void main(String[] arguments) {
        try {
            run(arguments);
            System.exit(0);
        }
        catch (Throwable failure) {
            failure.printStackTrace();
            System.exit(1);
        }
    }

    private static void run(String[] arguments) throws Exception {
        GuiTestSupport.require(arguments.length == 5,
            "expected ghidra-dir module-dir fixture result-dir function-address");
        GuiTestSupport.require(!GraphicsEnvironment.isHeadless(), "a real desktop is required");
        GuiTestSupport.require(!(WITH_COMPRESSION && WITH_LOADER), "select one GUI shortcut per journey");
        Path ghidra = Path.of(arguments[0]);
        Path module = Path.of(arguments[1]);
        Path fixture = Path.of(arguments[2]);
        Path results = Path.of(arguments[3]);
        GuiTableClickSmoke.run(Files.createDirectory(results.resolve("filter-focus-control")));
        GhidraApplicationConfiguration configuration = new GhidraApplicationConfiguration();
        configuration.setShowSplashScreen(false);
        configuration.setApplicationLogFile(results.resolve("application.log").toFile());
        configuration.setScriptLogFile(results.resolve("script.log").toFile());
        Application.initializeApplication(new GhidraApplicationLayout(ghidra.toFile()), configuration);
        GuiFileChooserSmoke.run(Files.createDirectory(results.resolve("file-chooser-control")));
        GuiTaskCancellation.verifyLauncherCancellation(results.resolve("task-launcher-cancellation"));
        GuiTableClickSmoke.runPendingFilter(
            Files.createDirectory(results.resolve("pending-filter-control")));

        Path projectDirectory = Files.createDirectory(results.resolve("project"));
        GhidraProject project = GhidraProject.createProject(projectDirectory.toString(),
            "ScriptManagerProbe", true);
        ProbeFrontEnd frontEnd = GuiTestSupport.onSwing(() -> {
            ProbeFrontEnd result = new ProbeFrontEnd(project.getProjectManager());
            result.setActiveProject(project.getProject());
            result.setVisible(true);
            return result;
        });
        try {
            ProbeTool tool = GuiTestSupport.onSwing(() -> {
                ProbeTool result = new ProbeTool(project.getProject());
                try {
                    result.addPlugins(java.util.List.of(
                        "ghidra.app.plugin.core.progmgr.ProgramManagerPlugin",
                        "ghidra.app.plugin.core.script.GhidraScriptMgrPlugin"
                    ));
                }
                catch (Exception failure) {
                    throw new RuntimeException(failure);
                }
                result.getToolFrame().setSize(1100, 800);
                result.setVisible(true);
                return result;
            });
            try {
                for (String script : new String[] { PREFLIGHT, EXPORT, LOADER_EXPORT, CONTEXT_EXPORT, MULTIFILE_EXPORT }) {
                    var found = GhidraScriptUtil.findScriptByName(script);
                    GuiTestSupport.require(found != null, "installed script was not discovered: " + script);
                    GuiTestSupport.require(found.getFile(false).toPath().toRealPath().equals(
                        module.resolve("ghidra_scripts").resolve(script).toRealPath()),
                        "Script Manager discovered a different source: " + found);
                }
                if (WITH_UNWIND) {
                    var found = GhidraScriptUtil.findScriptByName(UNWIND_EXPORT);
                    GuiTestSupport.require(found != null && found.getFile(false).toPath().toRealPath().equals(
                        module.resolve("ghidra_scripts").resolve(UNWIND_EXPORT).toRealPath()), "wrong installed unwind launcher");
                    runUnwindCase(tool, fixture, results, arguments[4]);
                }
                else for (boolean cancel : new boolean[] { false, true }) {
                    runCase(tool, fixture, results, arguments[4], cancel);
                }
            }
            finally {
                GuiTestSupport.onSwing(() -> { tool.disposeForTest(); return null; });
            }
        }
        finally {
            GuiTestSupport.onSwing(() -> { frontEnd.dispose(); return null; });
            project.close();
        }
        if (WITH_UNWIND) {
            Files.writeString(results.resolve("result.txt"), "installed-unwind-chooser=PASS\nchoices=7\nexports=4\ncancellations=3\n");
            System.out.println("gui-unwind=PASS");
            return;
        }
        Files.writeString(results.resolve("result.txt"),
            "installed-script-discovery=PASS\nnative-free-preflight-run=PASS\n" +
            "script-manager-export-selection=PASS\nscript-manager-export-cancellation=PASS\n" +
            "console-report-presentation=PASS\noriginal-input-preservation=PASS\n");
        System.out.println("gui-script-manager=PASS");
    }

    private static void runUnwindCase(ProbeTool tool, Path fixture, Path results, String range) throws Exception {
        Path restricted = Files.createDirectory(results.resolve("readonly"));
        Path input = Files.copy(fixture, restricted.resolve("fixture"));
        String originalHash = GuiTestSupport.sha256(input);
        ProgramManager manager = tool.getService(ProgramManager.class);
        ConsoleService console = tool.getService(ConsoleService.class);
        try (var imported = ProgramLoader.builder().source(input.toFile()).load()) {
            Object owner = new Object();
            Program program = imported.getPrimary().getDomainObject(owner);
            try {
                int transaction = program.startTransaction("Analyze unwind GUI fixture");
                try { new FlatProgramAPI(program, TaskMonitor.DUMMY).analyzeAll(program); }
                finally { program.endTransaction(transaction, true); }
                GuiTestSupport.onSwing(() -> { manager.openProgram(program); return null; });
                try (var permissions = new GuiTestSupport.ReadOnlyDirectory(restricted, results.resolve("permissions.txt"))) {
                    long modification = program.getModificationNumber();
                    for (String mode : java.util.List.of("cancel-main", "cancel-range", "cancel-pointer", "off", "strict",
                            "conditioned-no-pointers", "conditioned-fixed")) {
                        Path work = Files.createDirectory(results.resolve(mode));
                        Path output = Files.createDirectory(work.resolve("output"));
                        boolean cancel = mode.startsWith("cancel-");
                        var preserved = new java.util.LinkedHashMap<Path, String>();
                        if (cancel) for (String suffix : java.util.List.of(".dbg", ".dbg.c", ".dbg.unwind.json")) {
                            Path path = Files.writeString(output.resolve("fixture" + suffix), "previous generation " + suffix);
                            preserved.put(path, GuiTestSupport.sha256(path));
                        }
                        clearConsole(console);
                        var interaction = CompletableFuture.runAsync(() -> {
                            try {
                                var robot = new Robot(); robot.setAutoDelay(80);
                                var dialog = GuiTestSupport.dialog("Call-frame recovery");
                                var choices = (javax.swing.JComboBox<?>) GuiTestSupport.find(dialog,
                                    component -> component instanceof javax.swing.JComboBox<?>);
                                if (mode.equals("cancel-main")) {
                                    GuiTestSupport.onSwing(() -> {
                                        GuiTestSupport.require("Off".equals(choices.getSelectedItem()), "first unwind choice must be Off");
                                        return null;
                                    });
                                    GuiTestSupport.screenshot(robot, dialog, work.resolve("mode.png"));
                                    GuiTestSupport.clickButton(robot, dialog, "Cancel");
                                    return;
                                }
                                String selected = mode.equals("off") ? "Off" : mode.equals("strict") ? "Strict" : "Explicit memory conditions";
                                chooseUnwind(robot, dialog, selected);
                                GuiTestSupport.screenshot(robot, dialog, work.resolve("mode.png"));
                                GuiTestSupport.clickButton(robot, dialog, "OK");
                                if (selected.equals("Explicit memory conditions")) {
                                    dialog = GuiTestSupport.dialog("External stack condition");
                                    GuiTestSupport.screenshot(robot, dialog, work.resolve("range.png"));
                                    if (mode.equals("cancel-range")) { GuiTestSupport.clickButton(robot, dialog, "Cancel"); return; }
                                    GuiTestSupport.enterText("External stack condition", range);
                                    dialog = GuiTestSupport.dialog("External pointer condition");
                                    if (mode.equals("cancel-pointer")) {
                                        var pointerChoices = (javax.swing.JComboBox<?>) GuiTestSupport.find(dialog,
                                            component -> component instanceof javax.swing.JComboBox<?>);
                                        GuiTestSupport.onSwing(() -> {
                                            GuiTestSupport.require("No".equals(pointerChoices.getSelectedItem()), "first pointer choice must be No");
                                            return null;
                                        });
                                        GuiTestSupport.screenshot(robot, dialog, work.resolve("pointer.png"));
                                        GuiTestSupport.clickButton(robot, dialog, "Cancel"); return;
                                    }
                                    chooseUnwind(robot, dialog, mode.equals("conditioned-fixed") ? "Yes, record this condition" : "No");
                                    GuiTestSupport.screenshot(robot, dialog, work.resolve("pointer.png"));
                                    GuiTestSupport.clickButton(robot, dialog, "OK");
                                }
                                GuiTestSupport.operateChooser(output, work, false);
                            }
                            catch (Exception failure) { throw new RuntimeException(failure); }
                        });
                        launchFromTable(tool, UNWIND_EXPORT, work.resolve("manager.png"));
                        interaction.get(100, TimeUnit.SECONDS);
                        awaitConsole(console, cancel ? "User cancelled script." : "Finished!");
                        String transcript = consoleText(console);
                        Files.writeString(work.resolve("console.txt"), transcript);
                        if (cancel) {
                            GuiTestSupport.require(!transcript.contains("DWARF producer:") && !transcript.contains("symbol export PASS"), "cancelled chooser started exporter");
                            for (var item : preserved.entrySet()) GuiTestSupport.require(item.getValue().equals(GuiTestSupport.sha256(item.getKey())), "chooser cancellation changed previous files");
                        }
                        else {
                            GuiTestSupport.require(transcript.contains("symbol export PASS") && transcript.contains("DWARF producer: GhidraDwarfForge Java DWARF 5") &&
                                !transcript.contains("\"status\":\"FATAL\""), "GUI unwind export failed");
                            var coverage = GuiTestSupport.dialog(ghidradwarfforge.output.CoverageReportGui.TITLE);
                            var robot = new Robot();
                            GuiTestSupport.screenshot(robot, coverage, work.resolve("coverage.png"));
                            GuiTestSupport.clickButton(robot, coverage, "Close");
                            if (!mode.equals("off")) {
                                var evidence = com.google.gson.JsonParser.parseString(Files.readString(output.resolve("fixture.dbg.unwind.json"))).getAsJsonObject();
                                boolean expected = mode.equals("conditioned-fixed") || (mode.equals("conditioned-no-pointers") &&
                                    !"1".equals(System.getenv("GHIDRA_GUI_UNWIND_POINTER_REQUIRED")));
                                GuiTestSupport.require(evidence.get("hasPlan").getAsBoolean() == expected, "GUI selection changed expected frame eligibility");
                                GuiTestSupport.require(evidence.get("sidecarSha256").getAsString().equals(GuiTestSupport.sha256(output.resolve("fixture.dbg"))), "GUI evidence sidecar mismatch");
                                GuiTestSupport.require(evidence.get("sourceSha256").getAsString().equals(GuiTestSupport.sha256(output.resolve("fixture.dbg.c"))), "GUI evidence source mismatch");
                            }
                        }
                        try (var files = Files.list(output)) {
                            GuiTestSupport.require(files.count() == (mode.equals("off") ? 2 : 3), "unexpected GUI output count or staging leak");
                        }
                        GuiTestSupport.require(originalHash.equals(GuiTestSupport.sha256(input)) && modification == program.getModificationNumber(), "GUI export changed original or program");
                        Files.writeString(work.resolve("result.txt"), "choice=" + mode + "\nresult=PASS\n");
                    }
                }
                finally { GuiTestSupport.onSwing(() -> { manager.closeProgram(program, true); return null; }); }
            }
            finally { program.release(owner); }
        }
    }

    private static void chooseUnwind(Robot robot, java.awt.Dialog dialog, String selected) throws Exception {
        var choices = (javax.swing.JComboBox<?>) GuiTestSupport.find(dialog,
            component -> component instanceof javax.swing.JComboBox<?>);
        GuiTestSupport.require(choices != null, "unwind choice control missing");
        int index = GuiTestSupport.onSwing(() -> {
            for (int i = 0; i < choices.getItemCount(); i++) if (selected.equals(choices.getItemAt(i))) return i;
            throw new AssertionError("unwind choice missing: " + selected);
        });
        GuiTestSupport.foregroundWindow(choices);
        GuiTestSupport.click(robot, GuiTestSupport.bounds(choices), 1);
        robot.keyPress(java.awt.event.KeyEvent.VK_HOME); robot.keyRelease(java.awt.event.KeyEvent.VK_HOME);
        for (int i = 0; i < index; i++) { robot.keyPress(java.awt.event.KeyEvent.VK_DOWN); robot.keyRelease(java.awt.event.KeyEvent.VK_DOWN); }
        robot.keyPress(java.awt.event.KeyEvent.VK_ENTER); robot.keyRelease(java.awt.event.KeyEvent.VK_ENTER);
        robot.waitForIdle();
        GuiTestSupport.onSwing(() -> { GuiTestSupport.require(selected.equals(choices.getSelectedItem()), "unwind choice not applied"); return null; });
    }

    private static void runCase(ProbeTool tool, Path fixture, Path results,
            String functionAddress, boolean cancel) throws Exception {
        Path caseDirectory = Files.createDirectory(results.resolve(cancel ? "cancel" : "select"));
        Path restricted = Files.createDirectory(caseDirectory.resolve("readonly"));
        Path input = Files.copy(fixture, restricted.resolve("fixture"));
        Path chosen = Files.createDirectory(caseDirectory.resolve("chosen"));
        String originalHash = GuiTestSupport.sha256(input);
        ProgramManager manager = tool.getService(ProgramManager.class);
        ConsoleService console = tool.getService(ConsoleService.class);
        GuiTestSupport.require(manager != null && console != null, "missing real tool services");
        try (var imported = ProgramLoader.builder().source(input.toFile()).load()) {
            Object owner = new Object();
            Program program = imported.getPrimary().getDomainObject(owner);
            try {
                int transaction = program.startTransaction("Analyze GUI fixture");
                try {
                    new FlatProgramAPI(program, TaskMonitor.DUMMY).analyzeAll(program);
                    var address = program.getAddressFactory().getAddress(functionAddress);
                    var function = program.getFunctionManager().getFunctionAt(address);
                    GuiTestSupport.require(function != null, "missing fixture function at " + address);
                    function.setName("gui_recovered_add", SourceType.USER_DEFINED);
                    for (var category : ghidra.program.model.listing.CommentType.values()) {
                        program.getListing().setComment(address, category, annotation(category));
                    }
                    var enumeration = new ghidra.program.model.data.EnumDataType("GuiAnnotationValues", 4);
                    enumeration.add(GUI_EQUATE, GUI_EQUATE_VALUE);
                    var saved = program.getDataTypeManager().addDataType(enumeration,
                        ghidra.program.model.data.DataTypeConflictHandler.DEFAULT_HANDLER);
                    program.getEquateTable().createEquate(
                        ghidra.program.database.symbol.EquateManager.formatNameForEquate(saved.getUniversalID(), GUI_EQUATE_VALUE),
                        GUI_EQUATE_VALUE);
                    program.getEquateTable().createEquate("gui_recovered_add", 77);
                }
                finally {
                    program.endTransaction(transaction, true);
                }
                GuiTestSupport.onSwing(() -> { manager.openProgram(program); return null; });
                try (var permissions = new GuiTestSupport.ReadOnlyDirectory(restricted,
                        caseDirectory.resolve("permissions.txt"))) {
                    clearConsole(console);
                    launchFromTable(tool, PREFLIGHT, caseDirectory.resolve("preflight-manager.png"));
                    awaitConsole(console, "Symbol export was not requested.");
                    awaitConsole(console, "Finished!");
                    String preflight = consoleText(console);
                    GuiTestSupport.require(!preflight.contains("DWARF producer:"),
                        "preflight invoked the DWARF producer");
                    Files.writeString(caseDirectory.resolve("preflight-console.txt"), preflight);
                    clearConsole(console);
                    CompletableFuture<Void> interaction = CompletableFuture.runAsync(() -> {
                        try {
                            GuiTestSupport.operateChooser(chosen, caseDirectory, cancel);
                        }
                        catch (Exception failure) {
                            throw new RuntimeException(failure);
                        }
                    });
                    launchFromTable(tool, WITH_LOADER ? LOADER_EXPORT : EXPORT,
                        caseDirectory.resolve("export-manager.png"));
                    interaction.get(100, TimeUnit.SECONDS);
                    awaitConsole(console, "GhidraDwarfForge report: ");
                    awaitConsole(console, cancel ? "User cancelled script." : "Finished!");
                    String transcript = consoleText(console);
                    Files.writeString(caseDirectory.resolve("export-console.txt"), transcript);
                    GuiTestSupport.require(transcript.contains("DWARF producer: GhidraDwarfForge Java DWARF 5"),
                        "GUI export did not select the Java DWARF writer");
                    GuiTestSupport.require(transcript.contains(cancel ? "\"status\":\"CANCELLED\"" :
                        "GhidraDwarfForge symbol export PASS"), "missing expected GUI export result");
                    GuiTestSupport.require(!transcript.contains("\"status\":\"FATAL\""),
                        "GUI export reported fatal failure");
                    GuiTestSupport.require(originalHash.equals(GuiTestSupport.sha256(input)),
                        "original ELF changed");
                    GuiTestSupport.require(!Files.exists(restricted.resolve("fixture.dbg")) &&
                        !Files.exists(restricted.resolve("fixture.dbg.c")) &&
                        !Files.exists(restricted.resolve("fixture.dbg.gdb.py")),
                        "output was published in the restricted original directory");
                    try (var entries = Files.list(chosen)) {
                        GuiTestSupport.require(entries.count() == (cancel ? 0 : WITH_LOADER ? 3 : 2),
                            "wrong artifact count or staging files left behind");
                    }
                    if (!cancel) {
                        GuiTestSupport.require(transcript.contains("output policy: GUI fallback"),
                            "export did not use the selected output directory");
                        GuiTestSupport.require(Files.size(chosen.resolve("fixture.dbg")) > 0 &&
                            Files.size(chosen.resolve("fixture.dbg.c")) > 0,
                            "completed GUI artifact pair is missing");
                        String synthetic = Files.readString(chosen.resolve("fixture.dbg.c"));
                        var address = program.getAddressFactory().getAddress(functionAddress);
                        for (var category : ghidra.program.model.listing.CommentType.values()) {
                            String expected = annotation(category);
                            GuiTestSupport.require(expected.equals(program.getListing().getComment(category, address)),
                                "GUI export changed a saved annotation");
                            GuiTestSupport.require(synthetic.contains(ghidradwarfforge.source.AnnotationText.encode(
                                expected, 4096, () -> false)), "GUI export omitted annotation " + category);
                        }
                        GuiTestSupport.require(synthetic.contains("Lookup " + GUI_EQUATE + " [typed; unsigned 32 bits] = " + GUI_EQUATE_VALUE),
                            "GUI export omitted the typed equate lookup");
                        GuiTestSupport.require(program.getEquateTable().getEquate("gui_recovered_add").getValue() == 77,
                            "GUI export changed a conflicting saved equate");
                        Files.writeString(caseDirectory.resolve("annotations.txt"),
                            "all-listing-categories=PASS\ntyped-equate-catalog=PASS\nsaved-annotations-unchanged=PASS\n");
                        if (WITH_LOADER) {
                            GuiTestSupport.require(Files.size(chosen.resolve("fixture.dbg.gdb.py")) > 0,
                                "completed GUI companion is missing");
                            GuiTestSupport.require(transcript.contains("GDB companion"),
                                "GUI console does not identify the companion");
                        }
                        saveCoverageReport(caseDirectory);
                        if (!WITH_COMPRESSION && !WITH_LOADER) {
                            runContextChoices(tool, input, chosen, caseDirectory);
                            runMultiFileChoices(tool, input, chosen, caseDirectory);
                        }
                    }
                    ComponentProvider provider = tool.getComponentProvider("Console");
                    GuiTestSupport.onSwing(() -> {
                        tool.showComponentProvider(provider, true);
                        return null;
                    });
                    GuiTestSupport.screenshot(new Robot(), provider.getComponent(),
                        caseDirectory.resolve("console.png"));
                    Files.writeString(caseDirectory.resolve("result.txt"),
                        "script-manager-action=double-click\nchooser=" + (cancel ? "cancel" : "select") +
                        "\ngdb-loader=" + WITH_LOADER +
                        "\ncompression=" + WITH_COMPRESSION +
                        "\ninput_sha256=" + originalHash + "\nresult=PASS\n");
                }
                catch (Exception | Error failure) {
                    try {
                        Files.writeString(caseDirectory.resolve("failure-console.txt"),
                            consoleText(console));
                        GuiTestSupport.captureDesktop(caseDirectory);
                    }
                    catch (Exception diagnosticFailure) {
                        failure.addSuppressed(diagnosticFailure);
                    }
                    throw failure;
                }
                finally {
                    GuiTestSupport.onSwing(() -> { manager.closeProgram(program, true); return null; });
                }
            }
            finally {
                program.release(owner);
            }
        }
    }

    private static void runMultiFileChoices(ProbeTool tool, Path input, Path baseline, Path caseDirectory) throws Exception {
        Path root = Files.createDirectory(caseDirectory.resolve("source-files"));
        ConsoleService console = tool.getService(ConsoleService.class);
        String original = GuiTestSupport.sha256(input);
        String baselineSidecar = GuiTestSupport.sha256(baseline.resolve("fixture.dbg"));
        String baselineSource = GuiTestSupport.sha256(baseline.resolve("fixture.dbg.c"));
        java.util.Map<String, String> firstInventory = null;
        for (String mode : java.util.List.of("cancel", "invalid", "split", "repeat", "default")) {
            Path work = Files.createDirectory(root.resolve(mode));
            Path output = Files.createDirectory(work.resolve("output"));
            clearConsole(console);
            var interaction = CompletableFuture.runAsync(() -> {
                try {
                    if (!mode.equals("default")) {
                        var dialog = GuiTestSupport.dialog("Multi-file synthetic source");
                        var field = (javax.swing.JTextField) GuiTestSupport.find(dialog,
                            component -> component instanceof javax.swing.JTextField);
                        GuiTestSupport.require(field != null, "source line target field missing");
                        GuiTestSupport.onSwing(() -> {
                            if (mode.equals("cancel")) {
                                GuiTestSupport.require("1000".equals(field.getText()), "unexpected first source line target");
                            }
                            else field.setText(mode.equals("invalid") ? "0" : "8");
                            return null;
                        });
                        Robot robot = new Robot();
                        GuiTestSupport.screenshot(robot, dialog, work.resolve("source-lines.png"));
                        GuiTestSupport.clickButton(robot, dialog, mode.equals("cancel") ? "Cancel" : "OK");
                        if (mode.equals("invalid")) {
                            var error = GuiTestSupport.dialog(MULTIFILE_EXPORT);
                            GuiTestSupport.screenshot(robot, error, work.resolve("invalid-choice-error.png"));
                            GuiTestSupport.clickButton(robot, error, "OK");
                        }
                    }
                    if (!mode.equals("cancel") && !mode.equals("invalid")) {
                        GuiTestSupport.operateChooser(output, work, false);
                    }
                }
                catch (Exception failure) { throw new RuntimeException(failure); }
            });
            launchFromTable(tool, mode.equals("default") ? EXPORT : MULTIFILE_EXPORT, work.resolve("script-manager.png"));
            interaction.get(100, TimeUnit.SECONDS);
            awaitConsole(console, mode.equals("cancel") ? "User cancelled script." :
                mode.equals("invalid") ? "Error running script" : "Finished!");
            String transcript = consoleText(console);
            Files.writeString(work.resolve("console.txt"), transcript);
            if (mode.equals("cancel") || mode.equals("invalid")) {
                try (var files = Files.list(output)) { GuiTestSupport.require(files.count() == 0, "refused source choice wrote outputs"); }
                GuiTestSupport.require(!transcript.contains("DWARF producer:"), "refused source choice invoked the DWARF producer");
                if (mode.equals("invalid")) GuiTestSupport.require(transcript.contains("--source-lines requires a positive integer"),
                    "invalid source choice lacks diagnostic");
            }
            else {
                GuiTestSupport.require(transcript.contains("GhidraDwarfForge symbol export PASS") &&
                    !transcript.contains("\"status\":\"FATAL\""), "GUI source layout export failed");
                Path source = output.resolve("fixture.dbg.c");
                var bundle = ghidradwarfforge.output.SourceBundleFiles.open(source, () -> false).orElse(null);
                if (mode.equals("default")) {
                    GuiTestSupport.require(bundle == null && baselineSource.equals(GuiTestSupport.sha256(source)),
                        "multi-file selection changed subsequent ordinary export");
                    try (var files = Files.list(output)) { GuiTestSupport.require(files.count() == 2, "ordinary export left extra parts"); }
                }
                else {
                    GuiTestSupport.require(bundle != null && bundle.manifest().targetLines() == 8 && bundle.manifest().parts().size() > 1,
                        "source target did not partition the real export");
                    GuiTestSupport.require(bundle.manifest().logicalSourceSha256().equals(baselineSource),
                        "partitioning changed logical source");
                    var inventory = new java.util.TreeMap<String, String>();
                    for (Path file : bundle.files()) inventory.put(file.getFileName().toString(), GuiTestSupport.sha256(file));
                    try (var files = Files.list(output)) {
                        GuiTestSupport.require(files.count() == bundle.files().size() + 1, "incomplete or extra source artifacts");
                    }
                    if (firstInventory == null) firstInventory = inventory;
                    else GuiTestSupport.require(firstInventory.equals(inventory), "repeated GUI source bundle differs");
                }
            }
            GuiTestSupport.require(original.equals(GuiTestSupport.sha256(input)) &&
                baselineSidecar.equals(GuiTestSupport.sha256(baseline.resolve("fixture.dbg"))) &&
                baselineSource.equals(GuiTestSupport.sha256(baseline.resolve("fixture.dbg.c"))),
                "source choice changed original or prior outputs");
            Files.writeString(work.resolve("result.txt"), "choice=" + mode + "\nresult=PASS\n");
        }
    }

    private static void runContextChoices(ProbeTool tool, Path input, Path baseline, Path caseDirectory) throws Exception {
        Path root = Files.createDirectory(caseDirectory.resolve("source-context"));
        ConsoleService console = tool.getService(ConsoleService.class);
        String original = GuiTestSupport.sha256(input);
        String baselineSidecar = GuiTestSupport.sha256(baseline.resolve("fixture.dbg"));
        String baselineSource = GuiTestSupport.sha256(baseline.resolve("fixture.dbg.c"));
        for (String mode : java.util.List.of("Cancel", "Off", "Assembly", "P-code", "Both")) {
            Path work = Files.createDirectory(root.resolve(mode.toLowerCase(java.util.Locale.ROOT)));
            Path output = Files.createDirectory(work.resolve("output"));
            clearConsole(console);
            var interaction = CompletableFuture.runAsync(() -> {
                try {
                    var dialog = GuiTestSupport.dialog("Source context");
                    var choices = (javax.swing.JComboBox<?>) GuiTestSupport.find(dialog,
                        component -> component instanceof javax.swing.JComboBox<?>);
                    GuiTestSupport.require(choices != null, "context choice control is missing");
                    GuiTestSupport.onSwing(() -> {
                        // Ghidra's doAsk preserves the last explicit selection in this session.
                        String expected = switch (mode) {
                            case "P-code" -> "Assembly";
                            case "Both" -> "P-code";
                            default -> "Off";
                        };
                        GuiTestSupport.require(expected.equals(choices.getSelectedItem()),
                            "context initial/remembered choice differs: " + choices.getSelectedItem());
                        var actual = new java.util.ArrayList<Object>();
                        for (int i = 0; i < choices.getItemCount(); i++) actual.add(choices.getItemAt(i));
                        GuiTestSupport.require(actual.equals(java.util.List.of("Off", "Assembly", "P-code", "Both")),
                            "unexpected context choices: " + actual);
                        return null;
                    });
                    Robot robot = new Robot();
                    robot.setAutoDelay(80);
                    if (!mode.equals("Cancel")) {
                        GuiTestSupport.foregroundWindow(choices);
                        GuiTestSupport.click(robot, GuiTestSupport.bounds(choices), 1);
                        robot.keyPress(java.awt.event.KeyEvent.VK_HOME);
                        robot.keyRelease(java.awt.event.KeyEvent.VK_HOME);
                        int index = java.util.List.of("Off", "Assembly", "P-code", "Both").indexOf(mode);
                        for (int i = 0; i < index; i++) {
                            robot.keyPress(java.awt.event.KeyEvent.VK_DOWN);
                            robot.keyRelease(java.awt.event.KeyEvent.VK_DOWN);
                        }
                        robot.keyPress(java.awt.event.KeyEvent.VK_ENTER);
                        robot.keyRelease(java.awt.event.KeyEvent.VK_ENTER);
                        robot.waitForIdle();
                        GuiTestSupport.onSwing(() -> {
                            GuiTestSupport.require(mode.equals(choices.getSelectedItem()), "context selection differs");
                            return null;
                        });
                    }
                    GuiTestSupport.screenshot(robot, dialog, work.resolve("context-choice.png"));
                    GuiTestSupport.clickButton(robot, dialog, mode.equals("Cancel") ? "Cancel" : "OK");
                    if (!mode.equals("Cancel")) GuiTestSupport.operateChooser(output, work, false);
                }
                catch (Exception failure) { throw new RuntimeException(failure); }
            });
            launchFromTable(tool, CONTEXT_EXPORT, work.resolve("script-manager.png"));
            interaction.get(100, TimeUnit.SECONDS);
            awaitConsole(console, mode.equals("Cancel") ? "User cancelled script." : "Finished!");
            String transcript = consoleText(console);
            Files.writeString(work.resolve("console.txt"), transcript);
            try (var paths = Files.list(output)) {
                GuiTestSupport.require(paths.count() == (mode.equals("Cancel") ? 0 : 2), "context artifact count differs");
            }
            if (mode.equals("Cancel")) {
                GuiTestSupport.require(!transcript.contains("DWARF producer:") &&
                    !transcript.contains("GhidraDwarfForge symbol export PASS"), "cancelled choice started export");
            }
            else {
                GuiTestSupport.require(transcript.contains("GhidraDwarfForge symbol export PASS") &&
                    !transcript.contains("\"status\":\"FATAL\""), "context export failed");
                String source = Files.readString(output.resolve("fixture.dbg.c"));
                GuiTestSupport.require(source.contains("/* Ghidra instruction context ") != mode.equals("Off"),
                    "context toggle was not reflected in generated source");
                if (mode.equals("Off")) GuiTestSupport.require(baselineSource.equals(
                    GuiTestSupport.sha256(output.resolve("fixture.dbg.c"))), "off changed default source");
            }
            GuiTestSupport.require(original.equals(GuiTestSupport.sha256(input)) &&
                baselineSidecar.equals(GuiTestSupport.sha256(baseline.resolve("fixture.dbg"))) &&
                baselineSource.equals(GuiTestSupport.sha256(baseline.resolve("fixture.dbg.c"))),
                "context choice changed original or prior output pair");
            Files.writeString(work.resolve("result.txt"), "choice=" + mode + "\nresult=PASS\n");
        }
    }

    private static Path saveCoverageReport(Path directory) throws Exception {
        var dialog = GuiTestSupport.dialog(ghidradwarfforge.output.CoverageReportGui.TITLE);
        var robot = new Robot();
        GuiTestSupport.onSwing(() -> {
            var table = (javax.swing.JTable) GuiTestSupport.find(dialog,
                component -> "coverage-functions".equals(component.getName()));
            var summary = (javax.swing.JTextArea) GuiTestSupport.find(dialog,
                component -> "coverage-summary".equals(component.getName()));
            var details = (javax.swing.JTextArea) GuiTestSupport.find(dialog,
                component -> "coverage-details".equals(component.getName()));
            GuiTestSupport.require(table != null && table.getRowCount() > 0 && table.getColumnCount() == 8,
                "missing per-function coverage table");
            GuiTestSupport.require(summary.getText().contains("not execution coverage") &&
                summary.getText().contains("unknown scopes excluded"), "coverage summary hides metric limits");
            table.setRowSelectionInterval(0, 0);
            GuiTestSupport.require(details.getText().contains("Signature provenance:"), "missing function evidence");
            return null;
        });
        GuiTestSupport.foregroundWindow(((javax.swing.JDialog) dialog).getRootPane());
        requireCoverageOnScreen(dialog);
        GuiTestSupport.screenshot(robot, dialog, directory.resolve("coverage.png"));
        Path report = directory.resolve("coverage-report.json").toAbsolutePath();
        GuiTestSupport.clickButton(robot, dialog, "Save report...");
        var chooser = GuiTestSupport.dialog("Save coverage report");
        GuiTestSupport.onSwing(() -> {
            var filename = (javax.swing.JTextField) GuiTestSupport.find(chooser, component ->
                component instanceof javax.swing.JTextField && "filenameTextField".equals(component.getName()));
            GuiTestSupport.require(filename != null, "missing report filename field");
            filename.setText(report.toString());
            return null;
        });
        GuiTestSupport.clickButton(robot, chooser, "Save");
        GuiTestSupport.await("complete report save", () -> {
            var status = (javax.swing.JTextArea) GuiTestSupport.find(dialog,
                component -> "coverage-save-status".equals(component.getName()));
            GuiTestSupport.require(!status.getText().startsWith("Report save failed:"), status.getText());
            return status.getText().startsWith("Report saved:") ? Boolean.TRUE : null;
        });
        var retained = ghidradwarfforge.output.ExportReportClaims.readWithCoverage(report, () -> false);
        GuiTestSupport.require(retained.claims().schemaVersion() == 4 && retained.coverage() != null,
            "saved report lost schema-two coverage");
        GuiTestSupport.onSwing(() -> {
            var table = (javax.swing.JTable) GuiTestSupport.find(dialog,
                component -> "coverage-functions".equals(component.getName()));
            GuiTestSupport.require(table.getRowCount() == retained.coverage().coverage().functions().size(),
                "saved and displayed function populations differ");
            return null;
        });
        compareCoverageReports(dialog, robot, directory, report);
        GuiTestSupport.clickButton(robot, dialog, "Close");
        return report;
    }

    private static void compareCoverageReports(java.awt.Dialog dialog, Robot robot, Path directory, Path report) throws Exception {
        String original = Files.readString(report);
        chooseCoverageComparison(dialog, robot, report);
        checkCoverageComparison(robot, directory.resolve("comparison-identical.txt"), "Reported changes: 0", "does not prove declaration lineage");
        var changed = com.google.gson.JsonParser.parseString(original).getAsJsonObject();
        var first = changed.getAsJsonObject("coverage").getAsJsonArray("functions").get(0).getAsJsonObject();
        first.addProperty("name", first.get("name").getAsString() + " previous λ");
        Path previous = Files.writeString(directory.resolve("coverage-earlier.json"), changed.toString());
        chooseCoverageComparison(dialog, robot, previous);
        checkCoverageComparison(robot, directory.resolve("comparison-changed.txt"), "FUNCTION_RENAMED", "previous λ");
        var basic = com.google.gson.JsonParser.parseString(original).getAsJsonObject();
        basic.addProperty("schemaVersion", 3);
        basic.remove("coverage");
        Path basicFile = Files.writeString(directory.resolve("coverage-basic.json"), basic.toString());
        chooseCoverageComparison(dialog, robot, basicFile);
        checkCoverageComparison(robot, directory.resolve("comparison-basic-schema3.txt"), "INCOMPARABLE",
            "Coverage unavailable in the earlier report (schema 3)");
        var legacy = basic.deepCopy();
        legacy.addProperty("schemaVersion", 1);
        legacy.remove("producer");
        var historicalProducer = new com.google.gson.JsonObject();
        historicalProducer.addProperty("libdwarfVersion", "2.3.2");
        legacy.add("native", historicalProducer);
        Path legacyFile = Files.writeString(directory.resolve("coverage-legacy.json"), legacy.toString());
        chooseCoverageComparison(dialog, robot, legacyFile);
        checkCoverageComparison(robot, directory.resolve("comparison-incomparable.txt"), "INCOMPARABLE",
            "Coverage unavailable in the earlier report (schema 1)");
        Path malformed = Files.writeString(directory.resolve("coverage-malformed.json"), "{");
        chooseCoverageComparison(dialog, robot, malformed);
        GuiTestSupport.await("malformed comparison error", () -> {
            var status = (javax.swing.JTextArea) GuiTestSupport.find(dialog,
                component -> "coverage-save-status".equals(component.getName()));
            return status.getText().startsWith("Comparison failed:") ? Boolean.TRUE : null;
        });
        chooseCoverageComparison(dialog, robot, report);
        checkCoverageComparison(robot, directory.resolve("comparison-retry.txt"), "Reported changes: 0", "No differences in the compared evidence fields");
        GuiTestSupport.require(Files.readString(report).equals(original) && Files.readString(previous).equals(changed.toString()) &&
            Files.readString(basicFile).equals(basic.toString()) && Files.readString(legacyFile).equals(legacy.toString()) && Files.readString(malformed).equals("{"), "GUI comparison modified selected reports");
        Files.writeString(directory.resolve("comparison-result.txt"), "gui-comparison=PASS identical/changed/incomparable/malformed/retry/read-only\n");
    }

    private static void chooseCoverageComparison(java.awt.Dialog dialog, Robot robot, Path earlier) throws Exception {
        GuiTestSupport.foregroundWindow(((javax.swing.JDialog) dialog).getRootPane());
        GuiTestSupport.clickButton(robot, dialog, "Compare report...");
        var chooser = GuiTestSupport.dialog("Select earlier coverage report");
        GuiTestSupport.onSwing(() -> {
            var filename = (javax.swing.JTextField) GuiTestSupport.find(chooser, component ->
                component instanceof javax.swing.JTextField && "filenameTextField".equals(component.getName()));
            GuiTestSupport.require(filename != null, "missing earlier report filename field");
            filename.setText(earlier.toAbsolutePath().toString());
            return null;
        });
        GuiTestSupport.clickButton(robot, chooser, "Compare");
    }

    private static void checkCoverageComparison(Robot robot, Path result, String required, String detail) throws Exception {
        var dialog = GuiTestSupport.dialog(ghidradwarfforge.output.CoverageReportGui.COMPARISON_TITLE);
        String text = GuiTestSupport.onSwing(() -> {
            var area = (javax.swing.JTextArea) GuiTestSupport.find(dialog,
                component -> "coverage-comparison-result".equals(component.getName()));
            GuiTestSupport.require(area != null && !area.isEditable(), "missing read-only comparison results");
            GuiTestSupport.require(area.getText().contains(required) && area.getText().contains(detail), "comparison content mismatch: " + area.getText());
            return area.getText();
        });
        Files.writeString(result, text);
        GuiTestSupport.foregroundWindow(((javax.swing.JDialog) dialog).getRootPane());
        requireCoverageOnScreen(dialog);
        GuiTestSupport.screenshot(robot, dialog, Path.of(result + ".png"));
        GuiTestSupport.clickButton(robot, dialog, "Close comparison");
    }

    private static void requireCoverageOnScreen(java.awt.Dialog dialog) throws Exception {
        GuiTestSupport.onSwing(() -> {
            var configuration = dialog.getGraphicsConfiguration();
            var usable = new java.awt.Rectangle(configuration.getBounds());
            var insets = java.awt.Toolkit.getDefaultToolkit().getScreenInsets(configuration);
            usable.x += insets.left;
            usable.y += insets.top;
            usable.width -= insets.left + insets.right;
            usable.height -= insets.top + insets.bottom;
            GuiTestSupport.require(usable.contains(dialog.getBounds()),
                "coverage window exceeds usable desktop: " + dialog.getBounds() + " / " + usable);
            return null;
        });
    }

    private static void launchFromTable(ProbeTool tool, String filename, Path screenshot)
            throws Exception {
        ComponentProvider provider = tool.getComponentProvider("Script Manager");
        GuiTestSupport.require(provider != null, "real Script Manager provider is missing");
        GuiTestSupport.onSwing(() -> { tool.showComponentProvider(provider, true); return null; });
        JTable table = GuiTestSupport.await("installed Script Manager row " + filename, () -> {
            Component found = GuiTestSupport.find(provider.getComponent(), component -> {
                if (!(component instanceof JTable candidate) || !candidate.isShowing()) {
                    return false;
                }
                return findRow(candidate, filename) >= 0;
            });
            return (JTable) found;
        });
        Robot robot = new Robot();
        robot.setAutoDelay(80);
        // A visible floating provider can still be covered by Console/front end.
        // Provider activation intentionally focuses Ghidra's filter field.
        // Mouse dispatch needs the foreground window, not table keyboard focus.
        GuiTestSupport.foregroundWindow(table);
        GuiTestSupport.require(table instanceof GTable, "Script Manager no longer uses GTable");
        GTable scriptTable = (GTable) table;
        Object scriptList = readField(provider, "scriptList");
        SwingUpdateManager refresh = (SwingUpdateManager) readField(
            scriptList, "refreshUpdateManager");
        GTree categories = (GTree) readField(provider, "scriptCategoryTree");
        SwingUpdateManager treeFilter = (SwingUpdateManager) readField(
            categories, GTree.class, "filterUpdateManager");
        GuiTestSupport.await("Script Manager refresh, categories, filter and sort completion", () ->
            Boolean.TRUE.equals(readField(provider, "hasBeenRefreshed")) &&
                !refresh.isBusy() && !categories.isBusy() && !treeFilter.isBusy() &&
                isTableReady(scriptTable) ?
                    scriptTable : null);
        awaitTableReady(scriptTable);
        GuiTestSupport.onSwing(() -> {
            int index = findRow(table, filename);
            GuiTestSupport.require(index >= 0, "Script Manager target row disappeared");
            table.setRowSelectionInterval(index, index);
            table.scrollRectToVisible(table.getCellRect(index, findNameColumn(table), true));
            return null;
        });
        robot.waitForIdle();
        GuiTestSupport.screenshot(robot, provider.getComponent(), screenshot);
        int[] cell = GuiTestSupport.onSwing(() -> {
            int index = findRow(table, filename);
            GuiTestSupport.require(index >= 0 && !refresh.isBusy() && !categories.isBusy() &&
                !treeFilter.isBusy() && isTableReady(scriptTable),
                "Script Manager model changed before launch");
            return new int[] { index, findNameColumn(table) };
        });
        GuiTestSupport.doubleClickCell(robot, table, cell[0], cell[1], filename);
    }

    static void awaitTableReady(GTable table) throws Exception {
        GuiTestSupport.await("table filter and sort completion", () ->
            isTableReady(table) ? table : null);
        // Ghidra repairs row-object selection with invokeLater after filtering.
        // Drain that queued repair before selecting the final visible row.
        GuiTestSupport.onSwing(() -> null);
    }

    static boolean isTableReady(GTable table) {
        GTableFilterPanel<?> filter = table.getTableFilterPanel();
        GuiTestSupport.require(filter != null, "expected the real Ghidra table filter");
        SwingUpdateManager updater = (SwingUpdateManager) readField(
            filter, GTableFilterPanel.class, "filterUpdater");
        Object model = RowObjectTableModel.unwrap(table.getModel());
        return !updater.isBusy() && (!(model instanceof AbstractSortedTableModel<?> sorted) ||
            !sorted.isSortPending());
    }

    private static Object readField(Object owner, String name) {
        return readField(owner, owner.getClass(), name);
    }

    private static Object readField(Object owner, Class<?> ownerClass, String name) {
        // Pinned Ghidra 12.0.3 exposes no public filter/ScriptList busy query.
        // Observe their actual update managers; never flush or change their work.
        try {
            var field = ownerClass.getDeclaredField(name);
            field.setAccessible(true);
            return field.get(owner);
        }
        catch (ReflectiveOperationException failure) {
            throw new AssertionError("Ghidra readiness field changed: " + name, failure);
        }
    }

    private static int findNameColumn(JTable table) {
        for (int column = 0; column < table.getColumnCount(); column++) {
            if ("Name".equals(table.getColumnName(column))) {
                return column;
            }
        }
        throw new AssertionError("Script Manager Name column disappeared");
    }

    private static int findRow(JTable table, String filename) {
        for (int row = 0; row < table.getRowCount(); row++) {
            for (int column = 0; column < table.getColumnCount(); column++) {
                Object value = table.getValueAt(row, column);
                if (value != null && filename.equals(value.toString())) {
                    return row;
                }
            }
        }
        return -1;
    }

    private static void clearConsole(ConsoleService console) throws Exception {
        GuiTestSupport.onSwing(() -> { console.clearMessages(); return null; });
    }

    private static String consoleText(ConsoleService console) throws Exception {
        return GuiTestSupport.onSwing(() -> console.getText(0, console.getTextLength()));
    }

    private static void awaitConsole(ConsoleService console, String text) throws Exception {
        GuiTestSupport.await("console text: " + text, () -> {
            String actual = console.getText(0, console.getTextLength());
            return actual.contains(text) ? actual : null;
        });
    }
}
