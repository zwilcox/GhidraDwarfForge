package ghidradwarfforge.targets;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pe.PeImage;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Check frame admission using real x86 decoding and the same bytes in an original PE image. */
public final class WindowsI386FrameAdmissionSmoke {
    private static final long IMAGE_BASE = 0x400000;
    private static final long TEXT_ADDRESS = IMAGE_BASE + 0x1000;
    private static final int TEXT_OFFSET = 0x200;
    private static final int TEXT_SIZE = 0x200;

    private record Sample(String name, int offset, String code, String rejection) { }

    private static final List<Sample> SAMPLES = List.of(
        new Sample("ordinary", 0x00, "c3", null),
        new Sample("settings", 0x10, "90c3", null),
        new Sample("flags", 0x20, "9cc3", "unsupported frame instruction"),
        new Sample("indirect", 0x30, "ffd0c3", "unmodeled instruction"),
        new Sample("wrong_cleanup", 0x40, "c20400", "inconsistent return or stack parameter cleanup"),
        new Sample("mixed_cleanup", 0x50, "85c07401c3c20400", "inconsistent return or stack parameter cleanup"),
        new Sample("no_return", 0x60, "ebfe", "no decoded return"),
        new Sample("store_through_unknown_base", 0x70, "8903c3", "store lacks a stack or relocated image operand"),
        new Sample("store_through_esp", 0x80, "89442404c3", null),
        new Sample("store_through_scaled_index", 0x90, "895cf404c3", "store lacks a stack or relocated image operand"),
        new Sample("push_memory", 0xa0, "ff74240483c404c3", null),
        new Sample("push_immediate", 0xb0, "680000000058c3", null),
        new Sample("repeated_callee", 0xc0, "e83bffffffe836ffffffc3", null));

    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        var file = Files.createTempFile("forge-i386-admission-", ".exe");
        try {
            byte[] text = new byte[TEXT_SIZE];
            for (var sample : SAMPLES) {
                byte[] code = HexFormat.of().parseHex(sample.code());
                System.arraycopy(code, 0, text, sample.offset(), code.length);
            }
            writeImage(file, text);
            var identity = FileDigests.observe(file, () -> false);
            var image = PeImage.readObserved(identity, () -> false);
            var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:32:default"));
            Object owner = new Object();
            var program = new ProgramDB("Windows x86 frame admission", language,
                language.getCompilerSpecByID(new CompilerSpecID("windows")), owner);
            try (var channel = FileChannel.open(file)) {
                int transaction = program.startTransaction("frame admission controls");
                try {
                    var original = new WindowsI386Input(image, channel, () -> false);
                    var functions = prepare(program, text, original);
                    checkAnalystSettings(program, original, functions.get("settings"));
                    var diagnostics = new ArrayList<String>();
                    var accepted = new FunctionSymbol("ordinary", TEXT_ADDRESS, 1);
                    var caller = new FunctionSymbol("repeated_callee", TEXT_ADDRESS + 0xc0, 11);
                    var rejected = new FunctionSymbol("flags", TEXT_ADDRESS + 0x20, 2);
                    var frames = WindowsI386Frames.extract(program, image, identity,
                        List.of(caller, accepted, rejected, accepted, rejected), 0, TaskMonitor.DUMMY, diagnostics::add);
                    if (frames.size() != 2 || frames.getFirst().address() != TEXT_ADDRESS ||
                            frames.getLast().address() != caller.address() || diagnostics.size() != 1 ||
                            !diagnostics.getFirst().contains("unsupported frame instruction")) {
                        throw new AssertionError("Unsupported frame was emitted or a valid frame was lost: " + diagnostics);
                    }
                }
                finally { program.endTransaction(transaction, false); }
            }
            finally { program.release(owner); }
            var otherCompiler = new ProgramDB("foreign x86 ABI", language,
                language.getCompilerSpecByID(new CompilerSpecID("gcc")), owner);
            try {
                var frames = WindowsI386Frames.extract(otherCompiler, image, identity,
                    List.of(new FunctionSymbol("ordinary", TEXT_ADDRESS, 1)), 0, TaskMonitor.DUMMY,
                    diagnostic -> { throw new AssertionError("Inapplicable ABI was analyzed: " + diagnostic); });
                if (!frames.isEmpty()) throw new AssertionError("Windows frame facts were extended to GCC's ABI");
            }
            finally { otherCompiler.release(owner); }
            if (!identity.digest().equals(FileDigests.observe(file, () -> false).digest())) {
                throw new AssertionError("Frame extraction changed the original image bytes");
            }
        }
        finally { Files.deleteIfExists(file); }
        System.out.println("windows-i386-frame-admission=PASS");
    }

    private static Map<String, Function> prepare(ProgramDB program, byte[] text, WindowsI386Input original) throws Exception {
        var start = program.getAddressFactory().getDefaultAddressSpace().getAddress(TEXT_ADDRESS);
        program.getMemory().createInitializedBlock(".text", start, text.length, (byte) 0, TaskMonitor.DUMMY, false)
            .setExecute(true);
        program.getMemory().setBytes(start, text);
        var functions = new HashMap<String, Function>();
        var integer = new IntegerDataType(program.getDataTypeManager());
        for (var sample : SAMPLES) {
            var entry = start.add(sample.offset());
            var body = new AddressSet(entry, entry.add(sample.code().length() / 2 - 1));
            if (!new DisassembleCommand(entry, body, true).applyTo(program, TaskMonitor.DUMMY)) {
                throw new AssertionError("Disassembly failed for " + sample.name());
            }
            var function = program.getFunctionManager().createFunction(sample.name(), entry, body, SourceType.USER_DEFINED);
            var result = new ReturnParameterImpl(integer, program);
            if (sample.name().equals("mixed_cleanup")) {
                function.updateFunction("__stdcall", result, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true, SourceType.USER_DEFINED, new ParameterImpl("value", integer, program));
            } else {
                function.updateFunction("__cdecl", result, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true, SourceType.USER_DEFINED);
            }
            if (sample.rejection() == null) WindowsI386Capture.capture(program, function, original, 0, TaskMonitor.DUMMY);
            else requireRejection(program, original, function, sample.rejection());
            functions.put(sample.name(), function);
        }
        return functions;
    }

    private static void checkAnalystSettings(ProgramDB program, WindowsI386Input original, Function function) throws Exception {
        String ordinaryEntry = "expected a contiguous ordinary entry and fixed signature";
        requireRejection(program, original, null, ordinaryEntry);
        function.setNoReturn(true);
        requireRejection(program, original, function, ordinaryEntry);
        function.setNoReturn(false);
        function.setVarArgs(true);
        requireRejection(program, original, function, ordinaryEntry);
        function.setVarArgs(false);
        function.setCallFixup("unproved-call-fixup");
        requireRejection(program, original, function, ordinaryEntry);
        function.setCallFixup(null);
        function.setCallingConvention(Function.UNKNOWN_CALLING_CONVENTION_STRING);
        requireRejection(program, original, function, ordinaryEntry);
        function.setCallingConvention("__cdecl");
        function.setCustomVariableStorage(true);
        requireRejection(program, original, function, "no ordinary ABI-backed parameter layout");
        function.setCustomVariableStorage(false);
        var body = function.getBody();
        var split = new AddressSet(body);
        split.add(function.getEntryPoint().add(8));
        function.setBody(split);
        requireRejection(program, original, function, ordinaryEntry);
        function.setBody(new AddressSet(function.getEntryPoint().subtract(1), body.getMaxAddress()));
        requireRejection(program, original, function, ordinaryEntry);
        function.setBody(body);
    }

    private static void requireRejection(ProgramDB program, WindowsI386Input original, Function function, String message)
            throws Exception {
        try {
            WindowsI386Capture.capture(program, function, original, 0, TaskMonitor.DUMMY);
        }
        catch (IllegalArgumentException rejection) {
            if (rejection.getMessage().startsWith(message)) return;
            throw new AssertionError("Unexpected admission diagnostic for " + function + ": " + rejection.getMessage(), rejection);
        }
        throw new AssertionError("Frame capture unexpectedly admitted " + function);
    }

    private static void writeImage(Path file, byte[] text) throws Exception {
        var pe = ByteBuffer.allocate(TEXT_OFFSET + TEXT_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        pe.putShort(0, (short) 0x5a4d).putInt(60, 0x80).putInt(0x80, 0x4550);
        pe.putShort(0x84, (short) 0x14c).putShort(0x86, (short) 1).putShort(0x94, (short) 224)
            .putShort(0x96, (short) 1);
        int optional = 0x98;
        pe.putShort(optional, (short) 0x10b).putInt(optional + 28, (int) IMAGE_BASE)
            .putInt(optional + 56, 0x2000).putInt(optional + 60, TEXT_OFFSET).putInt(optional + 92, 16);
        int section = optional + 224;
        pe.putInt(section + 8, TEXT_SIZE).putInt(section + 12, 0x1000)
            .putInt(section + 16, TEXT_SIZE).putInt(section + 20, TEXT_OFFSET).putInt(section + 36, 0x60000020);
        pe.put(TEXT_OFFSET, text);
        Files.write(file, pe.array());
    }
}
