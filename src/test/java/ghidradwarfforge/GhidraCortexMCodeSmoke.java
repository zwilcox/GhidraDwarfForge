package ghidradwarfforge;

import java.io.File;
import java.math.BigInteger;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.firmware.FirmwareTarget;

/** Actual Ghidra Cortex and v8-M decoding of real encodings against each raw firmware profile. */
public final class GhidraCortexMCodeSmoke {
    private static int checks;

    /** Little-endian Thumb encodings: BL and DMB SY, the case, then BX LR. */
    private static final String PREFIX = "00f000f8" + "bff35f8f";
    private static final String SUFFIX = "7047";

    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        var v6m = Set.of("cortex-m0", "cortex-m0plus");
        var noFpu = Set.of("cortex-m0", "cortex-m0plus", "cortex-m3", "cortex-m4", "cortex-m7", "cortex-m33");
        var singleOnly = Set.of("cortex-m4f", "cortex-m33f");
        var cases = new LinkedHashMap<String, Map.Entry<String, Set<String>>>();
        cases.put("ARMv6-M subset", Map.entry("", Set.of()));
        cases.put("LDR.W", Map.entry("d1f80000", v6m));
        cases.put("CBZ", Map.entry("00b10046", v6m));
        cases.put("IT EQ", Map.entry("08bf0046", v6m));
        cases.put("VADD.F32", Map.entry("30ee200a", noFpu));
        var doubleRefused = new java.util.HashSet<>(noFpu);
        doubleRefused.addAll(singleOnly);
        cases.put("VADD.F64 D0", Map.entry("30ee010b", doubleRefused));
        var upperRefused = new java.util.HashSet<>(FirmwareTarget.profileNames());
        cases.put("VADD.F64 D16", Map.entry("70eea10b", upperRefused));
        var language = DefaultLanguageService.getLanguageService();
        for (String profile : FirmwareTarget.profileNames()) {
            var target = FirmwareTarget.select(profile);
            for (var entry : cases.entrySet()) {
                byte[] code = HexFormat.of().parseHex(PREFIX + entry.getValue().getKey() + SUFFIX);
                var lang = language.getLanguage(new LanguageID(target.languageId()));
                Object owner = new Object();
                var program = new ProgramDB("cortex-m-code", lang, lang.getDefaultCompilerSpec(), owner);
                try {
                    int tx = program.startTransaction("test-only decoded code");
                    try {
                        var base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
                        var end = base.add(code.length - 1);
                        program.getMemory().createInitializedBlock("flash", base, code.length, (byte) 0,
                            TaskMonitor.DUMMY, false);
                        program.getMemory().setBytes(base, code);
                        program.getProgramContext().setValue(program.getRegister("TMode"), base, end, BigInteger.ONE);
                        if (!new DisassembleCommand(base, new AddressSet(base, end), false).applyTo(program)) {
                            throw new AssertionError("fixture failed to decode: " + entry.getKey());
                        }
                        requireDecoded(program, base, end, entry.getKey());
                        program.getFunctionManager().createFunction("fixture", base, new AddressSet(base, end),
                            SourceType.USER_DEFINED);
                        boolean refused = entry.getValue().getValue().contains(profile);
                        try {
                            GhidraCortexMCode.require(program, target, TaskMonitor.DUMMY);
                            if (refused) throw new AssertionError(profile + " accepted " + entry.getKey());
                        }
                        catch (IllegalArgumentException expected) {
                            if (!refused || !expected.getMessage().startsWith("Raw firmware profile " + profile + ": ") ||
                                    !expected.getMessage().endsWith("or correct the disassembly")) {
                                throw new AssertionError(profile + " " + entry.getKey(), expected);
                            }
                        }
                        checks++;
                    }
                    finally { program.endTransaction(tx, false); }
                }
                finally { program.release(owner); }
            }
        }
        System.out.println("ghidra-cortex-m-code=PASS checks=" + checks);
    }

    private static void requireDecoded(ProgramDB program, ghidra.program.model.address.Address base,
            ghidra.program.model.address.Address end, String label) {
        var mnemonics = new java.util.ArrayList<String>();
        for (var instruction : program.getListing().getInstructions(new AddressSet(base, end), true)) {
            mnemonics.add(instruction.getMnemonicString().toLowerCase(java.util.Locale.ROOT));
        }
        if (mnemonics.size() < 3 || !mnemonics.subList(0, 2).equals(List.of("bl", "dmb")) ||
                !mnemonics.getLast().equals("bx")) {
            throw new AssertionError("unexpected prefix decoding for " + label + ": " + mnemonics);
        }
        String expected = switch (label) {
            case "LDR.W" -> "ldr.w";
            case "CBZ" -> "cbz";
            case "IT EQ" -> "it";
            case "VADD.F32" -> "vadd.f32";
            case "VADD.F64 D0", "VADD.F64 D16" -> "vadd.f64";
            default -> null;
        };
        if (expected != null && (mnemonics.size() < 4 || !mnemonics.get(2).equals(expected))) {
            throw new AssertionError("unexpected decoding for " + label + ": " + mnemonics);
        }
        checks++;
    }
}
