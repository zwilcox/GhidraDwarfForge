package ghidradwarfforge.pe;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.concurrent.CancellationException;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.export.ExportRequest.PublicName;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.pdb.PdbWriter;
import ghidradwarfforge.output.SourceBundle;
import ghidradwarfforge.source.InstructionLine;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ProgramTypeModel.GlobalVariable;
import ghidradwarfforge.types.TypeGraph;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

final class PdbSymbolPlanTest {
    @Test
    void rejectsAnExternalEntryPointWithoutAUsableName() {
        assertThrows(IllegalArgumentException.class, () -> new ExportRequest.PublicName(null, 17, true));
        assertThrows(IllegalArgumentException.class, () -> new ExportRequest.PublicName(" \t", 17, true));
        assertThrows(IllegalArgumentException.class, () -> new ExportRequest.PublicName("fn\0suffix", 17, false));
    }
    private static final long BASE = 0x140000000L;
    private static final long CODE = BASE + 0x1000;
    private static final long DATA = BASE + 0x3000;
    private static final long ENTRY = CODE + 0x14;

    private PeImage.Section section(int index, int rva, int flags) {
        var header = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(8, 128).putInt(12, rva).putInt(36, flags);
        return new PeImage.Section(index, header.array());
    }

    private PeWriterContext context() {
        var id = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 19, 3, new byte[0]);
        return new PeWriterContext(0x8664, BASE, id,
            List.of(section(1, 0x3000, 0xc0000040), section(2, 0x1000, 0x60000020)),
            "fixture", "fixture.obj", List.of());
    }

    private ExportModel model() {
        var integer = new TypeGraph.TypeRef("int");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        var globals = List.of(new GlobalVariable("value", DATA, 4, integer, false, "analyst", List.of("data")),
            new GlobalVariable("external", 0, 4, integer, true, "analyst"),
            new GlobalVariable("crosses_boundary", DATA + 126, 4, integer, false, "analyst"));
        var types = new ProgramTypeModel(graph, List.of(), globals);
        var function = new FunctionSymbol("entry", ENTRY, List.of(new FunctionRange(CODE + 0x10, 16),
            new FunctionRange(CODE + 0x40, 8)), List.of("code"));
        var aliases = List.of(new PublicName("exported_entry", ENTRY, true), new PublicName("exported_entry", ENTRY, true),
            new PublicName("datum", DATA, false), new PublicName("invalid_code", DATA, true));
        var program = new ExportRequest(List.of(new FunctionSymbol("bad_entry", DATA, 8), function),
            null, types, "fixture.pdb.c", null, aliases);
        return new ExportModel(PeTarget.forMachine(0x8664).describe(BASE), "x86:LE:64:default", "windows",
            ExportModel.Language.CXX, program);
    }

    @Test
    void mapsNamesAndAllAvailableProcedureRangesUsingOriginalSectionOrder() {
        var context = context();
        var plan = PdbSymbolPlan.build(context, model(), new ExportControl(() -> false, ignored -> { }));
        var payload = plan.content();
        var module = payload.modules().getFirst();
        assertEquals(PdbContent.Language.CXX, module.language());
        var ranges = List.of(new PdbContent.Range(CODE + 0x10, ENTRY), new PdbContent.Range(CODE + 0x40, CODE + 0x48));
        assertEquals(List.of(new PdbContent.Procedure("code::entry", true, ENTRY, 12, null, ranges)), module.procedures());
        assertEquals(List.of(new PdbContent.Data("data::value", true, DATA, "int")), module.data());
        assertEquals(List.of(new PdbContent.Public("exported_entry", ENTRY, true),
            new PdbContent.Public("datum", DATA, false)), payload.publics());
        assertArrayEquals(context.sections().getFirst().headerBytes(), payload.sections().getFirst().header());
        assertArrayEquals(context.sections().getLast().headerBytes(), payload.sections().getLast().header());
        assertEquals(1, plan.inventory().functions());
        assertEquals(1, plan.inventory().globals());
        var omissions = plan.inventory().omissions().stream().map(o -> o.name() + "/" + o.reason()).sorted().toList();
        assertEquals(List.of("bad_entry/UNMAPPED_PROCEDURE", "crosses_boundary/UNMAPPED_GLOBAL", "external/DECLARATION_ONLY",
            "invalid_code/UNMAPPED_PUBLIC_ADDRESS"), omissions);
    }

    @Test
    void bindsSeparatedInstructionsToPublishedSourceBytesAndPartLocalLines() throws Exception {
        var original = model();
        var request = original.program();
        var owner = request.functions().getLast();
        var source = SyntheticSourceFile.build("fixture", "x64", List.of(
            new SyntheticSourceFile.FunctionText(owner.name(), owner.address(),
                "int entry(void) {\n    return value;\n}", null, List.of(
                    new SyntheticSourceFile.RelativeLine(2, List.of(CODE + 0x10, ENTRY, CODE + 0x42))))));
        var rows = InstructionLine.fromTokens(source, request.functions(), address -> 2, () -> false);
        var model = new ExportModel(original.target(), original.languageId(), original.compilerSpecId(), original.moduleLanguage(),
            new ExportRequest(request.functions(), source, request.typeModel(), request.sourceFileName(), null, request.publicNames(), rows));
        var output = SourceBundle.prepare("34".repeat(32), "fixture.pdb.c", source, 1, () -> false);
        var files = output.manifest().parts().stream().map(part -> new PeWriterContext.SourceFile(
            part.fileName(), part.fileName(), java.util.HexFormat.of().parseHex(part.sha256()))).toList();
        var base = context();
        var context = new PeWriterContext(base.machine(), base.preferredImageBase(), base.identity(), base.sections(),
            base.moduleName(), base.objectName(), files, null, output.partitions());
        var module = PdbSymbolPlan.build(context, model, new ExportControl(() -> false, ignored -> { })).content().modules().getFirst();
        assertEquals(2, module.files().size());
        assertEquals(PdbContent.ChecksumKind.SHA256, module.files().getLast().kind());
        assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(output.bytes(files.getLast().recordedName())),
            module.files().getLast().checksum());
        String leaf = files.getLast().recordedName();
        assertEquals(List.of(new PdbContent.Line(leaf, 4, CODE + 0x10, CODE + 0x12),
            new PdbContent.Line(leaf, 4, ENTRY, ENTRY + 2), new PdbContent.Line(leaf, 4, CODE + 0x42, CODE + 0x44)), module.lines());

        var reversed = new PeWriterContext(base.machine(), base.preferredImageBase(), base.identity(), base.sections(),
            base.moduleName(), base.objectName(), files.reversed(), null, output.partitions());
        var stale = new PeWriterContext.SourceFile(files.getLast().logicalName(), leaf, new byte[32]);
        var wrongHash = new PeWriterContext(base.machine(), base.preferredImageBase(), base.identity(), base.sections(),
            base.moduleName(), base.objectName(), List.of(files.getFirst(), stale), null, output.partitions());
        var control = new ExportControl(() -> false, ignored -> { });
        var correct = files.getLast();
        var misnamed = new PeWriterContext.SourceFile("other.c", leaf, correct.sha256());
        var wrongName = new PeWriterContext(base.machine(), base.preferredImageBase(), base.identity(), base.sections(),
            base.moduleName(), base.objectName(), List.of(files.getFirst(), misnamed), null, output.partitions());
        for (var mismatched : List.of(reversed, wrongHash, wrongName)) {
            assertThrows(IllegalArgumentException.class, () -> PdbSymbolPlan.build(mismatched, model, control));
        }

        var different = SyntheticSourceFile.build("other", "x64", List.of());
        var wrongSource = new ExportModel(original.target(), original.languageId(), original.compilerSpecId(), original.moduleLanguage(),
            new ExportRequest(request.functions(), different, request.typeModel(), request.sourceFileName(), null, request.publicNames(), rows));
        assertThrows(IllegalArgumentException.class, () -> PdbSymbolPlan.build(context, wrongSource, control));

        var sourceFree = new ExportModel(original.target(), original.languageId(), original.compilerSpecId(), original.moduleLanguage(),
            new ExportRequest(request.functions(), null, request.typeModel(), request.sourceFileName(), null, request.publicNames(), rows));
        assertEquals(module.lines(), PdbSymbolPlan.build(context, sourceFree, control).content().modules().getFirst().lines());
    }

    @Test
    void recordsOnlyRepresentableRowsAndReportsUnmappedSeparatedCode() {
        var original = model();
        var base = context();
        var owner = new FunctionSymbol("entry", ENTRY, List.of(
            new FunctionRange(ENTRY, 8), new FunctionRange(DATA, 4)));
        var file = new PeWriterContext.SourceFile("original", "fixture.pdb.c", new byte[32]);
        var context = new PeWriterContext(base.machine(), BASE, base.identity(), base.sections(),
            base.moduleName(), base.objectName(), List.of(file));
        var request = new ExportRequest(List.of(owner), null, null, file.recordedName(), null, List.of(), List.of(
            new InstructionLine(owner, ENTRY, 2, PdbContent.Line.LAST_LINE),
            new InstructionLine(owner, ENTRY + 2, 2, PdbContent.Line.LAST_LINE + 1),
            new InstructionLine(owner, DATA, 2, 7)));
        var input = new ExportModel(original.target(), original.languageId(), original.compilerSpecId(),
            original.moduleLanguage(), request);
        var plan = PdbSymbolPlan.build(context, input, new ExportControl(() -> false, ignored -> { }));
        var module = plan.content().modules().getFirst();
        assertEquals(List.of(), module.procedures().getFirst().separated());
        assertEquals(List.of(new PdbContent.Line(file.recordedName(), PdbContent.Line.LAST_LINE, ENTRY, ENTRY + 2)),
            module.lines());
        assertEquals(List.of("UNMAPPED_CODE_RANGE", "UNREPRESENTABLE_LINE"), plan.inventory().omissions().stream()
            .map(o -> o.reason()).sorted().toList());
    }

    @Test
    void attachesTheFormalSignatureToItsNamedFunctionAndTheOriginalTypeToData() {
        var original = model();
        var program = original.program();
        var pair = new TypeGraph.TypeRef("pair");
        var pairPointer = new TypeGraph.TypeRef("pairPointer");
        var nodes = new java.util.ArrayList<TypeGraph.TypeNode>(program.typeModel().types().nodes());
        nodes.add(new TypeGraph.AggregateType("pair", "Pair", 16, TypeGraph.AggregateKind.STRUCTURE, List.of()));
        nodes.add(new TypeGraph.IndirectionType("pairPointer", "Pair *", 8, TypeGraph.IndirectionKind.POINTER, pair));
        var graph = new TypeGraph(nodes);
        var integer = new TypeGraph.TypeRef("int");
        var formal = new TypeGraph.Parameter("listed", integer, false);
        var hidden = new TypeGraph.Parameter("return_storage", pairPointer, true, true);
        var function = new ProgramTypeModel.FunctionSignature("entry", ENTRY, pair,
            List.of(hidden, formal, new TypeGraph.Parameter("", pairPointer, false)),
            List.of(), true, false, "__fastcall", "USER_DEFINED");
        var alias = new ProgramTypeModel.FunctionSignature("alias", ENTRY, integer,
            List.of(new TypeGraph.Parameter("aliasOnly", integer, false)), List.of(), false, false, "__fastcall", "USER_DEFINED");
        var signatures = new ProgramTypeModel(graph, List.of(function, alias), program.typeModel().globals());
        var input = new ExportRequest(program.functions(), program.syntheticSource(), signatures, "fixture.pdb.c", null, program.publicNames());
        var model = new ExportModel(original.target(), original.languageId(), original.compilerSpecId(), original.moduleLanguage(), input);
        var plan = PdbSymbolPlan.build(context(), model, new ExportControl(() -> false, ignored -> { }));
        var module = plan.content().modules().getFirst();
        var procedure = module.procedures().getFirst();
        assertNotNull(procedure.type());
        var signature = assertInstanceOf(PdbTypes.Procedure.class, plan.content().types().types().stream()
            .filter(type -> type.key().equals(procedure.type())).findFirst().orElseThrow());
        assertEquals("pair", signature.returnType());
        assertEquals(List.of("int", "pairPointer"), signature.parameters());
        assertEquals(List.of(new PdbContent.Local("listed", "int", true),
            new PdbContent.Local("", "pairPointer", true)), procedure.scope().locals());
        assertTrue(signature.variadic());
        assertEquals("int", module.data().getFirst().type());
        assertEquals(2, plan.inventory().parameters());
        var reasons = plan.inventory().omissions().stream().map(item -> item.name() + "/" + item.reason()).toList();
        assertTrue(reasons.contains("parameter[0] return_storage/HIDDEN_RETURN_STORAGE"));
        assertTrue(reasons.contains("parameter[0] aliasOnly/NO_PROCEDURE_RECORD"));
        var unnamed = plan.locations().omissions().stream().filter(row -> row.variable().equals("parameter[2]")).toList();
        assertEquals(3, unnamed.size());
        assertTrue(unnamed.stream().allMatch(row -> row.reason().equals("UNKNOWN_LIFETIME") && row.kind().equals("parameter")));
        assertEquals(0, plan.locations().emitted());
    }

    @Test
    void preservesIdenticalSignaturesAndRejectsConflictingEvidenceForOneNamedEntry() {
        var model = model();
        var program = model.program();
        var integer = new TypeGraph.TypeRef("int");
        var original = new ProgramTypeModel.FunctionSignature("entry", ENTRY, integer, List.of(),
            List.of(), false, false, "__fastcall", "USER_DEFINED");
        var conflict = new ProgramTypeModel.FunctionSignature("entry", ENTRY, integer,
            List.of(new TypeGraph.Parameter("count", integer, false)), List.of(), false, false, "__fastcall", "USER_DEFINED");
        var control = new ExportControl(() -> false, ignored -> { });
        for (var signature : List.of(original, conflict)) {
            var types = new ProgramTypeModel(program.typeModel().types(), List.of(original, signature),
                program.typeModel().globals());
            var request = new ExportRequest(program.functions(), program.syntheticSource(), types,
                program.sourceFileName(), null, program.publicNames());
            var updated = new ExportModel(model.target(), model.languageId(), model.compilerSpecId(),
                model.moduleLanguage(), request);
            if (signature == original) {
                var procedure = PdbSymbolPlan.build(context(), updated, control).content().modules().getFirst()
                    .procedures().getFirst();
                assertNotNull(procedure.type());
                assertTrue(procedure.scope().locals().isEmpty());
            }
            else {
                var error = assertThrows(IllegalArgumentException.class, () -> PdbSymbolPlan.build(context(), updated, control));
                assertEquals("Conflicting signatures for entry", error.getMessage());
            }
        }
    }

    @Test
    void preservesNamesAtTheRecordLimitAndReportsOnlyNamesThatExceedIt() {
        String procedure = "é".repeat((0xff00 - 40) / 2);
        String global = "β".repeat((0xff00 - 16) / 2) + "a";
        var original = model();
        var integer = new TypeGraph.TypeRef("int");
        var types = new ProgramTypeModel(original.program().typeModel().types(), List.of(), List.of(
            new GlobalVariable(global, DATA, 4, integer, false, "analyst"),
            new GlobalVariable(global + "b", DATA + 4, 4, integer, false, "analyst")));
        var functions = List.of(new FunctionSymbol(procedure, ENTRY, 4), new FunctionSymbol(procedure + "a", ENTRY + 4, 4));
        var aliases = List.of(new PublicName(global, DATA, false), new PublicName(global + "c", ENTRY, true),
            new PublicName("short_alias", ENTRY + 4, true));
        var request = new ExportRequest(functions, null, types, "fixture.pdb.c", null, aliases);
        var plan = PdbSymbolPlan.build(context(), new ExportModel(original.target(), original.languageId(),
            original.compilerSpecId(), original.moduleLanguage(), request), new ExportControl(() -> false, ignored -> { }));
        var payload = plan.content();
        var module = payload.modules().getFirst();
        assertTrue(module.procedures().equals(List.of(new PdbContent.Procedure(procedure, true, ENTRY, 4))),
            "only the procedure whose full UTF-8 name fits should be emitted");
        assertTrue(module.data().equals(List.of(new PdbContent.Data(global, true, DATA, "int"))),
            "only the global whose full UTF-8 name fits should be emitted");
        assertTrue(payload.publics().equals(List.of(new PdbContent.Public("short_alias", ENTRY + 4, true),
            new PdbContent.Public(global, DATA, false))), "both fitting public names should survive");
        var skipped = plan.inventory().omissions().stream().filter(o -> o.reason().equals("CODEVIEW_NAME_TOO_LONG")).toList();
        assertTrue(skipped.stream().map(o -> o.name()).toList().equals(List.of(global + "c", procedure + "a", global + "b")),
            "the omission report should preserve the three original spellings");
        assertEquals(List.of("public name", "procedure", "global"), skipped.stream().map(o -> o.field()).toList());
        assertEquals(List.of(ENTRY, ENTRY + 4, DATA + 4), skipped.stream().map(o -> o.ownerAddress().orElseThrow()).toList());
        assertDoesNotThrow(() -> PdbWriter.write(payload));
    }

    @Test
    void cancellationAbandonsAnIncompletePlan() {
        int[] visits = {0};
        assertThrows(CancellationException.class, () -> PdbSymbolPlan.build(context(), model(),
            new ExportControl(() -> ++visits[0] == 4, ignored -> { })));
    }
}
