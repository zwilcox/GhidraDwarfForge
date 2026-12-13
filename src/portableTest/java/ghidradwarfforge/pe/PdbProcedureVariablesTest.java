package ghidradwarfforge.pe;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Set;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.locations.VariableStorageModel;
import ghidradwarfforge.locations.VariableStorageModel.*;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbWriter;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.types.TypeGraph;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

final class PdbProcedureVariablesTest {
    private static final long BASE = 0x140000000L;
    private static final long CODE = BASE + 0x1000;
    private static final String LANGUAGE = "x86:LE:64:default";
    private static final Evidence SOURCE = new Evidence(Confidence.USER_DEFINED, "fixture machine instruction");

    private RegisterStorage register(String base) {
        return new RegisterStorage(new RegisterIdentity("pe-x86_64", LANGUAGE, base), 0, 32);
    }

    private PeWriterContext context() {
        var header = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(8, 128).putInt(12, 0x1000).putInt(36, 0x60000020);
        var identity = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 19, 3, new byte[0]);
        return new PeWriterContext(0x8664, BASE, identity, List.of(new PeImage.Section(1,header.array())),
            "fixture", "fixture.obj", List.of());
    }

    private PdbSymbolPlan plan(ProgramTypeModel types, List<FunctionRange> body) {
        var request = new ExportRequest(List.of(new FunctionSymbol("entry", CODE, body)), null, types, "fixture.pdb.c", null);
        var model = new ExportModel(PeTarget.forMachine(0x8664).describe(BASE), LANGUAGE, "windows", ExportModel.Language.C, request);
        return PdbSymbolPlan.build(context(), model, new ExportControl(() -> false, ignored -> { }));
    }

    @Test
    void writesLocatedAndUnlocatedFormalsAndTypedPiecesIntoTheProcedure() {
        var integer = new TypeGraph.TypeRef("int");
        var pair = new TypeGraph.TypeRef("pair");
        var alias = new TypeGraph.TypeRef("alias");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int","int",4,TypeGraph.BaseEncoding.SIGNED),
            new TypeGraph.AggregateType("pair","Pair",8,TypeGraph.AggregateKind.STRUCTURE,List.of(
                new TypeGraph.Member("low",integer,0,0,0,0), new TypeGraph.Member("high",integer,4,0,0,0))),
            new TypeGraph.TypedefType("alias","PairAlias",8,pair)));
        var function = new ProgramTypeModel.FunctionSignature("entry", CODE, integer, List.of(
            new TypeGraph.Parameter("n",integer,false), new TypeGraph.Parameter("",integer,false)),
            List.of(new ProgramTypeModel.LocalVariable("values",8,alias,0,true,"USER_DEFINED")), false,false,"__fastcall","USER_DEFINED");
        var storage = new VariableStorageModel(List.of(
            new VariableLocation("entry",CODE,"n",VariableKind.PARAMETER,4,List.of(
                new LocationRange(CODE,CODE+4,register("RAX"),SOURCE),
                new LocationRange(CODE+4,CODE+12,register("RDX"),SOURCE))),
            new VariableLocation("entry",CODE,"values",VariableKind.LOCAL,8,List.of(
                new LocationRange(CODE,CODE+12,new CompositeStorage(List.of(
                    new Piece(register("XMM0"),32),new Piece(register("RCX"),32))),SOURCE)))));
        var types = new ProgramTypeModel(graph,List.of(function),List.of(),storage);
        var plan = plan(types, List.of(new FunctionRange(CODE, 12)));
        var procedure = plan.content().modules().getFirst().procedures().getFirst();
        var variables = procedure.scope().locals();
        assertEquals(List.of("n","","values"), variables.stream().map(PdbContent.Local::name).toList());
        assertTrue(variables.get(0).parameter());
        assertTrue(variables.get(1).parameter());
        assertFalse(variables.get(1).optimizedOut());
        assertTrue(variables.get(1).locations().isEmpty());
        assertFalse(variables.get(2).parameter());
        assertEquals("alias",variables.get(2).type());
        assertEquals(List.of("RAX","RDX"),variables.get(0).locations().stream()
            .map(location -> ((PdbContent.InRegister)location).register().name()).toList());
        assertEquals(List.of(0,4),variables.get(2).locations().stream()
            .map(location -> ((PdbContent.RegisterPiece)location).byteOffset()).toList());
        assertEquals(2,plan.inventory().parameters());
        assertEquals(1,plan.inventory().locals());
        assertEquals(3,plan.locations().emitted());
        assertEquals(1,plan.locations().lowered());
        assertEquals(1,plan.locations().unavailable());
        assertEquals("parameter[1]",plan.locations().omissions().getFirst().variable());
        assertEquals("UNKNOWN_LIFETIME",plan.locations().omissions().getFirst().reason());
        assertTrue(PdbWriter.write(plan.content()).length > 0);
    }

    @Test
    void startsLexicalBlockAtItsOwnFirstInstructionInsideTheProcedure() {
        var integer = new TypeGraph.TypeRef("int");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        var local = new ProgramTypeModel.LocalVariable("temporary", 4, integer, 0, true, "USER_DEFINED");
        var function = new ProgramTypeModel.FunctionSignature("entry", CODE, integer, List.of(), List.of(local),
            false, false, "__fastcall", "USER_DEFINED");
        var body = List.of(new FunctionRange(CODE, 16));
        var child = new LexicalScopeModel.Block("loop", "", List.of(new FunctionRange(CODE + 4, 6)));
        var scope = new LexicalScopeModel(CODE, body, List.of(child),
            List.of(new LexicalScopeModel.Local("temporary", "loop", "temporary")), "saved loop scope");
        var storage = new VariableStorageModel(List.of(new VariableLocation("entry", CODE, "temporary",
            VariableKind.LOCAL, 4, List.of(new LocationRange(CODE, CODE + 16, register("RCX"), SOURCE)))));
        var types = new ProgramTypeModel(graph, List.of(function), List.of(), storage, List.of(), List.of(), List.of(scope));

        var procedure = plan(types, body).content().modules().getFirst().procedures().getFirst();
        var blocks = procedure.scope().blocks();
        assertEquals(1, blocks.size());
        var block = blocks.getFirst();
        assertEquals(CODE + 4, block.start());
        assertEquals(CODE + 10, block.end());
        var live = block.scope().locals().getFirst().locations().getFirst().ranges();
        assertEquals(List.of(new PdbContent.Range(CODE + 4, CODE + 10)), live);
    }

    @Test
    void splitsNestedScopesAtRealBoundariesAndReportsEvidenceOutsideMappedCode() {
        var integer = new TypeGraph.TypeRef("int");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        var local = new ProgramTypeModel.LocalVariable("inner_saved", 4, integer, 4, true, "USER_DEFINED");
        var function = new ProgramTypeModel.FunctionSignature("entry", CODE, integer, List.of(), List.of(local),
            false, false, "__fastcall", "USER_DEFINED");
        long outside = CODE + 0x1000;
        var body = List.of(new FunctionRange(CODE, 16), new FunctionRange(outside, 4));
        var parent = new LexicalScopeModel.Block("parent", "", List.of(new FunctionRange(CODE + 2, 5),
            new FunctionRange(CODE + 9, 5), new FunctionRange(outside, 4)));
        var child = new LexicalScopeModel.Block("child", "parent", List.of(new FunctionRange(CODE + 3, 2),
            new FunctionRange(CODE + 10, 3), new FunctionRange(outside + 1, 2)));
        var scope = new LexicalScopeModel(CODE, body, List.of(parent, child),
            List.of(new LexicalScopeModel.Local("inner_saved", "child", "value")), "saved nested scopes");
        var storage = new VariableStorageModel(List.of(new VariableLocation("entry", CODE, "inner_saved", VariableKind.LOCAL, 4,
            List.of(new LocationRange(CODE, CODE + 16, register("RCX"), SOURCE),
                    new LocationRange(outside, outside + 4, register("RAX"), SOURCE)))));
        var fixed = List.of(new ProgramTypeModel.FunctionStaticVariable("counter", CODE + 64, 4, integer, CODE, "USER_DEFINED", "child"),
            new ProgramTypeModel.FunctionStaticVariable("missing", outside + 300, 4, integer, CODE, "USER_DEFINED", "child"));
        var plan = plan(new ProgramTypeModel(graph, List.of(function), List.of(), storage, fixed, List.of(), List.of(scope)), body);
        var procedure = plan.content().modules().getFirst().procedures().getFirst();
        assertTrue(procedure.scope().locals().isEmpty());
        assertTrue(procedure.scope().statics().isEmpty());
        assertEquals(2, procedure.scope().blocks().size());
        for (var block : procedure.scope().blocks()) {
            assertTrue(block.scope().locals().isEmpty());
            var segment = block.scope().blocks().getFirst();
            var nested = segment.scope();
            assertEquals(List.of("value"), nested.locals().stream().map(PdbContent.Local::name).toList());
            var range = new PdbContent.Range(segment.start(), segment.end());
            assertEquals(List.of(range), nested.locals().getFirst().locations().getFirst().ranges());
            assertEquals(List.of(new PdbContent.Data("counter", false, CODE + 64, "int")), nested.statics());
        }
        assertEquals(2, plan.inventory().locals());
        assertEquals(2, plan.inventory().functionStatics());
        assertEquals(4, plan.locations().emitted());
        assertEquals(2, plan.locations().omissions().stream().filter(item -> item.reason().equals("UNMAPPED_STATIC")).count());
        var uncovered = plan.locations().omissions().stream()
            .filter(item -> item.reason().equals("NO_CODEVIEW_SCOPE")).toList();
        assertEquals(List.of("inner_saved", "counter", "missing"), uncovered.stream()
            .map(PdbLocationInventory.Omission::variable).toList());
        for (var omission : uncovered) {
            assertEquals("child", omission.block());
            assertEquals("0x" + Long.toHexString(outside + 1), omission.start());
            assertEquals("0x" + Long.toHexString(outside + 3), omission.end());
        }
        assertTrue(PdbWriter.write(plan.content()).length > 0);
    }

    @Test
    void leavesDuplicateFormalsUnlocatedAndIdentifiesEachInTheReport() {
        var integer = new TypeGraph.TypeRef("int");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        var parameter = new TypeGraph.Parameter("n", integer, false);
        var signature = new ProgramTypeModel.FunctionSignature("entry", CODE, integer, List.of(parameter, parameter), List.of(),
            false, false, "__fastcall", "USER_DEFINED");
        var evidence = new VariableStorageModel(List.of(new VariableLocation("entry", CODE, "n", VariableKind.PARAMETER, 4,
            List.of(new LocationRange(CODE, CODE + 12, register("RAX"), SOURCE)))));
        var plan = plan(new ProgramTypeModel(graph, List.of(signature), List.of(), evidence), List.of(new FunctionRange(CODE, 12)));
        assertEquals(0, plan.locations().emitted());
        assertEquals(2, plan.inventory().parameters());
        assertEquals(List.of("parameter[0] n", "parameter[1] n"), plan.locations().omissions().stream()
            .map(PdbLocationInventory.Omission::variable).toList());
        assertTrue(plan.locations().omissions().stream().allMatch(item -> item.reason().equals("AMBIGUOUS_VARIABLE_IDENTITY")));
        assertTrue(PdbWriter.write(plan.content()).length > 0);
    }

    @Test
    void keepsNamesThatFitTheSpecificRecordAndAccountsForExcludedVariables() {
        var integer = new TypeGraph.TypeRef("int");
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED)));
        String ranged = "é".repeat(32_634) + "r"; // 65,269 bytes, the S_LOCAL limit.
        String relative = "é".repeat(32_634) + "s";
        String fixed = "é".repeat(32_632) + "f"; // 65,265 bytes, the S_LDATA32 and S_REGREL32 limit.
        String longParameter = "é".repeat(32_635);
        String longStatic = fixed + "x";
        var signature = new ProgramTypeModel.FunctionSignature("entry", CODE, integer,
            List.of(new TypeGraph.Parameter(longParameter, integer, false)), List.of(
                new ProgramTypeModel.LocalVariable(ranged, 4, integer, 0, true, "USER_DEFINED"),
                new ProgramTypeModel.LocalVariable(relative, 4, integer, 0, true, "USER_DEFINED")),
            false, false, "__fastcall", "USER_DEFINED");
        var stack = new RegisterRelativeStorage(new RegisterIdentity("pe-x86_64", LANGUAGE, "RSP"), 8);
        var storage = new VariableStorageModel(List.of(new VariableLocation("entry", CODE, relative, VariableKind.LOCAL, 4,
            List.of(new LocationRange(CODE, CODE + 12, stack, SOURCE)))));
        var declarations = List.of(
            new ProgramTypeModel.FunctionStaticVariable(fixed, CODE + 64, 4, integer, CODE, "USER_DEFINED", ""),
            new ProgramTypeModel.FunctionStaticVariable(longStatic, CODE + 68, 4, integer, CODE, "USER_DEFINED", ""));
        var types = new ProgramTypeModel(graph, List.of(signature), List.of(), storage, declarations, List.of(), List.of());
        var plan = plan(types, List.of(new FunctionRange(CODE, 12)));
        var scope = plan.content().modules().getFirst().procedures().getFirst().scope();
        assertEquals(1, scope.locals().size());
        assertTrue(scope.locals().getFirst().name().equals(ranged), "Only the name that fits S_LOCAL should survive");
        assertEquals(1, scope.statics().size());
        assertTrue(scope.statics().getFirst().name().equals(fixed), "Only the name that fits S_LDATA32 should survive");
        var dropped = plan.inventory().omissions().stream().filter(row -> row.reason().equals("CODEVIEW_NAME_TOO_LONG")).toList();
        assertEquals(3, dropped.size());
        assertEquals(Set.of("local", "parameter", "function static"),
            Set.copyOf(dropped.stream().map(ghidradwarfforge.export.ExportInventory.Omission::field).toList()));
        assertEquals(3, plan.locations().omissions().stream().filter(row -> row.reason().equals("CODEVIEW_NAME_TOO_LONG")).count());
        assertTrue(PdbWriter.write(plan.content()).length > 0);
    }
}
