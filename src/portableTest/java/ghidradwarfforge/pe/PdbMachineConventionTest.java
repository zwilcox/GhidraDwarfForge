package ghidradwarfforge.pe;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import org.junit.jupiter.api.Test;

import static ghidradwarfforge.pdb.PdbTypes.CallingConvention.*;
import static org.junit.jupiter.api.Assertions.*;

final class PdbMachineConventionTest {
    private static final List<String> X86_NAMES = List.of("__cdecl", "__stdcall", "__fastcall", "__thiscall", "default", "unknown");

    @Test
    void emitsTheX86ConventionOfProceduresAndCallbackTypes() {
        check(0x014c, "__stdcall", X86_NAMES, List.of(CDECL, STDCALL, FASTCALL, THISCALL, STDCALL, DEFAULT));
        check(0x014c, "__cdecl", X86_NAMES, List.of(CDECL, STDCALL, FASTCALL, THISCALL, CDECL, DEFAULT));
    }

    @Test
    void retainsTheUnifiedTargetDefaultOnX64AndArm64() {
        check(0x8664, "__fastcall", List.of("__fastcall", "default", "unknown"), List.of(DEFAULT, DEFAULT, DEFAULT));
        check(0xaa64, "__cdecl", List.of("__cdecl", "default", "unknown"), List.of(DEFAULT, DEFAULT, DEFAULT));
    }

    private static void check(int machine, String compilerDefault, List<String> names, List<PdbTypes.CallingConvention> expected) {
        long base = 0x400000L;
        var id = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 0, 1, new byte[0]);
        var header = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(8, 0x1000).putInt(12, 0x1000).putInt(36, 0x60000020);
        var context = new PeWriterContext(machine, base, id, List.of(new PeImage.Section(1, header.array())),
            "machines", "machines.obj", List.of());
        var integer = new TypeGraph.TypeRef("int");
        List<TypeGraph.TypeNode> nodes = new ArrayList<>();
        nodes.add(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED));
        var signatures = new ArrayList<ProgramTypeModel.FunctionSignature>();
        var symbols = new ArrayList<FunctionSymbol>();
        for (int i = 0; i < names.size(); i++) {
            String name = names.get(i);
            boolean nonDefault = !List.of("default", "unknown", compilerDefault).contains(name);
            nodes.add(new TypeGraph.SubroutineType("callback" + i, "callback" + i, 0, integer,
                List.of(), false, name, "", nonDefault));
            long address = base + 0x1000 + 0x10L * i;
            symbols.add(new FunctionSymbol("function" + i, address, 8));
            signatures.add(new ProgramTypeModel.FunctionSignature("function" + i, address, integer,
                List.of(), List.of(), false, false, name, "USER_DEFINED", nonDefault, ""));
        }
        var types = new ProgramTypeModel(new TypeGraph(nodes), signatures, List.of());
        var program = new ExportRequest(symbols, null, types, "machines.pdb.c", null);
        var model = new ExportModel(PeTarget.forMachine(machine).describe(base), "fixture", "windows",
            ExportModel.Language.CXX, program, compilerDefault);
        var content = PdbSymbolPlan.build(context, model, new ExportControl(() -> false, ignored -> { })).content();
        Map<String, PdbTypes.CallingConvention> conventions = content.types().types().stream()
            .filter(PdbTypes.Procedure.class::isInstance).map(PdbTypes.Procedure.class::cast)
            .collect(Collectors.toMap(PdbTypes.Procedure::key, PdbTypes.Procedure::convention));
        var procedures = content.modules().getFirst().procedures();
        assertEquals(names.size(), procedures.size());
        for (int i = 0; i < expected.size(); i++) {
            assertEquals("function" + i, procedures.get(i).name());
            assertEquals(expected.get(i), conventions.get(procedures.get(i).type()), names.get(i));
            assertEquals(expected.get(i), conventions.get("callback" + i), names.get(i));
        }
    }
}
