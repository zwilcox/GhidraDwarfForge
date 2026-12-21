package ghidradwarfforge;

import ghidradwarfforge.coverage.LocationEmissionPlanSmoke;
import ghidradwarfforge.dwarf.DwarfCompilationUnitSmoke;
import ghidradwarfforge.types.TypeGraphSmoke;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class PortableExportTest {
    @Test
    void addressNormalization() {
        AddressNormalizerSmoke.main(new String[0]);
    }

    @ParameterizedTest
    @MethodSource("profiles")
    void compilationUnit(String profile) throws Exception {
        // Only the standalone dwarfCompilationUnitSmoke task owns callSiteOutput.
        DwarfCompilationUnitSmoke.main(new String[]{profile});
    }

    static List<String> profiles() {
        String selected = System.getProperty("forge.targetProfile");
        return selected == null ? DwarfCompilationUnitSmoke.DEFAULT_PROFILES : List.of(selected);
    }

    @Test
    void locationEmission() {
        LocationEmissionPlanSmoke.main(new String[0]);
    }

    @Test
    void typeGraph() {
        TypeGraphSmoke.main(new String[0]);
    }
}
