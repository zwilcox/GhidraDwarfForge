package ghidradwarfforge;

import ghidradwarfforge.coverage.LocationEmissionPlanSmoke;
import ghidradwarfforge.dwarf.Dwarf5LineTableSmoke;
import ghidradwarfforge.dwarf.Dwarf5LocationListsSmoke;
import ghidradwarfforge.dwarf.Dwarf5RangeListsSmoke;
import ghidradwarfforge.dwarf.DwarfAddressRangesSmoke;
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
        String output = System.getProperty("forge.callSiteOutput");
        DwarfCompilationUnitSmoke.main(output == null ? new String[]{profile} : new String[]{profile, output});
    }

    static List<String> profiles() {
        String selected = System.getProperty("forge.targetProfile");
        return selected == null ? DwarfCompilationUnitSmoke.DEFAULT_PROFILES : List.of(selected);
    }

    @Test
    void addressRanges() {
        DwarfAddressRangesSmoke.main(new String[0]);
    }

    @Test
    void lineTable() {
        Dwarf5LineTableSmoke.main(new String[0]);
    }

    @Test
    void rangeLists() {
        Dwarf5RangeListsSmoke.main(new String[0]);
    }

    @Test
    void locationLists() {
        Dwarf5LocationListsSmoke.main(new String[0]);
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
