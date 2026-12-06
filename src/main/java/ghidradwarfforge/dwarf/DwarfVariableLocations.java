package ghidradwarfforge.dwarf;

import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BooleanSupplier;

import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_LOCATION;
import ghidradwarfforge.coverage.ExportEmission.ExpressionLocation;
import ghidradwarfforge.coverage.ExportEmission.ListLocation;
import ghidradwarfforge.coverage.ExportEmission.Location;
import ghidradwarfforge.coverage.ExportEmission.NoLocation;
import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.dwarf.DwarfLocationExpression.AddressOperation;
import ghidradwarfforge.dwarf.DwarfLocationExpression.Expression;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;
import ghidradwarfforge.types.ProgramTypeModel;

/** Variable locations and the location attributes that describe them. */
final class DwarfVariableLocations {
    private DwarfVariableLocations() {
    }

    record VariableKey(long functionAddress, VariableKind kind, String name) {
    }

    static Map<VariableKey, VariableLocation> variableLocations(
            ProgramTypeModel model) {
        if (model == null) {
            return Map.of();
        }
        Map<VariableKey, VariableLocation> result = new HashMap<>();
        for (VariableLocation variable : model.variableStorage().variables()) {
            VariableKey key = new VariableKey(variable.functionAddress(), variable.kind(),
                variable.name());
            if (result.put(key, variable) != null) {
                throw new IllegalArgumentException("duplicate variable location " + key);
            }
        }
        return result;
    }

    static void addAddressLocation(Die die, long address, int addressBytes,
            ByteOrder byteOrder, BooleanSupplier cancelled) {
        var expression = new Expression(List.of(new AddressOperation(address)));
        die.expression(DW_AT_LOCATION, Dwarf5LocationLists.encodeExpression(expression, addressBytes, byteOrder, cancelled));
    }

    private static Location addStableLocation(Die die, VariableLocation variable,
            int addressBytes, ByteOrder byteOrder, BooleanSupplier cancelled) {
        if (variable == null) {
            return new NoLocation("NO_STORAGE_EVIDENCE", "No variable storage record was supplied");
        }
        var planned = DwarfLocationExpression.planStable(variable);
        if (planned instanceof DwarfLocationExpression.Omitted omitted) {
            return new NoLocation(omitted.reason().name(), omitted.diagnostic());
        }
        Expression plan = (Expression) planned;
        die.expression(DW_AT_LOCATION, Dwarf5LocationLists.encodeExpression(plan, addressBytes, byteOrder, cancelled));
        return new ExpressionLocation(plan);
    }

    static Location addVariableLocation(Die die, VariableLocation variable,
            Dwarf5LocationLists.Result locationLists, int addressBytes, ByteOrder byteOrder, BooleanSupplier cancelled) {
        if (variable == null) {
            return new NoLocation("NO_STORAGE_EVIDENCE", "No variable storage record was supplied");
        }
        Long offset = locationLists.offsets().get(variable);
        if (offset != null) {
            die.sectionOffset(DW_AT_LOCATION, ".debug_loclists", offset);
            return new ListLocation(offset, Objects.requireNonNull(locationLists.plans().get(variable),
                "emitted location-list plan"));
        }
        return addStableLocation(die, variable, addressBytes, byteOrder, cancelled);
    }
}
