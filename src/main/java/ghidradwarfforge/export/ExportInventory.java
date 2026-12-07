package ghidradwarfforge.export;

import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;

/** Recovered symbols represented by the staged file, plus the evidence for individual omissions. */
public record ExportInventory(int functions, int globals, int parameters, int locals, int functionStatics,
        List<Omission> omissions) {
    public static final ExportInventory EMPTY = new ExportInventory(0, 0, 0, 0, 0, List.of());

    /** A preferred-image address scopes a function or variable. Parameter ordinals distinguish unnamed parameters. */
    public record Omission(String name, OptionalLong ownerAddress, String field, String reason, String detail) {
        public Omission {
            Objects.requireNonNull(ownerAddress);
            if (name == null || name.isBlank() || field == null || field.isBlank() ||
                    reason == null || reason.isBlank() || detail == null || detail.isBlank()) {
                throw new IllegalArgumentException("Incomplete export omission");
            }
        }
    }

    public static String parameterIdentity(int ordinal, String name) {
        if (ordinal < 0 || name == null) throw new IllegalArgumentException("Invalid parameter identity");
        String position = "parameter[" + ordinal + "]";
        return name.isEmpty() ? position : position + " " + name;
    }

    public ExportInventory {
        if (functions < 0 || globals < 0 || parameters < 0 || locals < 0 || functionStatics < 0) {
            throw new IllegalArgumentException("Negative emitted symbol count");
        }
        omissions = List.copyOf(omissions);
    }
}
