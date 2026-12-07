package ghidradwarfforge.export;

import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** Per-invocation cancellation and diagnostic delivery for a staged writer. */
public record ExportControl(BooleanSupplier cancelled, Consumer<String> diagnostic) {
    public ExportControl {
        Objects.requireNonNull(cancelled, "cancelled");
        Objects.requireNonNull(diagnostic, "diagnostic");
    }

    public boolean isCancelled() { return cancelled.getAsBoolean(); }

    public void checkCancelled() {
        if (isCancelled()) throw new CancellationException("Symbol export cancelled");
    }
}
