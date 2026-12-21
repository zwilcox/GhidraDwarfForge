package ghidradwarfforge.output;

/**
 * A check the companion publisher runs while it holds the output lock, before and while it
 * replaces outputs; throwing stops publication.
 */
@FunctionalInterface
public interface PrePublishCheck {
    void check() throws Exception;
}
