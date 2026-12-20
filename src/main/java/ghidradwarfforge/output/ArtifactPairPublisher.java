package ghidradwarfforge.output;

/** Callback contract shared by the publication transaction and its callers. */
public final class ArtifactPairPublisher {
    private ArtifactPairPublisher() { }

    @FunctionalInterface
    public interface PrePublishCheck {
        void check() throws Exception;
    }
}
