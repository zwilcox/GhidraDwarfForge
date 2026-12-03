package ghidradwarfforge.supervisor;

import java.io.IOException;

/** Operations on the validator and its entire owned process tree. */
interface ValidatorProcess extends AutoCloseable {
    boolean reap() throws IOException;
    boolean rootExited();
    long exitCode();
    int exitSignal();
    void terminate() throws IOException;
    int read(boolean stdout, byte[] buffer) throws IOException;
    boolean waitForEvents(boolean monitorControl) throws IOException;
    @Override void close() throws IOException;
}
