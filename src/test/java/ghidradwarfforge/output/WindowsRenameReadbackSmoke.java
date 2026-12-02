package ghidradwarfforge.output;

import java.io.IOException;
import java.util.Map;

/** Check which observed differences may precede a Windows creation-time repair. */
final class WindowsRenameReadbackSmoke {
    private static final WindowsFileMetadata.Security SECURITY =
        new WindowsFileMetadata.Security(4, "owner", "group", "dacl", "descriptor");
    private static final Map<String, Long> STREAMS = Map.of("::$DATA", 7L);

    static void run() throws IOException {
        var stage = snapshot("stage", 1, 7, 11, 13);
        var tunneled = snapshot("stage", 1, 7, 17, 13);
        WindowsFileRename.verifyRenamedStage(stage, stage, stage.facts());
        WindowsFileRename.verifyRenamedStage(stage, tunneled, tunneled.facts());
        for (var different : new WindowsFileMetadata.Snapshot[] {
                snapshot("other", 1, 7, 17, 13), snapshot("stage", 2, 7, 17, 13),
                snapshot("stage", 1, 8, 17, 13) }) {
            reject(stage, different, different.facts(), "differs from its owned stage");
        }
        var modified = snapshot("stage", 1, 7, 17, 19);
        reject(stage, modified, modified.facts(), "changed supported preservation metadata");
        var changedStreams = new WindowsFileMetadata.Snapshot(tunneled.facts(), SECURITY,
            Map.of("::$DATA", 7L, ":named:$DATA", 2L));
        reject(stage, changedStreams, changedStreams.facts(), "changed supported preservation metadata");
        reject(stage, tunneled, stage.facts(), "handle/path differs");
    }

    private static WindowsFileMetadata.Snapshot snapshot(String identity, long links, long bytes,
            long created, long modified) {
        var facts = new WindowsFileMetadata.Facts(identity, links, bytes, 0x20, created, modified, 23);
        return new WindowsFileMetadata.Snapshot(facts, SECURITY, STREAMS);
    }

    private static void reject(WindowsFileMetadata.Snapshot stage, WindowsFileMetadata.Snapshot installed,
            WindowsFileMetadata.Facts opened, String reason) throws IOException {
        try {
            WindowsFileRename.verifyRenamedStage(stage, installed, opened);
            throw new AssertionError("Accepted a Windows rename readback that " + reason);
        }
        catch (IOException failure) {
            if (!failure.getMessage().contains(reason)) throw failure;
        }
    }
}
