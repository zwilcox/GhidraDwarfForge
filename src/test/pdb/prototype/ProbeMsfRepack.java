package ghidradwarfforge.pdb;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;

final class ProbeMsfRepack {
    public static void main(String[] args) throws Exception {
        var streams = new ArrayList<byte[]>();
        for (int index = 1; index < args.length; index++) {
            streams.add(Files.readAllBytes(Path.of(args[index])));
        }
        Files.write(Path.of(args[0]), MsfWriter.write(streams));
    }
}
