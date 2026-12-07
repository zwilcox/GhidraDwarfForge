import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.jar.JarFile;
import org.jacoco.core.analysis.Analyzer;
import org.jacoco.core.analysis.CoverageBuilder;
import org.jacoco.core.data.ExecutionDataStore;
import org.jacoco.core.tools.ExecFileLoader;
import org.jacoco.report.DirectorySourceFileLocator;
import org.jacoco.report.xml.XMLFormatter;

/** Compare actual earlier sessions across identical Java class files for a preliminary estimate. */
public class CoverageForecast {
    public static void main(String[] args) throws Exception {
        File current = new File("candidate/bundle/production.jar");
        Set<String> shared = new HashSet<>();
        try (var candidate = new JarFile(current); var previous = new JarFile("previous/bundle/production.jar")) {
            for (var entry : candidate.stream().filter(e -> e.getName().endsWith(".class")).toList()) {
                var other = previous.getJarEntry(entry.getName());
                if (other != null) {
                    try (var a = candidate.getInputStream(entry); var b = previous.getInputStream(other)) {
                        if (Arrays.equals(a.readAllBytes(), b.readAllBytes())) {
                            shared.add(entry.getName().substring(0, entry.getName().length() - 6));
                        }
                    }
                }
            }
        }
        var probes = new ExecutionDataStore();
        for (String stage : new String[] {"candidate", "previous", "pe"}) {
            int files = 0;
            try (var paths = Files.walk(Path.of(stage.equals("pe") ? "build/host-integration-coverage/collections" : stage))) {
                for (var path : paths.filter(p -> p.toString().endsWith(".exec")).toList()) {
                    var session = new ExecFileLoader();
                    session.load(path.toFile());
                    for (var datum : session.getExecutionDataStore().getContents()) {
                        if (!stage.equals("previous") || shared.contains(datum.getName())) {
                            probes.put(datum);
                        }
                    }
                    files++;
                }
            }
            if (files == 0) {
                throw new IllegalStateException("No archived execution data for " + stage);
            }
            var builder = new CoverageBuilder();
            new Analyzer(probes, builder).analyzeAll(current);
            try (var out = Files.newOutputStream(Path.of(stage + ".xml"))) {
                var writer = new XMLFormatter().createVisitor(out);
                writer.visitInfo(java.util.List.of(), probes.getContents());
                writer.visitBundle(builder.getBundle("M1 coverage forecast"), new DirectorySourceFileLocator(new File("src/main/java"), "UTF-8", 4));
                writer.visitEnd();
            }
            System.out.println(stage + " execution files " + files + ", identical archived classes " + shared.size());
        }
    }
}
