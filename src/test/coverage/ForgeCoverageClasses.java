import java.io.File;
import java.io.IOException;
import org.jacoco.core.analysis.Analyzer;
import org.jacoco.core.analysis.CoverageBuilder;
import org.jacoco.core.data.ExecutionDataStore;

/** Report Forge classes from the installed archive, which also ships the third-party Zstd decoder. */
final class ForgeCoverageClasses {
    static boolean bundledCodec(String name) {
        return name.startsWith("io/airlift/compress/");
    }

    static CoverageBuilder analyze(File jar, ExecutionDataStore execution, boolean production) throws IOException {
        var coverage = new CoverageBuilder();
        new Analyzer(execution, item -> {
            if (!production || !bundledCodec(item.getName())) coverage.visitCoverage(item);
        }).analyzeAll(jar);
        return coverage;
    }
}
