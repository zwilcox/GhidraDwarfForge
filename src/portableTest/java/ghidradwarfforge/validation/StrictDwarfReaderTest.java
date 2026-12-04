package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfCompactRelocationsSmoke;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class StrictDwarfReaderTest {
    @Test
    void addressRangeSets() throws Exception {
        DwarfArangesSmoke.main(new String[0]);
    }

    @Test
    void compactRelocations() throws Exception {
        ElfCompactRelocationsSmoke.main(new String[0]);
    }

    @Test
    void debuggingInformationEntries() throws Exception {
        DwarfDieReaderSmoke.main(new String[0]);
    }

    @Test
    void operands() throws Exception {
        DwarfOperandSmoke.main(new String[0]);
    }

    @Test
    void lineProgram() throws Exception {
        DwarfLineProgramSmoke.main(new String[0]);
    }

    @Test
    void generatedCorpus() throws Exception {
        StrictDwarfCorpusSmoke.verify(Path.of(System.getProperty("forge.strictCheckerCorpus", "build/test-fixtures/strict-checker")));
    }
}
