package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfCompactRelocationsSmoke;
import java.nio.ByteOrder;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class StrictDwarfReaderTest {
    @ParameterizedTest(name = "address range tuples {0}")
    @MethodSource("ghidradwarfforge.validation.DwarfArangesCases#formats")
    void addressRangeTuples(DwarfArangesCases.Format format) throws Exception {
        DwarfArangesCases.checkTuples(format);
    }

    @ParameterizedTest(name = "contribution headers {0}")
    @MethodSource("ghidradwarfforge.validation.DwarfArangesCases#byteOrders")
    void addressRangeHeaders(ByteOrder order) throws Exception {
        DwarfArangesCases.checkContributionHeaders(order);
    }

    @Test
    void lebBoundaries() throws Exception {
        DwarfArangesCases.checkLebBoundaries();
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
