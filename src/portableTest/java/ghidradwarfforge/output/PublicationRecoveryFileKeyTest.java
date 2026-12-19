package ghidradwarfforge.output;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PublicationRecoveryFileKeyTest {
    private static final String RECORDED = "(dev=ffff,ino=-9223372036854775808)";
    private static final String REMOUNTED = "(dev=10000,ino=-9223372036854775808)";

    @Test
    void acceptsARecognizedSameInodeOnlyOnLinux() {
        assertTrue(PublicationRecovery.renumberedLinuxDevice("Linux", RECORDED, REMOUNTED));
        assertFalse(PublicationRecovery.renumberedLinuxDevice("Windows 11", RECORDED, REMOUNTED));
        assertFalse(PublicationRecovery.renumberedLinuxDevice("Linux", RECORDED, "(dev=10000,ino=123)"));
    }

    @Test
    void rejectsMissingAndUnrecognizedKeys() {
        assertFalse(PublicationRecovery.renumberedLinuxDevice("Linux", null, REMOUNTED));
        assertFalse(PublicationRecovery.renumberedLinuxDevice("Linux", RECORDED, null));
        assertFalse(PublicationRecovery.renumberedLinuxDevice("Linux", RECORDED + " extra", REMOUNTED));
        assertFalse(PublicationRecovery.renumberedLinuxDevice("Linux", RECORDED, REMOUNTED + " extra"));
    }
}
