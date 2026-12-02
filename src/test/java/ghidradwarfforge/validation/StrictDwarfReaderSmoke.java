package ghidradwarfforge.validation;

/** Portable checks for the independent Java reader. */
public final class StrictDwarfReaderSmoke {
    public static void main(String[] args) throws Exception {
        DwarfArangesSmoke.main(args);
        DwarfDieReaderSmoke.main(args);
        DwarfOperandSmoke.main(args);
        DwarfLineProgramSmoke.main(args);
    }
}
