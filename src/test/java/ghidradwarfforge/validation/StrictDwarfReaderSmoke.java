package ghidradwarfforge.validation;

/** Portable checks for the independent Java reader. */
public final class StrictDwarfReaderSmoke {
    public static void main(String[] args) throws Exception {
        for (var order : DwarfArangesCases.byteOrders()) DwarfArangesCases.checkContributionHeaders(order);
        for (var format : DwarfArangesCases.formats()) DwarfArangesCases.checkTuples(format);
        DwarfArangesCases.checkLebBoundaries();
        System.out.println("java-dwarf-aranges=PASS elf32=both-endian elf64=both-endian dwarf32=true dwarf64=true");
        DwarfFrameValidationSmoke.check();
        ghidradwarfforge.elf.ElfCompactRelocationsSmoke.main(args);
        DwarfDieReaderSmoke.main(args);
        DwarfOperandSmoke.main(args);
        DwarfLineProgramSmoke.main(args);
        DwarfCheckerBoundsSmoke.main(args);
        if (args.length == 0) throw new IllegalArgumentException("Missing DWARF reader corpus");
        for (String corpus : args) StrictDwarfCorpusSmoke.verify(java.nio.file.Path.of(corpus));
    }
}
