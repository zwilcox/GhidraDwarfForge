package ghidradwarfforge.validation;

import java.io.IOException;

/** DWARF 2–5 unit headers. DIE and signature offsets retain all on-disk bits. */
record DwarfUnitHeader(int offset, int version, int type, int addressWidth, int offsetWidth,
        long abbreviations, long signature, int typeDie, DwarfInput entries) {
    static DwarfUnitHeader read(DwarfInput input, boolean debugTypes) throws IOException {
        var contribution = input.contribution();
        DwarfInput body = contribution.body();
        int offsetWidth = contribution.offsetWidth();
        int version = (int)body.integer(2);
        body.require(debugTypes ? version == 4 : version >= 2 && version <= 5, "unsupported compilation unit version");
        int type, width;
        long abbrev;
        if (version == 5) {
            type = body.u8();
            body.require(type >= 1 && type <= 6, "invalid DWARF 5 unit type");
            width = body.u8();
            abbrev = body.relocated(offsetWidth);
        }
        else {
            type = debugTypes ? 2 : 1;
            abbrev = body.relocated(offsetWidth);
            width = body.u8();
        }
        body.require(width == 1 || width == 2 || width == 4 || width == 8, "invalid unit address width");
        boolean typed = type == 2 || type == 6;
        long signature = typed || type == 4 || type == 5 ? body.integer(8) : 0;
        int typeDie = -1;
        if (typed) {
            long relative = body.integer(offsetWidth);
            body.require(relative >= body.position() - contribution.start() &&
                relative < input.position() - contribution.start(), "type signature DIE offset outside its unit");
            typeDie = contribution.start() + (int)relative;
        }
        return new DwarfUnitHeader(contribution.start(), version, type, width, offsetWidth, abbrev, signature, typeDie, body);
    }
}
