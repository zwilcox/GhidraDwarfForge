package ghidradwarfforge.validation;

import java.io.IOException;

/** One encoded attribute. Block contents have their own reader and cannot consume the next DIE. */
record DwarfValue(int form, long value, DwarfInput block, int addressSection) {
    DwarfValue(int form, long value, DwarfInput block) {
        this(form, value, block, 0);
    }
    static final int ADDR = 0x01, BLOCK2 = 0x03, BLOCK4 = 0x04, DATA2 = 0x05, DATA4 = 0x06, DATA8 = 0x07,
        STRING = 0x08, BLOCK = 0x09, BLOCK1 = 0x0a, DATA1 = 0x0b, FLAG = 0x0c, SDATA = 0x0d, STRP = 0x0e,
        UDATA = 0x0f, REF_ADDR = 0x10, REF1 = 0x11, REF2 = 0x12, REF4 = 0x13, REF8 = 0x14, REF_UDATA = 0x15,
        INDIRECT = 0x16, SEC_OFFSET = 0x17, EXPRLOC = 0x18, FLAG_PRESENT = 0x19, STRX = 0x1a, ADDRX = 0x1b,
        REF_SUP4 = 0x1c, STRP_SUP = 0x1d, DATA16 = 0x1e, LINE_STRP = 0x1f, REF_SIG8 = 0x20,
        IMPLICIT_CONST = 0x21, LOCLISTX = 0x22, RNGLISTX = 0x23, REF_SUP8 = 0x24, STRX1 = 0x25, STRX2 = 0x26,
        STRX3 = 0x27, STRX4 = 0x28, ADDRX1 = 0x29, ADDRX2 = 0x2a, ADDRX3 = 0x2b, ADDRX4 = 0x2c,
        GNU_ADDR_INDEX = 0x1f01, GNU_STR_INDEX = 0x1f02, GNU_REF_ALT = 0x1f20, GNU_STRP_ALT = 0x1f21;

    static DwarfValue read(DwarfInput input, DwarfAbbreviations.Attribute spec, int version, int addressWidth,
            int offsetWidth) throws IOException {
        int form = spec.form();
        while (form == INDIRECT) form = input.code();
        long value = 0;
        DwarfInput block = null;
        switch (form) {
            case ADDR -> {
                var address = input.codeAddress(addressWidth);
                return new DwarfValue(form, address.offset().longValue(), null, address.section());
            }
            case DATA1, FLAG, REF1, STRX1, ADDRX1 -> value = input.integer(1);
            case DATA2, REF2, STRX2, ADDRX2 -> value = input.integer(2);
            case STRX3, ADDRX3 -> value = input.integer(3);
            case DATA4 -> value = offsetWidth == 4 && sectionOffset(spec.name(), version) ? input.relocated(4) : input.integer(4);
            case REF4, REF_SUP4, STRX4, ADDRX4 -> value = input.integer(4);
            case DATA8 -> value = offsetWidth == 8 && sectionOffset(spec.name(), version) ? input.relocated(8) : input.integer(8);
            case REF8, REF_SIG8, REF_SUP8 -> value = input.integer(8);
            case STRP, STRP_SUP, SEC_OFFSET, LINE_STRP, GNU_REF_ALT, GNU_STRP_ALT -> value = input.relocated(offsetWidth);
            case REF_ADDR -> value = input.relocated(version == 2 ? addressWidth : offsetWidth);
            case UDATA, REF_UDATA, STRX, ADDRX, LOCLISTX, RNGLISTX, GNU_ADDR_INDEX, GNU_STR_INDEX -> value = input.leb(false);
            case SDATA -> value = input.leb(true);
            case IMPLICIT_CONST -> value = spec.form() == INDIRECT ? input.leb(true) : spec.implicitConstant();
            case FLAG_PRESENT -> value = 1;
            case DATA16 -> block = input.take(16);
            case EXPRLOC, BLOCK -> block = input.take(input.leb(false));
            case BLOCK1 -> block = input.take(input.u8());
            case BLOCK2 -> block = input.take(input.integer(2));
            case BLOCK4 -> block = input.take(input.integer(4));
            case STRING -> input.string();
            default -> input.require(false, "unknown DW_FORM 0x" + Integer.toHexString(form));
        }
        return new DwarfValue(form, value, block);
    }

    private static boolean sectionOffset(int attribute, int version) {
        return switch (attribute) {
            case 0x02, 0x10, 0x19, 0x2a, 0x2c, 0x40, 0x43, 0x46, 0x48, 0x4a, 0x4d, 0x55, 0x79, 0x2137 -> true;
            case 0x38 -> version <= 3;
            default -> false;
        };
    }

    boolean unitReference() { return form >= REF1 && form <= REF_UDATA; }
    boolean constant() {
        return form == UDATA || form == SDATA || form == IMPLICIT_CONST || form == DATA1 || form == DATA2 ||
            form == DATA4 || form == DATA8;
    }
    boolean indexedString() { return form == STRX || form == GNU_STR_INDEX || (form >= STRX1 && form <= STRX4); }
    boolean indexedAddress() { return form == ADDRX || form == GNU_ADDR_INDEX || (form >= ADDRX1 && form <= ADDRX4); }
}
