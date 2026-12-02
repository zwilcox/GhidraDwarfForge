package ghidradwarfforge.validation;

import static ghidradwarfforge.nativeapi.DwarfConstants.*;

import java.io.IOException;

/** Form and tag combinations for attributes whose byte encoding alone does not establish validity. */
final class DwarfAttributeChecks {
    static void verify(DwarfUnitHeader unit, int tag, int attribute, DwarfValue value) throws IOException {
        var input = unit.entries();
        switch (attribute) {
            case 0x2107 -> input.require(tag == DW_TAG_ARRAY_TYPE &&
                (value.form() == DwarfValue.FLAG || value.form() == DwarfValue.FLAG_PRESENT),
                "DW_AT_GNU_vector requires an array type and flag form");
            case 0x2137 -> {
                int form = DwarfValue.SEC_OFFSET;
                if (unit.version() <= 3) form = unit.offsetWidth() == 4 ? DwarfValue.DATA4 : DwarfValue.DATA8;
                input.require(value.form() == form, "DW_AT_GNU_locviews requires a location-section offset");
            }
            case DW_AT_LOW_PC, 0x2a -> input.require(tag != DW_TAG_SUBROUTINE_TYPE,
                (attribute == DW_AT_LOW_PC ? "DW_AT_low_pc" : "DW_AT_return_addr") + " is invalid on DW_TAG_subroutine_type");
            case DW_AT_CALLING_CONVENTION -> {
                long convention = value.value();
                input.require(value.constant() && !((value.form() == DwarfValue.SDATA ||
                    value.form() == DwarfValue.IMPLICIT_CONST) && convention < 0), "invalid calling convention form");
                input.require((convention >= 1 && convention <= 5) || (convention >= 0x40 && convention <= 0xff),
                    "unknown DW_AT_calling_convention 0x" + Long.toHexString(convention));
            }
            default -> { }
        }
    }
}
