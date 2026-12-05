package ghidradwarfforge.dwarf;

import java.io.ByteArrayOutputStream;
import ghidradwarfforge.encoding.Leb128;
import ghidradwarfforge.targets.CxxAbiProfile;
import ghidradwarfforge.types.InheritanceModel.VirtualBase;

/** DWARF 5 member expressions; the evaluator supplies the containing subobject address. */
public final class DwarfInheritanceExpression {
    private DwarfInheritanceExpression() { }

    public static byte[] virtualBase(CxxAbiProfile abi, VirtualBase base, long objectBytes) {
        abi.requireVirtualBase(base.vptrOffset(), base.slotOffset(), objectBytes);
        var out = new ByteArrayOutputStream();
        if (base.vptrOffset() != 0) {
            out.write(0x23); // DW_OP_plus_uconst: displacement is relative to this vptr's subobject.
            Leb128.writeUlebBits(out, base.vptrOffset());
        }
        out.write(0x12); // DW_OP_dup
        out.write(0x06); // DW_OP_deref: vtable address point
        out.write(0x11); // DW_OP_consts: signed byte offset to vbase entry
        Leb128.writeSleb(out, base.slotOffset());
        out.write(0x22); // DW_OP_plus
        out.write(0x06); // DW_OP_deref: signed ptrdiff_t displacement (target word width)
        out.write(0x22); // DW_OP_plus: address of virtual base, not a stack value
        return out.toByteArray();
    }

    public static byte[] virtualSlot(int slot) {
        if (slot < 0 || slot >= 65536) throw new IllegalArgumentException("invalid virtual slot");
        var out = new ByteArrayOutputStream();
        out.write(0x10); // DW_OP_constu: index of function entry
        Leb128.writeUlebBits(out, slot);
        return out.toByteArray();
    }
}
