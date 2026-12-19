package ghidradwarfforge.pe;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.IntUnaryOperator;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.locations.VariableStorageModel.*;
import ghidradwarfforge.pdb.CodeViewRegisters;
import ghidradwarfforge.pdb.PdbContent;

/** Translate one already clipped storage interval. Each returned piece covers the same interval. */
final class PdbStorageLowering {
    /** Register value minus entry stack pointer during the supplied interval, in bytes. */
    record StackAnchor(PdbContent.Register register, long depth, PdbContent.FrameBase role) {
        StackAnchor {
            Objects.requireNonNull(register);
            Objects.requireNonNull(role);
        }
    }

    record Decision(List<PdbContent.Location> locations, boolean lowered, String omission, String detail) {
        Decision {
            locations = List.copyOf(locations);
            if (locations.isEmpty() != (omission != null) || (omission == null) != (detail == null) ||
                    (locations.isEmpty() && lowered)) {
                throw new IllegalArgumentException("Inconsistent CodeView location decision");
            }
        }

        private static Decision omit(String reason, String detail) {
            return new Decision(List.of(), false, reason, detail);
        }
    }

    private final int machine;
    private final int addressBits;
    private final String registerTarget;
    private final String languageId;

    PdbStorageLowering(int machine, int addressBits, String registerTarget, String languageId) {
        this.machine = machine;
        this.addressBits = addressBits;
        this.registerTarget = registerTarget;
        this.languageId = languageId;
    }

    Decision lower(Storage storage, long variableBytes, PdbContent.Range interval, StackAnchor anchor,
            PdbContent.FrameBase variableFrameBase, IntUnaryOperator fieldBits, ExportControl control) {
        control.checkCancelled();
        var ranges = List.of(interval);
        if (storage instanceof UnavailableStorage unavailable) {
            return Decision.omit(unavailable.reason().name(), unavailable.diagnostic());
        }
        if (storage instanceof RegisterStorage value) {
            var register = register(value.register(), value.valueBitOffset(), value.bitSize());
            if (variableBytes > Integer.MAX_VALUE / 8 || value.bitSize() != variableBytes * 8) {
                return Decision.omit("REGISTER_VALUE_WIDTH", "The register slice does not cover the declared value");
            }
            if (register == null) return unmapped(value.register(), value.valueBitOffset(), value.bitSize());
            return new Decision(List.of(new PdbContent.InRegister(register, ranges)), false, null, null);
        }
        if (storage instanceof RegisterRelativeStorage memory) {
            var register = register(memory.register(), 0, addressBits);
            if (register == null) return unmapped(memory.register(), 0, addressBits);
            if (anchor != null && anchor.register().equals(register) && anchor.role() != PdbContent.FrameBase.NONE &&
                    anchor.role() == variableFrameBase) {
                return frameRelative(memory.byteOffset(), ranges);
            }
            return relative(register, memory.byteOffset(), ranges, false);
        }
        if (storage instanceof StackStorage stack) {
            if (anchor == null) return Decision.omit("UNPROVEN_STACK_BASE", "No stack anchor is proven over this interval");
            if (anchor.register().bitOffset() != 0 || anchor.register().bitSize() != addressBits ||
                    CodeViewRegisters.find(machine, anchor.register()).isEmpty()) {
                return Decision.omit("UNMAPPED_STACK_BASE", "No CodeView address register for " + anchor.register());
            }
            long displacement;
            try {
                displacement = Math.subtractExact(stack.byteOffset(), anchor.depth());
            }
            catch (ArithmeticException overflow) {
                return badDisplacement(stack.byteOffset());
            }
            if (anchor.role() != PdbContent.FrameBase.NONE && anchor.role() == variableFrameBase) {
                return frameRelative(displacement, ranges);
            }
            return relative(anchor.register(), displacement, ranges, true);
        }
        if (storage instanceof CompositeStorage composite) {
            return pieces(composite, variableBytes, ranges, fieldBits, control);
        }
        if (storage instanceof MemoryStorage memory) {
            return Decision.omit("ABSOLUTE_LOCAL_ADDRESS", "A live-range local has no absolute-memory defrange at 0x" +
                Long.toUnsignedString(memory.address(), 16));
        }
        if (storage instanceof IndirectMemoryStorage) {
            return Decision.omit("INDIRECT_MEMORY", "The value requires an extra pointer read from its storage");
        }
        throw new IllegalArgumentException("Unknown variable storage " + storage);
    }

    private Decision pieces(CompositeStorage composite, long bytes, List<PdbContent.Range> ranges,
            IntUnaryOperator fieldBits, ExportControl control) {
        if (bytes <= 0 || bytes > Long.MAX_VALUE / 8 || composite.totalBitSize() != bytes * 8) {
            return Decision.omit("COMPOSITE_WIDTH", "The pieces do not cover the whole object");
        }
        long offset = 0;
        var locations = new ArrayList<PdbContent.Location>();
        for (var piece : composite.pieces()) {
            control.checkCancelled();
            if (piece.bitSize() % 8 != 0 || offset > PdbContent.RegisterPiece.LAST_OFFSET ||
                    !(piece.storage() instanceof RegisterStorage value) || value.bitSize() != piece.bitSize()) {
                return Decision.omit("UNREPRESENTABLE_PIECE", "Unsupported piece at object byte " + offset);
            }
            var reg = register(value.register(), value.valueBitOffset(), value.bitSize());
            if (reg == null) return unmapped(value.register(), value.valueBitOffset(), value.bitSize());
            // CodeView uses one XMM number for several low scalar widths. A subfield record carries no
            // separate width. In that case require the parent type to describe the exact piece extent.
            int physicalBits = CodeViewRegisters.bits(machine, reg).orElseThrow();
            if (physicalBits > piece.bitSize() && fieldBits.applyAsInt((int) offset) != piece.bitSize()) {
                return Decision.omit("AMBIGUOUS_PIECE_WIDTH", "The wider register alias needs a typed field at byte " + offset);
            }
            locations.add(new PdbContent.RegisterPiece(reg, (int) offset, ranges));
            offset += piece.bitSize() / 8;
        }
        return new Decision(locations, true, null, null);
    }

    private PdbContent.Register register(RegisterIdentity identity, int offset, int bits) {
        if (!identity.target().equals(registerTarget) ||
                (identity.languageId() != null && !identity.languageId().equals(languageId))) return null;
        var value = new PdbContent.Register(identity.ghidraName(), offset, bits);
        return CodeViewRegisters.find(machine, value).isPresent() ? value : null;
    }

    private static Decision unmapped(RegisterIdentity identity, int offset, int bits) {
        return Decision.omit("UNMAPPED_REGISTER", "No matching CodeView register for " + identity + " bits " + offset + "+" + bits);
    }

    private static Decision frameRelative(long offset, List<PdbContent.Range> ranges) {
        if (offset < Integer.MIN_VALUE || offset > Integer.MAX_VALUE) return badDisplacement(offset);
        return new Decision(List.of(new PdbContent.FrameRelative((int) offset, ranges)), true, null, null);
    }

    private static Decision relative(PdbContent.Register register, long offset, List<PdbContent.Range> ranges, boolean lowered) {
        if (offset != (int) offset) return badDisplacement(offset);
        return new Decision(List.of(new PdbContent.RegisterRelative(register, (int) offset, ranges)), lowered, null, null);
    }

    private static Decision badDisplacement(long value) {
        return Decision.omit("UNREPRESENTABLE_DISPLACEMENT", "The signed CodeView displacement cannot represent " + value);
    }
}
