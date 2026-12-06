package ghidradwarfforge.validation;

import ghidradwarfforge.targets.DwarfValidationProfile;
import java.io.IOException;
import java.math.BigInteger;

/** Evaluate the CFI rule changes that affect the validity of subsequent instructions. */
final class DwarfFrameInstructions {
    private enum Cfa { UNDEFINED, REGISTER_OFFSET, EXPRESSION }
    private record State(Cfa cfa, boolean assignedReturnAddressState) {}
    private record Saved(State state, Saved previous) {}
    record Rules(State state, Saved saved) {}

    static Rules read(DwarfInput input, int width, int offsetWidth, int version, long codeAlignment,
            int encoding, DwarfFrames.Bases bases, int machine, Rules initial, BigInteger begin,
            BigInteger end) throws IOException {
        State state = initial == null ? new State(Cfa.UNDEFINED, false) : initial.state();
        Saved saved = initial == null ? null : initial.saved();
        var address = begin;
        var limit = end != null ? end : BigInteger.ONE.shiftLeft(width * 8);
        var factor = DwarfAddressSpace.unsigned(codeAlignment);
        while (input.remaining() > 0) {
            int op = input.u8();
            int primary = op & 0xc0;
            if (primary == 0x40 || (op >= 2 && op <= 4) || (op == 0x1d && DwarfValidationProfile.hasWideFrameAdvance(machine))) {
                long delta = primary == 0x40 ? op & 0x3f : input.integer(op == 0x1d ? 8 : 1 << (op - 2));
                address = address.add(DwarfAddressSpace.unsigned(delta).multiply(factor));
                input.require(address.compareTo(limit) <= 0, "CFI advance outside FDE or address space");
                continue;
            }
            if (primary == 0x80 || primary == 0xc0) {
                int reg = op & 0x3f;
                if (primary == 0x80) {
                    input.leb(false);
                    if (reg == 34) state = new State(state.cfa(), true);
                }
                else {
                    input.require(initial != null, "CFI restore register in CIE initial instructions");
                    if (reg == 34) state = new State(state.cfa(), initial.state().assignedReturnAddressState());
                }
                continue;
            }
            switch (op) {
                case 0 -> { /* DW_CFA_nop */ }
                case 1 -> {
                    input.require((encoding & 0x80) == 0, "indirect DW_CFA_set_loc");
                    long bits = DwarfFrames.pointer(input, encoding, width, bases, initial == null ? null : begin.longValue());
                    var next = DwarfAddressSpace.unsigned(bits);
                    input.require(next.compareTo(address) >= 0 && next.compareTo(limit) <= 0, "invalid CFI set_loc");
                    address = next;
                }
                case 5, 6, 7, 8, 9, 0x10, 0x11, 0x14, 0x15, 0x16 -> {
                    int reg = register(input);
                    switch (op) {
                        case 5, 0x14 -> input.leb(false);
                        case 6 -> input.require(initial != null, "CFI restore register in CIE initial instructions");
                        case 9 -> register(input);
                        case 0x10, 0x16 -> expression(input, width, offsetWidth, version);
                        case 0x11, 0x15 -> input.leb(true);
                        default -> { /* DW_CFA_undefined and DW_CFA_same_value have no second operand. */ }
                    }
                    if (reg == 34) {
                        boolean assigned = op == 6 ? initial.state().assignedReturnAddressState() : op != 7;
                        state = new State(state.cfa(), assigned);
                    }
                }
                case 0x0a -> saved = new Saved(state, saved);
                case 0x0b -> {
                    input.require(saved != null, "CFI restore_state on empty stack");
                    state = saved.state();
                    saved = saved.previous();
                }
                case 0x0c, 0x12 -> {
                    register(input);
                    input.leb(op == 0x12);
                    state = new State(Cfa.REGISTER_OFFSET, state.assignedReturnAddressState());
                }
                case 0x0d -> {
                    int reg = register(input);
                    if (initial == null && state.cfa() == Cfa.UNDEFINED &&
                            DwarfValidationProfile.startsCfaWithStackRegister(machine, reg)) {
                        state = new State(Cfa.REGISTER_OFFSET, state.assignedReturnAddressState());
                    }
                    input.require(state.cfa() == Cfa.REGISTER_OFFSET, "CFI requires register-and-offset CFA");
                }
                case 0x0e, 0x13 -> {
                    input.require(state.cfa() == Cfa.REGISTER_OFFSET, "CFI requires register-and-offset CFA");
                    input.leb(op == 0x13);
                }
                case 0x0f -> {
                    expression(input, width, offsetWidth, version);
                    state = new State(Cfa.EXPRESSION, state.assignedReturnAddressState());
                }
                case 0x2d -> {
                    // DW_CFA_GNU_window_save has no operands and leaves the CFA unchanged.
                    if (!DwarfValidationProfile.hasRegisterWindowSave(machine)) {
                        input.require(DwarfValidationProfile.hasReturnAddressSigning(machine) && !state.assignedReturnAddressState(),
                            "invalid CFI return-address signing rule");
                    }
                }
                case 0x2e -> input.leb(false);
                default -> input.require(false, "unknown CFI instruction 0x" + Integer.toHexString(op));
            }
        }
        return new Rules(state, saved);
    }

    static int register(DwarfInput input) throws IOException {
        long reg = input.leb(false);
        input.require(reg >= 0 && reg <= 0xffff, "invalid CFI register");
        return (int)reg;
    }

    private static void expression(DwarfInput input, int width, int offsetWidth, int version) throws IOException {
        var bytes = input.take(input.leb(false));
        var unit = new DwarfUnitHeader(0, version == 1 ? 2 : version, 1, width, offsetWidth, 0, 0, -1, bytes);
        DwarfExpressions.verify(bytes, unit);
    }
}
