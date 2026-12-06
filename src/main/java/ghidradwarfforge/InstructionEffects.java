package ghidradwarfforge;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidradwarfforge.targets.MipsReturnMode;

/** Register and memory effects of single instructions and their p-code. */
final class InstructionEffects {
    private InstructionEffects() {
    }

    static boolean writesMemory(Instruction instruction) {
        for (Object output : instruction.getResultObjects()) {
            if (output instanceof ghidra.program.model.address.Address address &&
                    address.getAddressSpace().isMemorySpace()) {
                return true;
            }
        }
        for (PcodeOp operation : instruction.getPcode()) {
            if (operation.getOpcode() == PcodeOp.STORE || (operation.getOutput() != null &&
                    operation.getOutput().getAddress().getAddressSpace().isMemorySpace())) {
                return true;
            }
        }
        return false;
    }

    static boolean hasOpaqueRegisterEffects(Program program, Instruction instruction) {
        PcodeOp[] operations = instruction.getPcode();
        boolean opaque = false;
        for (PcodeOp operation : operations) {
            if (operation.getOpcode() == PcodeOp.UNIMPLEMENTED || unprovenStore(program, operation)) {
                return true;
            }
            if (operation.getOpcode() == PcodeOp.CALLOTHER) {
                if (MipsReturnMode.isNotification(instruction, operation)) continue;
                opaque = true;
                // A user operation may change registers beyond its explicit
                // output (Ghidra's USERDEFINED p-code contract). Its selector
                // must still be present even for the terminal-boundary case.
                if (operation.getNumInputs() == 0 || operation.getInput(0) == null ||
                        !operation.getInput(0).isConstant()) {
                    return true;
                }
            }
        }
        return opaque && !ordinaryTerminalReturn(instruction, operations);
    }

    static boolean unprovenStore(Program program, PcodeOp operation) {
        if (operation.getOpcode() != PcodeOp.STORE) {
            return false;
        }
        if (operation.getNumInputs() != 3 || operation.getOutput() != null ||
                operation.getInput(0) == null || operation.getInput(1) == null ||
                operation.getInput(2) == null || !operation.getInput(0).isConstant() ||
                operation.getInput(2).getSize() <= 0) {
            return true;
        }
        long id = operation.getInput(0).getOffset();
        if (id != (int) id && id != Integer.toUnsignedLong((int) id)) {
            return true;
        }
        var space = program.getAddressFactory().getAddressSpace((int) id);
        // STORE's destination selector is an address-space ID, not an address.
        // Only a well-formed store into known memory can leave register facts
        // intact. It never establishes a memory location for the parameter.
        if (space == null || !space.isMemorySpace()) {
            return true;
        }
        int offsetBytes = operation.getInput(1).getSize();
        if (offsetBytes == space.getPointerSize()) {
            return false;
        }
        return !declaredTruncatedMemory(program, space, offsetBytes);
    }

    static boolean declaredTruncatedMemory(Program program, AddressSpace space,
            int offsetBytes) {
        // A loaded Sleigh language can retain wider STORE operands while its
        // declared RAM space is truncated. Input 0 still selects RAM; input 1
        // is read as an offset, never written as a register. Bound this extra
        // case to the concrete long-offset domain, without guessing SLA width.
        // This only removes the width-based opaque-effect rejection. The
        // separate writesRegister check still rejects stores into the tracked
        // register's space, including memory-mapped registers. It proves no
        // offset validity or successful access (range checks can still fail).
        if (offsetBytes <= space.getPointerSize() || offsetBytes > Long.BYTES ||
                space.getType() != AddressSpace.TYPE_RAM || space.isOverlaySpace() ||
                space.getPhysicalSpace() != space || space.getAddressableUnitSize() <= 0 ||
                !(program.getLanguage() instanceof SleighLanguage language)) {
            return false;
        }
        // ProgramAddressFactory retains the language's physical space objects.
        // Require identity through both IDs and names, not a matching RAM name
        // supplied by a program overlay or a different address factory.
        var description = language.getLanguageDescription();
        var languageFactory = language.getAddressFactory();
        if (languageFactory.getAddressSpace(space.getSpaceID()) != space ||
                languageFactory.getAddressSpace(space.getName()) != space ||
                program.getAddressFactory().getAddressSpace(space.getName()) != space ||
                !description.getTruncatedSpaceNames().contains(space.getName())) {
            return false;
        }
        int truncatedBytes = description.getTruncatedSpaceSize(space.getName());
        return truncatedBytes > 0 && truncatedBytes < offsetBytes &&
            truncatedBytes == space.getPointerSize() &&
            space.getSize() == truncatedBytes * Byte.SIZE;
    }

    static boolean ordinaryTerminalReturn(Instruction instruction,
            PcodeOp[] operations) {
        var flow = instruction.getFlowType();
        if (instruction.getFlowOverride() != FlowOverride.NONE ||
                instruction.isInDelaySlot() || instruction.getDelaySlotDepth() != 0 ||
                !flow.isTerminal() || flow.isCall() || flow.isConditional() ||
                flow.isJump() || flow.isOverride() || flow.hasFallthrough() ||
                instruction.getFallThrough() != null || operations.length == 0) {
            return false;
        }
        PcodeOp last = operations[operations.length - 1];
        if (last.getOpcode() != PcodeOp.RETURN || last.getOutput() != null ||
                last.getNumInputs() != 1 || last.getInput(0) == null ||
                last.getInput(0).getSize() !=
                    instruction.getAddress().getAddressSpace().getPointerSize()) {
            return false;
        }
        for (int index = 0; index < operations.length - 1; index++) {
            switch (operations[index].getOpcode()) {
                case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND,
                    PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.RETURN -> { return false; }
                default -> { }
            }
        }
        // Locations describe the state before a machine instruction executes.
        // An ordinary unconditional return ends this invocation; no later instruction
        // observes the user operation's effects in this function. This is a
        // control-flow boundary, not a purity claim or a userop-name whitelist.
        return true;
    }

    static boolean writesRegister(Instruction instruction,
            Register parameter) {
        for (Object result : instruction.getResultObjects()) {
            if (result instanceof Register register && overlaps(parameter, register)) {
                return true;
            }
        }
        for (PcodeOp operation : instruction.getPcode()) {
            // STORE has no output varnode: input zero identifies its target
            // address space. Ghidra permits register-space stores, including
            // indirect offsets; conservatively kill the incoming value rather
            // than guessing an alias. Ordinary memory stores remain admissible.
            if (operation.getOpcode() == PcodeOp.STORE &&
                    (operation.getNumInputs() != 3 || operation.getOutput() != null ||
                        operation.getInput(0) == null || operation.getInput(1) == null ||
                        operation.getInput(2) == null || !operation.getInput(0).isConstant() ||
                        (int) operation.getInput(0).getOffset() ==
                            parameter.getAddress().getAddressSpace().getSpaceID())) {
                return true;
            }
            Varnode output = operation.getOutput();
            if (output == null || !output.isRegister()) {
                continue;
            }
            // Compare storage bytes as well as named register aliases: a raw
            // p-code output may cover a partial register without a named alias.
            long start = parameter.getAddress().getOffset();
            long end = Math.addExact(start, parameter.getMinimumByteSize());
            if (output.getAddress().getAddressSpace().equals(
                    parameter.getAddress().getAddressSpace()) &&
                    output.getOffset() < end &&
                    Math.addExact(output.getOffset(), output.getSize()) > start) {
                return true;
            }
        }
        return false;
    }

    private static boolean overlaps(Register first, Register second) {
        // Some listing result registers overlap storage without sharing a
        // named parent tree. Use the same physical-byte rule as raw outputs so
        // stable, original-prefix and backup proofs agree on every write.
        return first.contains(second) || second.contains(first) ||
            (first.getAddress().getAddressSpace().equals(second.getAddress().getAddressSpace()) &&
                first.getAddress().getOffset() < Math.addExact(second.getAddress().getOffset(),
                    second.getMinimumByteSize()) &&
                second.getAddress().getOffset() < Math.addExact(first.getAddress().getOffset(),
                    first.getMinimumByteSize()));
    }
}
