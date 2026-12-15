package ghidradwarfforge;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.locations.SuspendedCallerLocations;
import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;

/**
 * Applies {@link SuspendedCallerLocations} to one function's variables. Each decoded call
 * changes every register it writes and every register its callee is not proven to keep.
 * Only an inspected direct leaf call can prove that a callee keeps a register. The stack
 * pointer is exempt: a debugger recovers a suspended caller's stack pointer from call-frame
 * information as its value at the call, which is the value its stack locations assume.
 */
final class GhidraCallReturns {
    private GhidraCallReturns() {
    }

    static List<VariableLocation> limit(Program program, Function function, List<VariableLocation> variables,
            long rebaseDelta, int addressBits, TaskMonitor monitor) throws CancelledException {
        var registers = new LinkedHashSet<RegisterIdentity>();
        for (VariableLocation variable : variables) {
            for (var range : variable.locations()) {
                registers.addAll(SuspendedCallerLocations.registers(range.storage()));
            }
        }
        if (registers.isEmpty()) return variables;
        var calls = calls(program, function, registers, rebaseDelta, addressBits, monitor);
        if (calls.isEmpty()) return variables;
        var result = new ArrayList<VariableLocation>(variables.size());
        for (VariableLocation variable : variables) {
            monitor.checkCancelled();
            var limited = SuspendedCallerLocations.limit(variable.locations(), calls);
            result.add(limited.equals(variable.locations()) ? variable : new VariableLocation(variable.functionName(),
                variable.functionAddress(), variable.name(), variable.kind(), variable.byteSize(), limited));
        }
        return result;
    }

    static List<SuspendedCallerLocations.Call> calls(Program program, Function function, Set<RegisterIdentity> registers,
            long rebaseDelta, int addressBits, TaskMonitor monitor) throws CancelledException {
        var inspected = RegisterDefinitionFlow.inspectBody(program, function, monitor).calls();
        Register pointer = program.getCompilerSpec().getStackPointer();
        var result = new ArrayList<SuspendedCallerLocations.Call>();
        InstructionIterator instructions = program.getListing().getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            if (!instruction.getFlowType().isCall()) continue;
            long last;
            try {
                // The default fall-through follows any delay slots, so it is the return address.
                last = AddressNormalizer.toElfAddress(instruction.getAddress()
                    .addNoWrap(instruction.getDefaultFallThroughOffset() - 1L).getOffset(), rebaseDelta, addressBits);
            }
            catch (AddressOverflowException overflow) {
                continue;
            }
            var changed = new LinkedHashSet<RegisterIdentity>();
            for (RegisterIdentity identity : registers) {
                Register register = program.getRegister(identity.ghidraName());
                if (register == null) {
                    changed.add(identity);
                }
                else if (pointer == null || !register.getBaseRegister().equals(pointer.getBaseRegister())) {
                    if (!RegisterDefinitionFlow.preserves(instruction, register, inspected, monitor)) {
                        changed.add(identity);
                    }
                }
            }
            if (!changed.isEmpty()) {
                result.add(new SuspendedCallerLocations.Call(last, changed));
            }
        }
        return result;
    }
}
