package ghidradwarfforge;

import java.nio.ByteOrder;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Optional;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;

/** A physical byte span need not have a named language alias. */
final class RegisterByteSlice {
    record View(Register container, RegisterStorage storage) { }

    private RegisterByteSlice() { }

    static boolean contains(Register register, Varnode node) {
        if (register == null || node == null || !node.isRegister() || node.getSize() <= 0 ||
                register.getBitLength() % Byte.SIZE != 0 ||
                !register.getAddress().getAddressSpace().equals(node.getAddress().getAddressSpace())) return false;
        long offset = node.getAddress().subtract(register.getAddress());
        return offset >= 0 && offset <= register.getMinimumByteSize() - node.getSize();
    }

    /** Physical write/call-effect lookup shared by the paths of one storage proof. */
    static final class Containers {
        private record Slice(Address address, int bytes) { }

        private final Program program;
        private final LinkedHashMap<Slice, Optional<Register>> unnamed = new LinkedHashMap<>(16, 0.75f, true);

        Containers(Program program) {
            this.program = program;
        }

        Register get(Varnode node) {
            if (node == null || !node.isRegister()) return null;
            Register direct = program.getRegister(node);
            if (contains(direct, node)) return direct;
            var slice = new Slice(node.getAddress(), node.getSize());
            var cached = unnamed.get(slice);
            if (cached != null) return cached.orElse(null);
            Register best = null;
            for (Register candidate : program.getLanguage().getRegisters()) {
                if (contains(candidate, node) && (best == null || candidate.getBitLength() < best.getBitLength())) {
                    best = candidate;
                }
            }
            // Retain only recent misses of the direct lookup, including spans with no container.
            if (unnamed.size() == 1024) unnamed.pollFirstEntry();
            unnamed.put(slice, Optional.ofNullable(best));
            return best;
        }
    }

    static Address lowAddress(Register register, int bytes, TargetRegisterMap registers) {
        return register.getAddress().add(bigEndian(register, registers) ? register.getMinimumByteSize() - bytes : 0);
    }

    private static boolean bigEndian(Register register, TargetRegisterMap registers) {
        return registers.registerStorageByteOrder() == null ? register.isBigEndian() :
            registers.registerStorageByteOrder() == ByteOrder.BIG_ENDIAN;
    }

    static View mapped(Program program, Varnode node, TargetRegisterMap registers) {
        if (node == null || !node.isRegister() || node.getSize() <= 0) return null;
        var names = new LinkedHashSet<String>();
        Register direct = program.getRegister(node);
        if (direct != null) names.add(direct.getName());
        names.addAll(registers.registerSlices().keySet());
        names.addAll(registers.dwarfNumbers().keySet());
        View best = null;
        for (String name : names) {
            Register candidate = program.getLanguage().getRegister(name);
            if (!contains(candidate, node) || (best != null &&
                    best.container().getBitLength() <= candidate.getBitLength())) continue;
            var whole = GhidraVariableStorage.mappedRegister(candidate, candidate.getMinimumByteSize(), registers,
                "physical register byte span");
            if (!(whole instanceof RegisterStorage register)) continue;
            long delta = node.getAddress().subtract(candidate.getAddress());
            boolean big = bigEndian(candidate, registers);
            int offset = Math.toIntExact(big ? candidate.getMinimumByteSize() - delta - node.getSize() : delta);
            best = new View(candidate, new RegisterStorage(register.register(),
                Math.addExact(register.valueBitOffset(), Math.multiplyExact(offset, Byte.SIZE)),
                Math.multiplyExact(node.getSize(), Byte.SIZE)));
        }
        return best;
    }
}
