package ghidradwarfforge.dwarf;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.MemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.IndirectMemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;

/**
 * Native-independent plan for one stable DWARF variable-location expression.
 * Address operands carry the target width and byte order into serialization.
 */
public final class DwarfLocationExpression {
    public static final int DW_OP_DEREF = 0x06;
    public static final int DW_OP_REGX = 0x90;
    public static final int DW_OP_BREGX = 0x92;
    public static final int DW_OP_PIECE = 0x93;
    public static final int DW_OP_BIT_PIECE = 0x9d;

    public sealed interface Result permits Expression, Omitted {
    }

    public sealed interface Operation permits GenericOperation, AddressOperation {
    }

    /** Opcode with numeric operands encoded according to the DWARF expression format. */
    public record GenericOperation(int opcode, long operand1,
            long operand2) implements Operation {
        public GenericOperation {
            if (opcode < 0 || opcode > 0xff) {
                throw new IllegalArgumentException("DWARF opcode must fit one byte");
            }
        }
    }

    /** Relocation-aware absolute link-time address operation. */
    public record AddressOperation(long address) implements Operation {
    }

    public record Expression(List<Operation> operations) implements Result {
        public Expression {
            if (operations == null || operations.isEmpty()) {
                throw new IllegalArgumentException("location expression requires operations");
            }
            operations = List.copyOf(operations);
        }
    }

    public record Omitted(OmissionReason reason, String diagnostic) implements Result {
        public Omitted {
            if (reason == null || diagnostic == null || diagnostic.isBlank()) {
                throw new IllegalArgumentException("location omission requires a reason");
            }
        }
    }

    private DwarfLocationExpression() {
    }

    /**
     * Plans a location only when every modeled live range uses the same available
     * storage. Changing or partially unavailable ranges require a location list.
     */
    public static Result planStable(VariableLocation variable) {
        return planStable(variable, DwarfRegisterTable::lookup);
    }

    static Result planStable(VariableLocation variable,
            Function<RegisterIdentity, DwarfRegisterTable.Encoding> registers) {
        if (variable == null) {
            throw new IllegalArgumentException("variable location is required");
        }
        Storage first = variable.locations().get(0).storage();
        for (LocationRange range : variable.locations()) {
            if (!first.equals(range.storage())) {
                return omitted("changing or partially unavailable storage requires " +
                    "a DWARF location list");
            }
        }
        if (first instanceof UnavailableStorage unavailable) {
            return new Omitted(unavailable.reason(), unavailable.diagnostic());
        }
        long expectedBits = Math.multiplyExact(variable.byteSize(), 8L);
        if (first instanceof RegisterStorage register) {
            if (register.bitSize() != expectedBits) {
                return omitted("register slice does not exactly cover variable " +
                    variable.name());
            }
            var encoding = registers.apply(register.register());
            if (encoding == null) return unmapped(register.register());
            if (register.valueBitOffset() != 0) {
                return new Expression(List.of(new GenericOperation(DW_OP_REGX,
                    encoding.number(), 0),
                    new GenericOperation(DW_OP_BIT_PIECE, expectedBits,
                        register.valueBitOffset())));
            }
            return expression(new GenericOperation(DW_OP_REGX,
                encoding.number(), 0));
        }
        if (first instanceof RegisterRelativeStorage relative) {
            var encoding = registers.apply(relative.register());
            if (encoding == null) return unmapped(relative.register());
            return expression(new GenericOperation(DW_OP_BREGX,
                encoding.number(), relative.byteOffset()));
        }
        if (first instanceof MemoryStorage memory) {
            return expression(new AddressOperation(memory.address()));
        }
        if (first instanceof IndirectMemoryStorage indirect) {
            Operation address;
            if (indirect.pointerLocation() instanceof RegisterRelativeStorage relative) {
                var encoding = registers.apply(relative.register());
                if (encoding == null) return unmapped(relative.register());
                address = new GenericOperation(DW_OP_BREGX, encoding.number(), relative.byteOffset());
            }
            else {
                address = new AddressOperation(((MemoryStorage) indirect.pointerLocation()).address());
            }
            return new Expression(List.of(address, new GenericOperation(DW_OP_DEREF, 0, 0)));
        }
        if (first instanceof StackStorage) {
            return omitted("Ghidra stack coordinates require a proven frame-base " +
                "translation before DWARF emission");
        }
        if (first instanceof CompositeStorage composite) {
            List<Operation> operations = new ArrayList<>();
            for (var piece : composite.pieces()) {
                if (piece.storage() instanceof RegisterStorage register &&
                        register.bitSize() == piece.bitSize()) {
                    var encoding = registers.apply(register.register());
                    if (encoding == null) return unmapped(register.register());
                    operations.add(new GenericOperation(DW_OP_REGX,
                        encoding.number(), 0));
                    if (register.valueBitOffset() == 0 && piece.bitSize() % Byte.SIZE == 0 &&
                            piece.bitSize() <= encoding.lowBytePieceBits()) {
                        operations.add(new GenericOperation(DW_OP_PIECE, piece.bitSize() / Byte.SIZE, 0));
                    }
                    else {
                        operations.add(new GenericOperation(DW_OP_BIT_PIECE,
                            piece.bitSize(), register.valueBitOffset()));
                    }
                }
                else if (piece.storage() instanceof RegisterRelativeStorage relative &&
                        piece.bitSize() % Byte.SIZE == 0) {
                    var encoding = registers.apply(relative.register());
                    if (encoding == null) return unmapped(relative.register());
                    operations.add(new GenericOperation(DW_OP_BREGX,
                        encoding.number(), relative.byteOffset()));
                    operations.add(new GenericOperation(DW_OP_PIECE, piece.bitSize() / Byte.SIZE, 0));
                }
                else {
                    return omitted("composite piece lacks an exact register slice or resolved byte-aligned memory location");
                }
            }
            return new Expression(operations);
        }
        return omitted("unsupported variable storage " + first.getClass().getName());
    }

    private static Expression expression(Operation operation) {
        return new Expression(List.of(operation));
    }

    private static Omitted unmapped(RegisterIdentity register) {
        return new Omitted(OmissionReason.UNMAPPED_REGISTER,
            "target " + register.target() + " has no audited DWARF mapping for Ghidra register " + register.ghidraName());
    }

    private static Omitted omitted(String diagnostic) {
        return new Omitted(OmissionReason.UNSUPPORTED_STORAGE, diagnostic);
    }
}
