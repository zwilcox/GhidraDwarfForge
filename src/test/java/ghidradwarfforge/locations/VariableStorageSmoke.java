package ghidradwarfforge.locations;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ghidradwarfforge.dwarf.DwarfLocationExpression;
import ghidradwarfforge.dwarf.DwarfLocationExpression.AddressOperation;
import ghidradwarfforge.dwarf.DwarfLocationExpression.Expression;
import ghidradwarfforge.dwarf.DwarfLocationExpression.GenericOperation;
import ghidradwarfforge.dwarf.DwarfLocationExpression.Omitted;
import ghidradwarfforge.dwarf.DwarfRegisterTable;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.Confidence;
import ghidradwarfforge.locations.VariableStorageModel.Evidence;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.MemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.IndirectMemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;

/** Native-free storage, live-range, and target-register mapping checks. */
public final class VariableStorageSmoke {
    private VariableStorageSmoke() {
    }

    public static void main(String[] args) {
        VariableLocationContractSmoke.check();
        RegisterMapContractSmoke.check();
        TargetRegisterMap i386 = ElfRegisterProfile.forTarget("x86");
        var i386Expected = new java.util.LinkedHashMap<>(java.util.Map.of("EAX", 0, "ECX", 1, "EDX", 2, "EBX", 3,
            "ESP", 4, "EBP", 5, "ESI", 6, "EDI", 7, "EIP", 8, "eflags", 9));
        for (int index = 0; index < 8; index++) {
            i386Expected.put("XMM" + index, 21 + index);
            assertRegister(i386.register("XMM" + index, 0, 128), 21 + index);
        }
        if (!DwarfRegisterTable.numbersFor(i386).equals(i386Expected) || i386.register("ST0", 0, 80).available() ||
                i386.register("XMM8", 0, 128).available() || i386.register("YMM0", 0, 256).available()) {
            throw new AssertionError("i386 selected register boundary changed");
        }
        TargetRegisterMap x86 = ElfRegisterProfile.forTarget("x86_64");
        TargetRegisterMap arm = ElfRegisterProfile.forTarget("aarch64");
        TargetRegisterMap arm32 = ElfRegisterProfile.forTarget("arm");
        TargetRegisterMap mipsBe = ElfRegisterProfile.forTarget("mips");
        TargetRegisterMap mipsLe = ElfRegisterProfile.forTarget("mipsel");
        if (DwarfRegisterTable.numbersFor(x86).size() != 59 || DwarfRegisterTable.numbersFor(arm).size() != 64 ||
                DwarfRegisterTable.numbersFor(arm32).size() != 48 ||
                DwarfRegisterTable.numbersFor(mipsBe).size() != 64 ||
                !DwarfRegisterTable.numbersFor(mipsBe).equals(DwarfRegisterTable.numbersFor(mipsLe))) {
            throw new AssertionError("target mapping table is incomplete");
        }
        assertRegister(x86.register("RAX", 0, 64), 0);
        assertRegister(x86.register("RDI", 0, 64), 5);
        assertRegister(x86.register("RSP", 0, 64), 7);
        assertRegister(x86.register("XMM15", 0, 128), 32);
        assertRegister(arm.register("x30", 0, 64), 30);
        assertRegister(arm.register("sp", 0, 64), 31);
        assertRegister(arm.register("q31", 0, 128), 95);
        assertRegister(arm32.register("r0", 0, 32), 0);
        assertRegister(arm32.register("sp", 0, 32), 13);
        assertRegister(arm32.register("d31", 0, 64), 287);
        assertRegister(mipsBe.register("a0", 0, 32), 4);
        assertRegister(mipsBe.register("sp", 0, 32), 29);
        assertRegister(mipsLe.register("f31", 0, 32), 63);
        for (String name : java.util.List.of("mips64", "mips64el")) {
            var map = ElfRegisterProfile.forTarget(name);
            assertRegister(map.register("a0", 0, 64), 4);
            assertRegister(map.register("sp", 0, 64), 29);
            assertRegister(map.register("f31", 0, 64), 63);
            if (!DwarfRegisterTable.numbersFor(map).equals(DwarfRegisterTable.numbersFor(mipsBe)) || !map.registerPairs().isEmpty()) {
                throw new AssertionError("MIPS64 physical numbering or unexpected FP32 pair policy");
            }
        }

        Storage unknown = x86.register("NOT_A_GHIDRA_REGISTER", 0, 64);
        if (!(unknown instanceof UnavailableStorage unavailable) ||
                unavailable.reason() != OmissionReason.UNMAPPED_REGISTER ||
                unknown.available()) {
            throw new AssertionError("unknown register became an available location");
        }

        Evidence analyst = new Evidence(Confidence.USER_DEFINED, "fixture analyst");
        Evidence analysis = new Evidence(Confidence.ANALYSIS, "fixture analysis");
        VariableLocation changing = new VariableLocation("function_b", 0x2000,
            "changing", VariableKind.LOCAL, 8, List.of(
                new LocationRange(0x2020, 0x2030, x86.register("RAX", 0, 64),
                    analysis),
                new LocationRange(0x2000, 0x2020, new StackStorage(-32), analyst)));
        if (!changing.changesLocation() || !changing.hasDefensibleLocation() ||
                changing.locations().get(0).start() != 0x2000) {
            throw new AssertionError("changing location was not retained deterministically");
        }

        Storage baseRelative = x86.registerRelative("RSP", 24);
        if (!(baseRelative instanceof RegisterRelativeStorage relative) ||
                DwarfRegisterTable.lookup(relative.register()).number() != 7 || relative.byteOffset() != 24) {
            throw new AssertionError("register-relative storage failed");
        }
        CompositeStorage composite = new CompositeStorage(List.of(
            new Piece(x86.register("RAX", 0, 32), 32),
            new Piece(x86.register("RDX", 0, 32), 32)));
        VariableLocation pieces = new VariableLocation("function_a", 0x1000,
            "pieces", VariableKind.PARAMETER, 8,
            List.of(new LocationRange(0x1000, 0x1010, composite, analyst)));
        VariableLocation relativeVariable = new VariableLocation("function_a", 0x1000,
            "relative", VariableKind.LOCAL, 8,
            List.of(new LocationRange(0x1000, 0x1010, baseRelative, analysis)));
        VariableLocation memory = new VariableLocation("function_a", 0x1000,
            "memory", VariableKind.LOCAL, 4, List.of(new LocationRange(0x1000,
                0x1010, new MemoryStorage(0x5000), analyst)));
        VariableLocation omitted = new VariableLocation("function_c", 0x3000,
            "optimized", VariableKind.LOCAL, 4, List.of(new LocationRange(0x3000,
                0x3010, new UnavailableStorage(OmissionReason.OPTIMIZED_AWAY,
                    "fixture optimized away"), analysis)));
        if (omitted.hasDefensibleLocation()) {
            throw new AssertionError("unavailable location was treated as defensible");
        }

        assertGenericExpression(new VariableLocation("function_a", 0x1000,
            "register", VariableKind.PARAMETER, 8, List.of(new LocationRange(0x1000,
                0x1010, x86.register("RDI", 0, 64), analyst))),
            DwarfLocationExpression.DW_OP_REGX, 5, 0);
        assertGenericExpression(relativeVariable, DwarfLocationExpression.DW_OP_BREGX,
            7, 24);
        if (!(DwarfLocationExpression.planStable(memory) instanceof Expression memoryExpr) ||
                !(memoryExpr.operations().get(0) instanceof AddressOperation addressOp) ||
                addressOp.address() != 0x5000) {
            throw new AssertionError("absolute-memory expression planning failed");
        }
        assertOmitted(changing, "location list");
        assertOmitted(omitted, "fixture optimized away");
        assertOmitted(new VariableLocation("function_a", 0x1000, "stack",
            VariableKind.LOCAL, 8, List.of(new LocationRange(0x1000, 0x1010,
                new StackStorage(-16), analyst))), "frame-base");
        if (!(DwarfLocationExpression.planStable(pieces) instanceof Expression pieceExpr) ||
                pieceExpr.operations().size() != 4 ||
                !(pieceExpr.operations().get(0) instanceof GenericOperation firstRegister) ||
                firstRegister.opcode() != DwarfLocationExpression.DW_OP_REGX ||
                firstRegister.operand1() != 0 ||
                !(pieceExpr.operations().get(1) instanceof GenericOperation firstPiece) ||
                firstPiece.opcode() != DwarfLocationExpression.DW_OP_PIECE ||
                firstPiece.operand1() != 4 || firstPiece.operand2() != 0 ||
                !(pieceExpr.operations().get(2) instanceof GenericOperation secondRegister) ||
                secondRegister.operand1() != 1 ||
                !(pieceExpr.operations().get(3) instanceof GenericOperation secondPiece) ||
                secondPiece.opcode() != DwarfLocationExpression.DW_OP_PIECE ||
                secondPiece.operand1() != 4 || secondPiece.operand2() != 0) {
            throw new AssertionError("composite register expression planning failed");
        }
        // Byte pieces are an explicit target/register contract. Nonzero bit
        // offsets, unaligned pieces, wider registers and unknown maps retain
        // bit pieces even if their physical storage happens to look similar.
        for (Storage candidate : List.of(x86.register("RAX", 8, 32),
                x86.register("RAX", 0, 31), x86.register("XMM0", 0, 32),
                arm.register("q0", 0, 32), arm32.register("r0", 0, 32),
                mipsBe.register("a0", 0, 32), new RegisterStorage(
                    new VariableStorageModel.RegisterIdentity("x86_64", "RIP"), 0, 32))) {
            RegisterStorage register = (RegisterStorage) candidate;
            int missing = 64 - register.bitSize();
            var location = new VariableLocation("function_a", 0x1000, "explicit-bits",
                VariableKind.LOCAL, 8, List.of(new LocationRange(0x1000, 0x1010,
                    new CompositeStorage(List.of(new Piece(register, register.bitSize()),
                        new Piece(x86.register("RDX", 0, missing), missing))), analyst)));
            var expression = (Expression) DwarfLocationExpression.planStable(location);
            if (!expression.operations().get(1).equals(new GenericOperation(
                    DwarfLocationExpression.DW_OP_BIT_PIECE, register.bitSize(), register.valueBitOffset()))) {
                throw new AssertionError("unvalidated byte-piece placement was inferred");
            }
        }
        var slice = DwarfLocationExpression.planStable(new VariableLocation("function_a",
            0x1000, "register-slice",
            VariableKind.LOCAL, 4, List.of(new LocationRange(0x1000, 0x1010,
                x86.register("RAX", 8, 32), analyst))));
        if (!(slice instanceof Expression sliceExpression) ||
                !sliceExpression.operations().equals(List.of(
                    new GenericOperation(DwarfLocationExpression.DW_OP_REGX, 0, 0),
                    new GenericOperation(DwarfLocationExpression.DW_OP_BIT_PIECE, 32, 8)))) {
            throw new AssertionError("mapped register slice lost its relative bit offset");
        }

        var mixed = new CompositeStorage(List.of(new Piece(arm32.register("r3", 0, 32), 32),
            new Piece(arm32.registerRelative("sp", 8), 32)));
        var mixedVariable = new VariableLocation("mixed", 0x1000, "pair", VariableKind.PARAMETER, 8,
            List.of(new LocationRange(0x1000, 0x1004, mixed, analyst)));
        if (!(DwarfLocationExpression.planStable(mixedVariable) instanceof Expression mixedExpression) ||
                !mixedExpression.operations().equals(List.of(
                    new GenericOperation(DwarfLocationExpression.DW_OP_REGX, 3, 0),
                    new GenericOperation(DwarfLocationExpression.DW_OP_BIT_PIECE, 32, 0),
                    new GenericOperation(DwarfLocationExpression.DW_OP_BREGX, 13, 8),
                    new GenericOperation(DwarfLocationExpression.DW_OP_PIECE, 4, 0)))) {
            throw new AssertionError("resolved mixed register/memory expression lost size, order or offset");
        }
        assertOmitted(new VariableLocation("mixed", 0x1000, "unresolved", VariableKind.PARAMETER, 8,
            List.of(new LocationRange(0x1000, 0x1004, new CompositeStorage(List.of(
                new Piece(arm32.register("r3", 0, 32), 32), new Piece(new StackStorage(0), 32))), analyst))),
            "resolved byte-aligned");
        assertOmitted(new VariableLocation("mixed", 0x1000, "partial", VariableKind.PARAMETER, 8,
            List.of(new LocationRange(0x1000, 0x1004, new CompositeStorage(List.of(
                new Piece(arm32.register("r3", 0, 31), 31),
                new Piece(arm32.registerRelative("sp", 8), 33))), analyst))), "resolved byte-aligned");

        var indirect = new VariableLocation("indirect", 0x1000, "aggregate", VariableKind.PARAMETER, 24,
            List.of(new LocationRange(0x1000, 0x1010,
                new IndirectMemoryStorage(arm.registerRelative("sp", 16)), analyst)));
        if (!(DwarfLocationExpression.planStable(indirect) instanceof Expression pointerExpression) ||
                !pointerExpression.operations().equals(List.of(
                    new GenericOperation(DwarfLocationExpression.DW_OP_BREGX, 31, 16),
                    new GenericOperation(DwarfLocationExpression.DW_OP_DEREF, 0, 0)))) {
            throw new AssertionError("indirect aggregate must dereference the carrier, not describe its bytes");
        }
        expectFailure(() -> new IndirectMemoryStorage(new StackStorage(16)));
        expectFailure(() -> new IndirectMemoryStorage(arm.register("x0", 0, 64)));

        List<VariableLocation> input = new ArrayList<>(List.of(changing, omitted,
            pieces, relativeVariable, memory));
        VariableStorageModel first = new VariableStorageModel(input);
        Collections.reverse(input);
        VariableStorageModel second = new VariableStorageModel(input);
        if (!first.equals(second) || !first.variables().get(0).name().equals("pieces")) {
            throw new AssertionError("variable ordering is not deterministic");
        }

        expectFailure(() -> new VariableLocation("bad", 0x4000, "overlap",
            VariableKind.LOCAL, 8, List.of(
                new LocationRange(0x4000, 0x4010, new StackStorage(-8), analysis),
                new LocationRange(0x400f, 0x4020, new StackStorage(-16), analysis))));
        expectFailure(() -> new VariableLocation("bad", 0x4000, "partial-pieces",
            VariableKind.LOCAL, 8, List.of(new LocationRange(0x4000, 0x4010,
                new CompositeStorage(List.of(
                    new Piece(x86.register("RAX", 0, 32), 32))), analysis))));
        expectFailure(() -> new CompositeStorage(List.of(new Piece(unknown, 64))));
        expectFailure(() -> ElfRegisterProfile.forTarget("unsupported"));
        System.out.println("variable-storage-smoke=PASS");
    }

    private static void assertRegister(Storage storage, int expectedNumber) {
        if (!(storage instanceof RegisterStorage register) ||
                DwarfRegisterTable.lookup(register.register()).number() != expectedNumber) {
            throw new AssertionError("unexpected register mapping " + storage);
        }
    }

    private static void assertGenericExpression(VariableLocation variable, int opcode,
            long operand1, long operand2) {
        if (!(DwarfLocationExpression.planStable(variable) instanceof Expression expression) ||
                expression.operations().size() != 1 ||
                !(expression.operations().get(0) instanceof GenericOperation operation) ||
                operation.opcode() != opcode || operation.operand1() != operand1 ||
                operation.operand2() != operand2) {
            throw new AssertionError("unexpected expression plan for " + variable.name());
        }
    }

    private static void assertOmitted(VariableLocation variable,
            String expectedDiagnostic) {
        if (!(DwarfLocationExpression.planStable(variable) instanceof Omitted omitted) ||
                !omitted.diagnostic().contains(expectedDiagnostic)) {
            throw new AssertionError("location was not honestly omitted for " +
                variable.name());
        }
    }

    private static void expectFailure(Runnable action) {
        try {
            action.run();
            throw new AssertionError("invalid storage model was accepted");
        }
        catch (IllegalArgumentException expected) {
            // Expected validation path.
        }
    }
}
