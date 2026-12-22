package ghidradwarfforge;

import java.io.File;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.locations.SuspendedCallerLocations;
import ghidradwarfforge.locations.VariableStorageModel.Confidence;
import ghidradwarfforge.locations.VariableStorageModel.Evidence;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;

/** Actual decoded calls and adversarial effects; ABI declarations alone never suffice. */
public final class DirectLeafCallSmoke {
    private static int checks;

    private DirectLeafCallSmoke() {
    }

    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        for (String target : List.of("x86_64", "aarch64")) {
            try (Fixture fixture = fixture(target)) {
                controls(fixture);
            }
            stackAcrossCalls(target);
            System.out.println("direct-leaf-call-target=PASS " + target);
        }
        checks += DirectLeafCallGraphSmoke.run();
        System.out.println("direct-leaf-call-smoke=PASS checks=" + checks);
    }

    private static void controls(Fixture f) throws Exception {
        var caller = instructions(f.program(), f.caller());
        var leaf = instructions(f.program(), f.callee());
        Instruction call = caller.stream().filter(i -> i.getFlowType().isCall()).findFirst().orElseThrow();
        directCallContracts(f, call);
        repeatedPreservation(f, leaf.get(0));
        var evidence = DirectLeafCalls.inspect(f.program(), caller, TaskMonitor.DUMMY);
        require(evidence != null && evidence.size() == 1, "real direct call rejected");
        var saved = f.program().getRegister(f.target().equals("x86_64") ? "RBX" : "x19");
        require(evidence.get(call.getAddress()).preserves(saved, TaskMonitor.DUMMY), "leaf lost saved register");
        expect(f, f.program(), f.backupEnd());
        callReturns(f, call, saved);

        // Every effect is derived from decoded instructions and physical aliases,
        // including writes contrary to the selected convention's unaffected list.
        Varnode backup = new Varnode(saved.getAddress(), saved.getMinimumByteSize());
        var constant = new Varnode(f.program().getAddressFactory().getConstantSpace().getAddress(99),
            backup.getSize());
        PcodeOp write = new PcodeOp(leaf.get(0).getAddress(), 0, PcodeOp.COPY,
            new Varnode[] { constant }, backup);
        Instruction overwritten = decorate(leaf.get(0), Map.of("getPcode", new PcodeOp[] { write }));
        expect(f, replace(f.program(), overwritten), call.getFallThrough().getOffset());
        var savedIdentity = new RegisterIdentity(f.target(), saved.getName());
        require(GhidraCallReturns.calls(replace(f.program(), overwritten), f.caller(), Set.of(savedIdentity), 0, 64,
            TaskMonitor.DUMMY).equals(List.of(new SuspendedCallerLocations.Call(lastByte(call), Set.of(savedIdentity)))),
            "a leaf that overwrites the saved register kept it for a suspended caller");
        Instruction resultOnly = decorate(leaf.get(0), Map.of("getResultObjects", new Object[] { saved }));
        expect(f, replace(f.program(), resultOnly), call.getFallThrough().getOffset());
        var partial = new Varnode(backup.getAddress().add(1), 1);
        PcodeOp partialWrite = new PcodeOp(leaf.get(0).getAddress(), 0, PcodeOp.COPY,
            new Varnode[] { new Varnode(constant.getAddress(), 1) }, partial);
        expect(f, replace(f.program(), decorate(leaf.get(0),
            Map.of("getPcode", new PcodeOp[] { partialWrite }))), call.getFallThrough().getOffset());

        // The call instruction itself can write an ABI-unaffected register.
        var callWrites = new ArrayList<>(List.of(call.getPcode()));
        callWrites.add(0, write);
        expect(f, replace(f.program(), decorate(call,
            Map.of("getPcode", callWrites.toArray(PcodeOp[]::new)))), call.getFallThrough().getOffset());
        var undeclared = new DirectLeafCalls.Leaf(leaf, List.of());
        require(!undeclared.preserves(saved, TaskMonitor.DUMMY), "missing ABI contract accepted");
        var shortDeclaration = new DirectLeafCalls.Leaf(leaf,
            List.of(new Varnode(saved.getAddress(), saved.getMinimumByteSize() / 2)));
        require(!shortDeclaration.preserves(saved, TaskMonitor.DUMMY), "partial ABI declaration covered full base");

        for (Instruction subject : List.of(call, leaf.get(0))) {
            for (var change : List.of(Map.<String, Object>of("isLengthOverridden", true),
                    Map.<String, Object>of("isFallThroughOverridden", true),
                    Map.<String, Object>of("getFlowOverride", FlowOverride.CALL),
                    Map.<String, Object>of("isInDelaySlot", true),
                    Map.<String, Object>of("getDelaySlotDepth", 1),
                    Map.<String, Object>of("getParsedLength", subject.getLength() + 1))) {
                rejected(f, replace(f.program(), decorate(subject, change)));
            }
        }
        for (int opcode : new int[] { PcodeOp.CALLIND, PcodeOp.CALLOTHER,
                PcodeOp.UNIMPLEMENTED, PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND }) {
            PcodeOp opaque = new PcodeOp(leaf.get(0).getAddress(), 0, opcode,
                new Varnode[] { constant }, null);
            rejected(f, replace(f.program(), decorate(leaf.get(0),
                Map.of("getPcode", new PcodeOp[] { opaque }))));
        }
        PcodeOp recurse = new PcodeOp(leaf.get(0).getAddress(), 0, PcodeOp.CALL,
            new Varnode[] { new Varnode(f.caller().getEntryPoint(), 8) }, null);
        rejected(f, replace(f.program(), decorate(leaf.get(0),
            Map.of("getPcode", new PcodeOp[] { recurse }))));
        rejected(f, replace(f.program(), decorate(call, Map.of("getFlows", new Address[0]))));
        rejected(f, replace(f.program(), decorate(call,
            Map.of("getFlows", new Address[] { f.callee().getEntryPoint().add(1) }))));
        rejected(f, replace(f.program(), decorate(call,
            Map.of("getFlowType", RefType.COMPUTED_CALL))));
        rejected(f, replace(f.program(), decorate(call,
            Map.of("getFlowType", RefType.CONDITIONAL_CALL))));
        var callOps = new ArrayList<>(List.of(call.getPcode()));
        PcodeOp direct = callOps.stream().filter(op -> op.getOpcode() == PcodeOp.CALL).findFirst().orElseThrow();
        callOps.add(direct);
        rejected(f, replace(f.program(), decorate(call,
            Map.of("getPcode", callOps.toArray(PcodeOp[]::new)))));
        rejected(f, replace(f.program(), decorate(leaf.get(leaf.size() - 1),
            Map.of("getPcode", new PcodeOp[0]))));
        PcodeOp registerStore = new PcodeOp(leaf.get(0).getAddress(), 0, PcodeOp.STORE,
            new Varnode[] {
                new Varnode(constant.getAddress().getAddressSpace().getAddress(
                    Integer.toUnsignedLong(backup.getAddress().getAddressSpace().getSpaceID())), 4),
                constant, backup }, null);
        rejected(f, replace(f.program(), decorate(leaf.get(0),
            Map.of("getPcode", new PcodeOp[] { registerStore }))));

        int transaction = f.program().startTransaction("unsupported callee metadata");
        try {
            f.callee().setCallingConvention("unknown");
            rejected(f, f.program());
            f.callee().setCallingConvention(f.program().getCompilerSpec().getDefaultCallingConvention().getName());
            f.callee().setCallFixup("unproven-fixture-fixup");
            rejected(f, f.program());
            f.callee().setCallFixup(null);
            f.callee().setNoReturn(true);
            rejected(f, f.program());
        }
        finally {
            f.program().endTransaction(transaction, false);
        }
        TaskMonitorAdapter cancelled = new TaskMonitorAdapter();
        cancelled.setCancelEnabled(true);
        cancelled.cancel();
        try {
            DirectLeafCalls.inspect(f.program(), caller, cancelled);
            throw new AssertionError("cancelled call inspection completed");
        }
        catch (CancelledException expected) {
            checks++;
        }
    }

    /** A suspended caller is looked up at the call's last byte, after the callee ran. */
    private static void callReturns(Fixture f, Instruction call, Register saved) throws Exception {
        boolean x86 = f.target().equals("x86_64");
        // The leaf writes the first register; its convention does not declare the second kept.
        var argument = new RegisterIdentity(f.target(), x86 ? "EAX" : "w0");
        var undeclared = new RegisterIdentity(f.target(), x86 ? "ECX" : "w1");
        var kept = new RegisterIdentity(f.target(), saved.getName());
        var pointer = new RegisterIdentity(f.target(), f.program().getCompilerSpec().getStackPointer().getName());
        var missing = new RegisterIdentity(f.target(), "fixture_missing_register");
        long last = lastByte(call);
        var calls = GhidraCallReturns.calls(f.program(), f.caller(),
            new LinkedHashSet<>(List.of(argument, undeclared, kept, pointer, missing)), 0, 64, TaskMonitor.DUMMY);
        require(calls.equals(List.of(new SuspendedCallerLocations.Call(last, Set.of(argument, undeclared, missing)))),
            "wrong last byte or changed registers for a suspended caller: " + calls);
        require(GhidraCallReturns.calls(f.program(), f.caller(), Set.of(argument), 0x1000, 64, TaskMonitor.DUMMY)
            .equals(List.of(new SuspendedCallerLocations.Call(last - 0x1000, Set.of(argument)))),
            "last byte not moved to the file's address");
        require(GhidraCallReturns.calls(f.program(), f.caller(), Set.of(kept, pointer), 0, 64, TaskMonitor.DUMMY)
            .isEmpty(), "a kept register or the stack pointer was reported as changed");
        require(GhidraCallReturns.calls(f.program(), f.callee(), Set.of(argument), 0, 64, TaskMonitor.DUMMY)
            .isEmpty(), "a function without calls reported one");
        // A delay slot runs before the callee, so the return address follows it.
        var delayed = decorate(call, Map.of("getDefaultFallThroughOffset", call.getLength() + 4));
        require(GhidraCallReturns.calls(replace(f.program(), delayed), f.caller(), Set.of(argument), 0, 64,
            TaskMonitor.DUMMY).equals(List.of(new SuspendedCallerLocations.Call(last + 4, Set.of(argument)))),
            "a call's delay slot was not counted before the return address");

        var keptOnly = List.of(variable("kept", new RegisterStorage(kept, 0, 32)));
        require(GhidraCallReturns.limit(f.program(), f.caller(), keptOnly, 0, 64, TaskMonitor.DUMMY) == keptOnly,
            "variables in kept registers were rebuilt");
        var stackOnly = List.of(variable("slot", new StackStorage(-8)));
        require(GhidraCallReturns.limit(f.program(), f.caller(), stackOnly, 0, 64, TaskMonitor.DUMMY) == stackOnly,
            "variables without registers were rebuilt");
        var mixed = List.of(variable("kept", new RegisterStorage(kept, 0, 32)),
            variable("value", new RegisterStorage(argument, 0, 32)));
        var limited = GhidraCallReturns.limit(f.program(), f.caller(), mixed, 0, 64, TaskMonitor.DUMMY);
        var value = limited.get(1);
        require(limited.size() == 2 && limited.get(0) == mixed.get(0) &&
            value.functionName().equals("caller") && value.functionAddress() == 0x1000 &&
            value.name().equals("value") && value.kind() == VariableKind.PARAMETER && value.byteSize() == 4 &&
            value.locations().size() == 3 && value.locations().get(0).end() == last &&
            value.locations().get(1).start() == last && value.locations().get(1).end() == last + 1 &&
            value.locations().get(1).storage() instanceof UnavailableStorage gone &&
            gone.reason() == OmissionReason.CALL_CLOBBERED &&
            value.locations().get(2).equals(new LocationRange(last + 1, 0x1100,
                new RegisterStorage(argument, 0, 32), mixed.get(1).locations().get(0).evidence())),
            "a changed register was not limited at the call: " + limited);
        TaskMonitorAdapter cancelled = new TaskMonitorAdapter(true);
        cancelled.cancel();
        try {
            GhidraCallReturns.limit(f.program(), f.caller(), mixed, 0, 64, cancelled);
            throw new AssertionError("cancelled call limits completed");
        }
        catch (CancelledException expected) {
            checks++;
        }
    }

    /**
     * The caller spills its argument, calls a leaf, then reloads it. StackValueFlow gives the
     * call's last byte, where a suspended caller is looked up, only a carrier that holds the
     * value both before and after the call.
     */
    private static void stackAcrossCalls(String target) throws Exception {
        boolean x86 = target.equals("x86_64");
        var language = DefaultLanguageService.getLanguageService().getLanguage(
            new LanguageID(x86 ? "x86:LE:64:default" : "AARCH64:LE:64:v8A"));
        var map = ElfRegisterProfile.forTarget(target);
        String caller = x86 ? "4883ec1848897c2408e8f2000000488b4424084883c418c3"
            : "ff8300d1e00700f93e000094e00740f9ff830091c0035fd6";
        long call = x86 ? 0x2009 : 0x2008;
        long last = x86 ? 0x200d : 0x200b;
        for (String leaf : List.of("register", "slot", "kept")) {
            // The leaf overwrites the argument register, also writes the caller's slot, or does neither.
            String code = switch (leaf) {
                case "register" -> x86 ? "31ffc3" : "e0031faac0035fd6";
                case "slot" -> x86 ? "31ff48c744241000000000c3" : "e0031faaff0700f9c0035fd6";
                default -> x86 ? "c3" : "c0035fd6";
            };
            Object owner = new Object();
            ProgramDB program = new ProgramDB("stack-across-calls", language, language.getDefaultCompilerSpec(), owner);
            try {
                int transaction = program.startTransaction("stack across calls");
                try {
                    Function function = function(program, "caller", 0x2000, caller);
                    function(program, "leaf", 0x2100, code);
                    Register argument = program.getRegister(x86 ? "RDI" : "x0");
                    function.replaceParameters(Function.FunctionUpdateType.CUSTOM_STORAGE, true,
                        SourceType.USER_DEFINED, new ParameterImpl("value", LongLongDataType.dataType, argument,
                            program, SourceType.USER_DEFINED));
                    var intervals = StackValueFlow.prove(program, function, function.getParameter(0), map,
                        TaskMonitor.DUMMY);
                    String context = target + "/" + leaf + " " + intervals;
                    require(storageAt(intervals, call) instanceof RegisterStorage held &&
                        held.register().ghidraName().equalsIgnoreCase(argument.getName()) &&
                        storageAt(intervals, last - 1) instanceof RegisterStorage,
                        "the call lost the argument register before its last byte " + context);
                    // The Windows x64 convention Ghidra selects here keeps RDI across a leaf that leaves it alone.
                    boolean register = x86 && leaf.equals("kept");
                    boolean slot = !register && !leaf.equals("slot");
                    for (long address : new long[] { last, last + 1 }) {
                        Storage storage = storageAt(intervals, address);
                        require(register ? storage instanceof RegisterStorage :
                            slot ? storage instanceof RegisterRelativeStorage relative && relative.byteOffset() == 8 :
                            storage == null || !storage.available(),
                            "wrong location at 0x" + Long.toHexString(address) + " " + context);
                    }
                }
                finally {
                    program.endTransaction(transaction, true);
                }
            }
            finally {
                program.release(owner);
            }
        }
    }

    private static Storage storageAt(List<GhidraVariableStorage.StorageInterval> intervals, long address) {
        return intervals.stream().filter(interval -> Long.compareUnsigned(interval.start(), address) <= 0 &&
            Long.compareUnsigned(address, interval.end()) < 0).map(GhidraVariableStorage.StorageInterval::storage)
            .findFirst().orElse(null);
    }

    private static long lastByte(Instruction call) {
        return call.getAddress().getOffset() + call.getLength() - 1;
    }

    private static VariableLocation variable(String name, Storage storage) {
        return new VariableLocation("caller", 0x1000, name, VariableKind.PARAMETER, 4,
            List.of(new LocationRange(0x1000, 0x1100, storage, new Evidence(Confidence.ANALYSIS, "fixture"))));
    }

    private static void repeatedPreservation(Fixture f, Instruction first) throws Exception {
        boolean x86 = f.target().equals("x86_64");
        var base = f.program().getRegister(x86 ? "RBX" : "x19");
        var alias = f.program().getRegister(x86 ? "EBX" : "w19");
        int transaction = f.program().startTransaction("two direct calls to one target");
        try {
            Function twice = function(f.program(), "twice", 0x1200,
                x86 ? "e8fbfeffffe8f6feffffc3" : "c0ffff97bfffff97c0035fd6");
            var caller = instructions(f.program(), twice);
            List<Address> sites = caller.stream().filter(i -> i.getFlowType().isCall())
                .map(Instruction::getAddress).toList();
            require(sites.size() == 2, "missing decoded call sites");
            for (boolean written : List.of(false, true)) {
                int[] reads = {0};
                Instruction counted = (Instruction) Proxy.newProxyInstance(Instruction.class.getClassLoader(),
                    new Class<?>[] { Instruction.class }, (proxy, method, args) -> {
                        if (method.getName().equals("getResultObjects")) {
                            reads[0]++;
                            if (written) return new Object[] {alias};
                        }
                        return method.invoke(first, args);
                    });
                var summaries = DirectLeafCalls.inspect(replace(f.program(), counted), caller, TaskMonitor.DUMMY);
                require(summaries != null && summaries.size() == 2, "two direct call sites rejected");
                int before = reads[0];
                require(summaries.get(sites.get(0)).preserves(base, TaskMonitor.DUMMY) == !written,
                    "wrong preservation result for the complete register");
                require(reads[0] == before + 1, "first preservation query did not inspect the decoded body");
                require(summaries.get(sites.get(1)).preserves(alias, TaskMonitor.DUMMY) == !written,
                    "alias query at second call site disagreed");
                require(reads[0] == before + 1, "second call site re-read the same register effects");

                TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
                monitor.cancel();
                try {
                    summaries.get(sites.get(0)).preserves(alias, monitor);
                    throw new AssertionError("cancelled cached query completed");
                }
                catch (CancelledException expected) {
                    checks++;
                }
            }
        }
        finally {
            f.program().endTransaction(transaction, false);
        }
    }

    private static void directCallContracts(Fixture fixture, Instruction call) {
        long modification = fixture.program().getModificationNumber();
        require(DirectLeafCalls.directCall(call), "decoded ordinary call rejected by raw/listing agreement");
        var target = fixture.callee().getEntryPoint();
        var targetNode = new Varnode(target, fixture.program().getDefaultPointerSize());
        var temporary = new Varnode(fixture.program().getAddressFactory().getUniqueSpace().getAddress(0x100), 8);
        var constant = new Varnode(fixture.program().getAddressFactory().getConstantSpace().getAddress(1), 8);
        for (var change : List.of(
                java.util.Collections.<String, Object>singletonMap("getFlows", null),
                java.util.Collections.<String, Object>singletonMap("getDefaultFlows", null),
                java.util.Collections.<String, Object>singletonMap("getFallThrough", null),
                Map.<String, Object>of("getDefaultFlows", new Address[0]),
                Map.<String, Object>of("getDefaultFlows", new Address[] {target, target.add(1)}),
                Map.<String, Object>of("getFlows", new Address[] {target, target.add(1)}),
                Map.<String, Object>of("getDefaultFlows", new Address[] {target.add(1)}),
                Map.<String, Object>of("getFallThrough", call.getFallThrough().add(1)),
                Map.<String, Object>of("getFlowType", RefType.FALL_THROUGH),
                Map.<String, Object>of("getFlowType", RefType.CALL_TERMINATOR),
                Map.<String, Object>of("getLength", 0, "getParsedLength", 0),
                Map.<String, Object>of("getMaxAddress", call.getMaxAddress().add(1)),
                Map.<String, Object>of("getMaxAddress", temporary.getAddress()))) {
            require(!DirectLeafCalls.directCall(decorate(call, change)), "inconsistent call metadata admitted: " + change.keySet());
        }
        for (Varnode[] inputs : new Varnode[][] {{}, {null}, {targetNode, targetNode}, {new Varnode(target.add(1), 8)}}) {
            var operation = new PcodeOp(call.getAddress(), 0, PcodeOp.CALL, inputs, null);
            require(!DirectLeafCalls.directCall(decorate(call, Map.of("getPcode", new PcodeOp[] {operation}))),
                "malformed raw call operands admitted");
        }
        var withOutput = new PcodeOp(call.getAddress(), 0, PcodeOp.CALL, new Varnode[] {targetNode}, temporary);
        require(!DirectLeafCalls.directCall(decorate(call, Map.of("getPcode", new PcodeOp[] {withOutput}))),
            "raw call with unproved result admitted");
        var direct = new PcodeOp(call.getAddress(), 0, PcodeOp.CALL, new Varnode[] {targetNode}, null);
        var copy = new PcodeOp(call.getAddress(), 0, PcodeOp.COPY, new Varnode[] {constant}, temporary);
        require(DirectLeafCalls.directCall(decorate(call, Map.of("getPcode", new PcodeOp[] {copy, direct}))),
            "ordinary preparation before final direct transfer rejected");
        for (PcodeOp[] operations : new PcodeOp[][] {{}, {copy}, {direct, copy}}) {
            require(!DirectLeafCalls.directCall(decorate(call, Map.of("getPcode", operations))),
                "missing or nonterminal raw call admitted");
        }
        for (int opcode : new int[] {PcodeOp.CALLIND, PcodeOp.CALLOTHER, PcodeOp.UNIMPLEMENTED,
                PcodeOp.RETURN, PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND}) {
            var hidden = new PcodeOp(call.getAddress(), 0, opcode, new Varnode[] {targetNode}, null);
            require(!DirectLeafCalls.directCall(decorate(call, Map.of("getPcode", new PcodeOp[] {hidden, direct}))),
                "extra raw control transfer admitted: " + opcode);
        }
        var foreign = new PcodeOp(call.getAddress(), 0, PcodeOp.CALL, new Varnode[] {temporary}, null);
        require(!DirectLeafCalls.directCall(decorate(call, Map.of("getPcode", new PcodeOp[] {foreign},
            "getFlows", new Address[] {temporary.getAddress()}, "getDefaultFlows", new Address[] {temporary.getAddress()}))),
            "non-memory-space call target admitted");
        require(modification == fixture.program().getModificationNumber(), "call-shape observations changed program");
    }

    private static void expect(Fixture f, Program program, long backupEnd) throws Exception {
        var parameter = new ParameterImpl("value", IntegerDataType.dataType,
            program.getRegister(f.target().equals("x86_64") ? "EDI" : "w0"), program);
        var map = ElfRegisterProfile.forTarget(f.target());
        var rejected = GhidraVariableStorage.stableParameter(program, f.caller(), parameter, map, TaskMonitor.DUMMY);
        var intervals = GhidraVariableStorage.parameterPrefix(program, f.caller(), parameter,
            map, rejected, TaskMonitor.DUMMY);
        require(intervals.size() == 3 && intervals.get(0).start() == 0x1000 &&
            intervals.get(0).end() == f.handoff() && intervals.get(1).start() == f.handoff() &&
            intervals.get(1).end() == backupEnd && intervals.get(1).storage() instanceof RegisterStorage saved &&
            saved.bitSize() == 32 && saved.valueBitOffset() == 0 &&
            intervals.get(2).start() == backupEnd && !intervals.get(2).storage().available(),
            "wrong call backup intervals: " + intervals);
    }

    private static void rejected(Fixture f, Program program) throws Exception {
        require(DirectLeafCalls.inspect(program, instructions(program, f.caller()), TaskMonitor.DUMMY) == null,
            "unsupported call proof accepted");
        var parameter = new ParameterImpl("value", IntegerDataType.dataType,
            program.getRegister(f.target().equals("x86_64") ? "EDI" : "w0"), program);
        var map = ElfRegisterProfile.forTarget(f.target());
        var original = GhidraVariableStorage.stableParameter(program, f.caller(), parameter, map, TaskMonitor.DUMMY);
        require(GhidraVariableStorage.parameterPrefix(program, f.caller(), parameter, map,
            original, TaskMonitor.DUMMY).isEmpty(), "public extraction bypassed rejected call evidence");
    }

    private static Fixture fixture(String target) throws Exception {
        boolean x86 = target.equals("x86_64");
        var language = DefaultLanguageService.getLanguageService().getLanguage(
            new LanguageID(x86 ? "x86:LE:64:default" : "AARCH64:LE:64:v8A"));
        Object owner = new Object();
        ProgramDB program = new ProgramDB("direct-leaf-call", language, language.getDefaultCompilerSpec(), owner);
        boolean complete = false;
        try {
            int transaction = program.startTransaction("decoded direct call fixture");
            try {
                // Save/restore the backup and return address, change the incoming
                // argument, call a leaf that doubles it, then add the saved value.
                String caller = x86 ? "5389fb83c703e8f500000001d85bc3"
                    : "fd7bbea9fd030091f35301a9f303002a000c00113b0000946002000bf35341a9fd7bc2a8c0035fd6";
                Function first = function(program, "caller", 0x1000, caller);
                Function second = function(program, "callee", 0x1100,
                    x86 ? "8d043fc3" : "0000000bc0035fd6");
                complete = true;
                return new Fixture(target, program, first, second, owner,
                    x86 ? 0x1006 : 0x1014, x86 ? 0x100e : 0x1020);
            }
            finally {
                program.endTransaction(transaction, complete);
            }
        }
        finally {
            if (!complete) {
                program.release(owner);
            }
        }
    }

    private static Function function(ProgramDB program, String name, long offset, String hex) throws Exception {
        byte[] code = HexFormat.of().parseHex(hex);
        Address start = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        var body = new AddressSet(start, start.add(code.length - 1));
        var block = program.getMemory().createInitializedBlock(name, start, code.length,
            (byte) 0, TaskMonitor.DUMMY, false);
        block.setExecute(true);
        program.getMemory().setBytes(start, code);
        require(new DisassembleCommand(start, body, true).applyTo(program, TaskMonitor.DUMMY),
            "fixture did not decode");
        var function = program.getFunctionManager().createFunction(name, start, body, SourceType.USER_DEFINED);
        function.setCallingConvention(program.getCompilerSpec().getDefaultCallingConvention().getName());
        return function;
    }

    private record Fixture(String target, ProgramDB program, Function caller, Function callee,
            Object owner, long handoff, long backupEnd) implements AutoCloseable {
        public void close() { program.release(owner); }
    }

    private static List<Instruction> instructions(Program program, Function function) {
        var result = new ArrayList<Instruction>();
        program.getListing().getInstructions(function.getBody(), true).forEach(result::add);
        return List.copyOf(result);
    }

    private static Instruction decorate(Instruction original, Map<String, Object> changes) {
        return (Instruction) Proxy.newProxyInstance(Instruction.class.getClassLoader(),
            new Class<?>[] { Instruction.class }, (proxy, method, arguments) ->
                changes.containsKey(method.getName()) ? changes.get(method.getName()) : method.invoke(original, arguments));
    }

    private static Program replace(Program real, Instruction replacement) {
        Listing listing = (Listing) Proxy.newProxyInstance(Listing.class.getClassLoader(),
            new Class<?>[] { Listing.class }, (proxy, method, arguments) -> {
                if (!method.getName().equals("getInstructions")) {
                    return method.invoke(real.getListing(), arguments);
                }
                var original = (InstructionIterator) method.invoke(real.getListing(), arguments);
                return new InstructionIterator() {
                    public boolean hasNext() { return original.hasNext(); }
                    public Instruction next() {
                        Instruction instruction = original.next();
                        return instruction.getAddress().equals(replacement.getAddress()) ? replacement : instruction;
                    }
                    public Iterator<Instruction> iterator() { return this; }
                };
            });
        return (Program) Proxy.newProxyInstance(Program.class.getClassLoader(),
            new Class<?>[] { Program.class }, (proxy, method, arguments) ->
                method.getName().equals("getListing") ? listing : method.invoke(real, arguments));
    }

    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
