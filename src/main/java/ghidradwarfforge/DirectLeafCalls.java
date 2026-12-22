package ghidradwarfforge;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Register preservation through fully decoded direct-call graphs and selected ABI contracts. */
final class DirectLeafCalls {
    /** Shared by call sites with the same target during one inspection. */
    static final class Leaf {
        private final Graph graph;
        private final int node;
        private List<Instruction> instructions;
        private final List<Varnode> unaffected;
        private final Map<Register, Boolean> preservation = new HashMap<>();
        private CallMemoryEffects.Summary memory;

        /** A callee whose reachable instructions are listed directly. */
        Leaf(List<Instruction> instructions, List<Varnode> unaffected) {
            this.graph = null;
            this.node = -1;
            this.instructions = List.copyOf(instructions);
            this.unaffected = List.copyOf(unaffected);
        }

        private Leaf(Graph graph, int node, List<Varnode> unaffected) {
            this.graph = graph;
            this.node = node;
            this.unaffected = List.copyOf(unaffected);
        }

        /** Every instruction the callee can reach, breadth first from its entry. */
        List<Instruction> instructions() {
            if (instructions == null) instructions = graph.reachableInstructions(node);
            return instructions;
        }

        CallMemoryEffects.Summary memory() {
            return memory;
        }

        boolean preserves(Register register, TaskMonitor monitor) throws CancelledException {
            monitor.checkCancelled();
            Register base = register.getBaseRegister();
            Boolean known = preservation.get(base);
            if (known != null) return known;
            boolean preserved = checkPreservation(base, monitor);
            preservation.put(base, preserved);
            return preserved;
        }

        private boolean checkPreservation(Register base, TaskMonitor monitor) throws CancelledException {
            boolean declared = false;
            for (Varnode node : unaffected) {
                monitor.checkCancelled();
                if (node.isRegister() && node.getAddress().equals(base.getAddress()) &&
                        node.getSize() == base.getMinimumByteSize()) {
                    declared = true;
                    break;
                }
            }
            if (!declared) {
                return false;
            }
            if (graph != null) {
                return !graph.reachableWrites(graph.component[node], base, monitor);
            }
            return !writes(instructions, base, monitor);
        }
    }

    /**
     * One inspection's decoded call graph. Components of mutually recursive functions are
     * numbered callees first, so each component's facts are built from those it calls. A
     * function's facts are then those of every function it reaches, as before, without
     * walking that set again from each function.
     */
    private static final class Graph {
        final List<Address> entries;
        final List<List<Instruction>> bodies;
        final int[][] calls;
        final int[] component;
        final int[][] members;
        final int[][] componentCalls;
        final List<Set<Varnode>> reachableUnaffected = new ArrayList<>();
        final Map<Register, Boolean[]> componentWrites = new HashMap<>();

        Graph(Map<Address, Body> graph, TaskMonitor monitor) throws CancelledException {
            entries = List.copyOf(graph.keySet());
            Map<Address, Integer> index = new HashMap<>();
            for (Address entry : entries) index.put(entry, index.size());
            bodies = new ArrayList<>();
            calls = new int[entries.size()][];
            for (Address entry : entries) {
                monitor.checkCancelled();
                Body body = graph.get(entry);
                bodies.add(body.instructions());
                calls[bodies.size() - 1] = body.calls().stream().mapToInt(index::get).toArray();
            }
            component = new int[entries.size()];
            members = components(monitor);
            componentCalls = new int[members.length][];
            for (int c = 0; c < members.length; c++) {
                monitor.checkCancelled();
                Set<Integer> targets = new java.util.LinkedHashSet<>();
                for (int member : members[c]) {
                    for (int target : calls[member]) if (component[target] != c) targets.add(component[target]);
                }
                componentCalls[c] = targets.stream().mapToInt(Integer::intValue).toArray();
                // The callees' sets are complete: they have lower numbers.
                Set<Varnode> unaffected = null;
                for (int member : members[c]) {
                    Set<Varnode> declared = new HashSet<>(graph.get(entries.get(member)).unaffected());
                    if (unaffected == null) unaffected = declared;
                    else unaffected.retainAll(declared);
                }
                for (int target : componentCalls[c]) unaffected.retainAll(reachableUnaffected.get(target));
                reachableUnaffected.add(unaffected);
            }
        }

        /** Tarjan's components without recursive Java calls; each completes after those it calls. */
        private int[][] components(TaskMonitor monitor) throws CancelledException {
            int count = entries.size();
            int[] order = new int[count];
            int[] low = new int[count];
            boolean[] open = new boolean[count];
            java.util.Arrays.fill(order, -1);
            var path = new ArrayDeque<Integer>();
            List<int[]> result = new ArrayList<>();
            int visited = 0;
            for (int start = 0; start < count; start++) {
                if (order[start] >= 0) continue;
                var frames = new ArrayDeque<int[]>();
                order[start] = low[start] = visited++;
                path.push(start);
                open[start] = true;
                frames.push(new int[] { start, 0 });
                while (!frames.isEmpty()) {
                    monitor.checkCancelled();
                    int[] frame = frames.peek();
                    int node = frame[0];
                    if (frame[1] < calls[node].length) {
                        int target = calls[node][frame[1]++];
                        if (order[target] < 0) {
                            order[target] = low[target] = visited++;
                            path.push(target);
                            open[target] = true;
                            frames.push(new int[] { target, 0 });
                        }
                        else if (open[target]) {
                            low[node] = Math.min(low[node], order[target]);
                        }
                        continue;
                    }
                    frames.pop();
                    if (!frames.isEmpty()) {
                        int caller = frames.peek()[0];
                        low[caller] = Math.min(low[caller], low[node]);
                    }
                    if (low[node] == order[node]) {
                        List<Integer> nodes = new ArrayList<>();
                        int member;
                        do {
                            member = path.pop();
                            open[member] = false;
                            component[member] = result.size();
                            nodes.add(member);
                        } while (member != node);
                        result.add(nodes.stream().mapToInt(Integer::intValue).toArray());
                    }
                }
            }
            return result.toArray(int[][]::new);
        }

        List<Varnode> unaffected(Map<Address, Body> graph, int node) {
            Set<Varnode> reachable = reachableUnaffected.get(component[node]);
            return graph.get(entries.get(node)).unaffected().stream().filter(reachable::contains).toList();
        }

        /** Whether the component or anything it reaches writes the register. */
        boolean reachableWrites(int start, Register base, TaskMonitor monitor) throws CancelledException {
            Boolean[] known = componentWrites.computeIfAbsent(base, ignored -> new Boolean[members.length]);
            if (known[start] != null) return known[start];
            var frames = new ArrayDeque<int[]>();
            frames.push(new int[] { start, -1 });
            while (!frames.isEmpty()) {
                monitor.checkCancelled();
                int[] frame = frames.peek();
                int c = frame[0];
                if (frame[1] < 0) {
                    frame[1] = 0;
                    if (membersWrite(c, base, monitor)) {
                        known[c] = true;
                        frames.pop();
                        continue;
                    }
                }
                boolean descended = false;
                while (frame[1] < componentCalls[c].length) {
                    int target = componentCalls[c][frame[1]];
                    if (known[target] == null) {
                        frames.push(new int[] { target, -1 });
                        descended = true;
                        break;
                    }
                    if (known[target]) {
                        known[c] = true;
                        break;
                    }
                    frame[1]++;
                }
                if (descended) continue;
                if (known[c] == null) known[c] = false;
                frames.pop();
            }
            return known[start];
        }

        /** Each component is checked once per register: its result is kept in componentWrites. */
        private boolean membersWrite(int c, Register base, TaskMonitor monitor) throws CancelledException {
            for (int member : members[c]) {
                if (writes(bodies.get(member), base, monitor)) return true;
            }
            return false;
        }

        /** The order the earlier per-function walk produced; only diagnostics and tests read it. */
        List<Instruction> reachableInstructions(int start) {
            var visited = new HashSet<Integer>();
            var work = new ArrayDeque<Integer>();
            List<Instruction> result = new ArrayList<>();
            work.add(start);
            while (!work.isEmpty()) {
                int node = work.removeFirst();
                if (!visited.add(node)) continue;
                result.addAll(bodies.get(node));
                for (int target : calls[node]) work.add(target);
            }
            return List.copyOf(result);
        }
    }

    private record Body(List<Instruction> instructions, List<Varnode> unaffected, List<Address> calls) {}

    private static boolean writes(List<Instruction> instructions, Register base, TaskMonitor monitor)
            throws CancelledException {
        for (Instruction instruction : instructions) {
            monitor.checkCancelled();
            if (InstructionEffects.writesRegister(instruction, base)) {
                return true;
            }
        }
        return false;
    }

    private DirectLeafCalls() {
    }

    /** Null rejects the caller; an empty map means it contains no calls. */
    static Map<Address, Leaf> inspect(Program program, List<Instruction> caller,
            TaskMonitor monitor) throws CancelledException {
        return inspect(program, caller, null, monitor);
    }

    static Map<Address, Leaf> inspect(Program program, List<Instruction> caller, CallMemoryEffects.ImageStores imageStores,
            TaskMonitor monitor) throws CancelledException {
        Map<Address, Address> roots = new LinkedHashMap<>();
        for (Instruction instruction : caller) {
            monitor.checkCancelled();
            boolean rawCall = false;
            for (PcodeOp operation : instruction.getPcode()) {
                monitor.checkCancelled();
                if (InstructionEffects.unprovenStore(program, operation) ||
                        operation.getOpcode() == PcodeOp.CALLIND) return null;
                rawCall |= operation.getOpcode() == PcodeOp.CALL;
            }
            if (!rawCall && !instruction.getFlowType().isCall()) continue;
            if (!directCall(instruction)) return null;
            roots.put(instruction.getAddress(), instruction.getFlows()[0]);
        }
        // Inspect each saved body once. A worklist also handles recursive call
        // graphs without recursive Java calls or an arbitrary depth cutoff.
        Map<Address, Body> graph = new LinkedHashMap<>();
        var work = new ArrayDeque<Address>(roots.values());
        while (!work.isEmpty()) {
            monitor.checkCancelled();
            Address entry = work.removeFirst();
            if (graph.containsKey(entry)) continue;
            var function = program.getFunctionManager().getFunctionAt(entry);
            if (function == null || function.isExternal() || function.isThunk() ||
                    function.hasNoReturn() || function.getCallFixup() != null ||
                    function.getCallingConvention() == null) return null;
            var decoded = RegisterDefinitionFlow.decodedInstructions(program, function, true, monitor);
            if (decoded.isEmpty()) return null;
            var targets = new ArrayList<Address>();
            boolean returned = false;
            for (Instruction instruction : decoded.values()) {
                monitor.checkCancelled();
                returned |= instruction.getFlowType().isTerminal();
                if (instruction.getFlowType().isCall()) targets.add(instruction.getFlows()[0]);
            }
            if (!returned) return null;
            graph.put(entry, new Body(List.copyOf(decoded.values()),
                List.of(function.getCallingConvention().getUnaffectedList()), List.copyOf(targets)));
            work.addAll(targets);
        }
        var shared = new Graph(graph, monitor);
        Map<Address, Leaf> summaries = new HashMap<>();
        for (int node = 0; node < shared.entries.size(); node++) {
            monitor.checkCancelled();
            summaries.put(shared.entries.get(node), new Leaf(shared, node, shared.unaffected(graph, node)));
        }
        // Resolve memory summaries from leaves upward: components are numbered callees
        // first. A recursive function always calls an unresolved one, so recursion, and
        // anything that reaches it, retains its register proof but no memory contract;
        // never assume a recursive fixed point or a stack adjustment from the ABI.
        Map<Address, CallMemoryEffects.Summary> memory = new HashMap<>();
        boolean[] resolved = new boolean[shared.entries.size()];
        for (int[] members : shared.members) for (int node : members) {
            monitor.checkCancelled();
            boolean ready = true;
            for (int target : shared.calls[node]) ready &= resolved[target];
            if (!ready) continue;
            Address entry = shared.entries.get(node);
            List<Instruction> body = shared.bodies.get(node);
            var effects = CallMemoryEffects.summarize(program, entry, body, memory, summaries,
                imageStores == null ? Set.of() : imageStores.find(entry, body, monitor), monitor);
            if (effects != null) {
                memory.put(entry, effects);
                summaries.get(entry).memory = effects;
            }
            resolved[node] = true;
        }
        Map<Address, Leaf> result = new HashMap<>();
        for (var root : roots.entrySet()) {
            result.put(root.getKey(), summaries.get(root.getValue()));
        }
        return Map.copyOf(result);
    }

    /** Raw and listing evidence must describe the same ordinary direct call. */
    static boolean directCall(Instruction instruction) {
        var flow = instruction.getFlowType();
        var targets = instruction.getFlows();
        var defaults = instruction.getDefaultFlows();
        if (!exact(instruction) || !flow.isCall() || flow.isComputed() || flow.isConditional() ||
                !flow.hasFallthrough() || instruction.getFallThrough() == null ||
                !instruction.getMaxAddress().next().equals(instruction.getFallThrough()) ||
                targets == null || targets.length != 1 || defaults == null || defaults.length != 1 ||
                !targets[0].equals(defaults[0])) return false;
        PcodeOp[] operations = instruction.getPcode();
        int calls = 0;
        for (int index = 0; index < operations.length; index++) {
            PcodeOp operation = operations[index];
            if (operation.getOpcode() == PcodeOp.CALL) {
                if (++calls != 1 || index != operations.length - 1 || operation.getOutput() != null ||
                        operation.getNumInputs() != 1 || operation.getInput(0) == null ||
                        !targets[0].equals(operation.getInput(0).getAddress()) ||
                        !targets[0].getAddressSpace().equals(instruction.getAddress().getAddressSpace())) return false;
            }
            else if (operation.getOpcode() == PcodeOp.CALLIND || operation.getOpcode() == PcodeOp.CALLOTHER ||
                    operation.getOpcode() == PcodeOp.UNIMPLEMENTED || operation.getOpcode() == PcodeOp.RETURN ||
                    operation.getOpcode() == PcodeOp.BRANCH || operation.getOpcode() == PcodeOp.CBRANCH ||
                    operation.getOpcode() == PcodeOp.BRANCHIND) return false;
        }
        return calls == 1;
    }

    private static boolean exact(Instruction instruction) {
        return instruction.getFlowOverride() == FlowOverride.NONE &&
            !instruction.isInDelaySlot() && instruction.getDelaySlotDepth() == 0 &&
            !instruction.isLengthOverridden() && !instruction.isFallThroughOverridden() &&
            instruction.getLength() > 0 && instruction.getLength() == instruction.getParsedLength() &&
            instruction.getAddress().getAddressSpace().equals(instruction.getMaxAddress().getAddressSpace()) &&
            instruction.getMaxAddress().subtract(instruction.getAddress()) == instruction.getLength() - 1L;
    }
}
