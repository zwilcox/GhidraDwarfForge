package ghidradwarfforge.targets;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;

/** Base-class descriptors in the preorder used by an original Microsoft class hierarchy descriptor. */
public record MsvcClassHierarchy(List<Base> bases, List<VfTable> tables, List<Method> methods) {
    public enum Access { PUBLIC, PROTECTED, PRIVATE }

    /** Method encoded in a decorated original export and analyzed at the same original entry address. */
    public record Method(String name, String decoratedName, long address, Access access, boolean isStatic,
            boolean isVirtual, boolean isConst, boolean isVolatile) { }

    public MsvcClassHierarchy(List<Base> bases, List<VfTable> tables) {
        this(bases, tables, List.of());
    }
    /** The original PE targets of the virtual functions at one vfptr offset in the complete object. */
    public record VfTable(int objectOffset, List<Long> functionAddresses) {
        public VfTable {
            functionAddresses = List.copyOf(functionAddresses);
            if (objectOffset < 0 || functionAddresses.isEmpty()) throw new IllegalArgumentException("empty or misplaced vfptr");
        }
    }

    public record Descriptor(String typeName, String uniqueName, int containedBases,
            int memberDisplacement, int vbptrDisplacement, int vbtableDisplacement, int attributes) {
        public Descriptor {
            if (typeName == null || typeName.isBlank() || uniqueName == null ||
                    !(uniqueName.startsWith(".?AU") || uniqueName.startsWith(".?AV")) || containedBases < 0) {
                throw new IllegalArgumentException("invalid Microsoft class descriptor");
            }
        }
        public boolean virtual() { return vbptrDisplacement != -1; }
    }

    /** Parent is the descriptor's index in this list, or -1 for the complete class. */
    public record Base(int parent, Descriptor descriptor) { }

    public MsvcClassHierarchy {
        bases = List.copyOf(bases);
        tables = List.copyOf(tables);
        methods = List.copyOf(methods);
    }

    public static MsvcClassHierarchy decode(List<Descriptor> raw) {
        if (raw.isEmpty() || raw.size() > 1000 || raw.getFirst().containedBases() != raw.size() - 1) {
            throw new IllegalArgumentException("class hierarchy count differs from the root descriptor");
        }
        var root = raw.getFirst();
        if (root.memberDisplacement() != 0 || root.virtual()) {
            throw new IllegalArgumentException("root descriptor does not describe the complete object");
        }
        record Subtree(int index, int end) { }
        var open = new ArrayDeque<Subtree>();
        var bases = new ArrayList<Base>();
        for (int index = 0; index < raw.size(); index++) {
            var descriptor = raw.get(index);
            while (!open.isEmpty() && index == open.peek().end()) open.pop();
            int end = Math.addExact(index + 1, descriptor.containedBases());
            if (end > raw.size() || (!open.isEmpty() && end > open.peek().end())) {
                throw new IllegalArgumentException("base-class descriptor crosses its containing subtree");
            }
            if (descriptor.memberDisplacement() < 0 || (descriptor.virtual() && (descriptor.vbptrDisplacement() < 0 ||
                    descriptor.vbtableDisplacement() < 4 || (descriptor.vbtableDisplacement() & 3) != 0))) {
                throw new IllegalArgumentException("unsupported Microsoft base displacement");
            }
            bases.add(new Base(open.isEmpty() ? -1 : open.peek().index(), descriptor));
            open.push(new Subtree(index, end));
        }
        return new MsvcClassHierarchy(bases, List.of());
    }
}
