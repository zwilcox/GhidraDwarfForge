package ghidradwarfforge.targets;

import ghidra.app.cmd.data.rtti.Rtti4Model;
import ghidra.app.util.datatype.microsoft.DataValidationOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.InvalidDataTypeException;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.pe.PeImage;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Verify the complete object locator, its preceding table pointer and every Ghidra-defined slot against the PE. */
final class GhidraMsvcVfTables {
    private record Key(String uniqueName, int offset) { }
    private final Program program;
    private final PeImage image;
    private final FileChannel original;
    private final int width;
    private final Map<String, TreeMap<Integer, MsvcClassHierarchy.VfTable>> tables = new HashMap<>();
    private final HashSet<Key> ambiguous = new HashSet<>();

    GhidraMsvcVfTables(Program program, PeImage image, FileChannel original) {
        this.program = program;
        this.image = image;
        this.original = original;
        this.width = program.getDefaultPointerSize();
    }

    List<MsvcClassHierarchy.VfTable> forClass(String name) {
        var byOffset = tables.get(name);
        return byOffset == null ? List.of() : List.copyOf(byOffset.values());
    }

    void capture(Address address, DataValidationOptions options, TaskMonitor monitor)
            throws IOException, InvalidDataTypeException, CancelledException {
        var locator = new Rtti4Model(program, address, options);
        long rva = GhidraMsvcRtti.rva(program, address);
        var bytes = image.readImageBytes(original, rva, image.is64Bit() ? 24 : 20);
        int signature = bytes.getInt();
        int offset = bytes.getInt();
        int constructorDisplacement = bytes.getInt();
        if (constructorDisplacement != 0 || offset < 0 || signature != (image.is64Bit() ? 1 : 0) ||
                signature != locator.getSignature() || offset != locator.getVbTableOffset() ||
                constructorDisplacement != locator.getConstructorOffset()) return;
        var type = locator.getRtti0Model();
        if (type == null || GhidraMsvcRtti.reference(image, bytes.getInt()) != GhidraMsvcRtti.rva(program, type.getAddress()) ||
                GhidraMsvcRtti.reference(image, bytes.getInt()) != GhidraMsvcRtti.rva(program, locator.getRtti3Address()) ||
                (image.is64Bit() && Integer.toUnsignedLong(bytes.getInt()) != rva)) return;
        String name = type.getTypeName();
        long typeRva = GhidraMsvcRtti.rva(program, type.getAddress());
        if (!GhidraMsvcRtti.originalName(image, original, typeRva, name)) return;
        var references = program.getReferenceManager().getReferencesTo(address);
        while (references.hasNext()) {
            monitor.checkCancelled();
            var meta = references.next().getFromAddress();
            var metaData = program.getListing().getDataAt(meta);
            if (metaData == null || !(metaData.getBaseDataType() instanceof Pointer) || metaData.getLength() != width) continue;
            long metaRva = GhidraMsvcRtti.rva(program, meta);
            if (pointer(image.readImageBytes(original, metaRva, width)) != image.preferredImageBase() + rva) continue;
            Address start;
            try {
                start = meta.addNoWrap(width);
            } catch (AddressOverflowException overflow) {
                continue;
            }
            var table = program.getListing().getDataAt(start);
            if (table == null || !(table.getBaseDataType() instanceof Array slots) ||
                    !(slots.getDataType() instanceof Pointer) || slots.getElementLength() != width ||
                    slots.getNumElements() < 1 || slots.getNumElements() > 4096) continue;
            var originalSlots = image.readImageBytes(original, metaRva + width, table.getLength());
            var addresses = new ArrayList<Long>();
            for (int i = 0; i < slots.getNumElements(); i++) {
                monitor.checkCancelled();
                long preferred = pointer(originalSlots);
                var entry = table.getComponent(i);
                if (entry == null || !(entry.getValue() instanceof Address target) ||
                        GhidraMsvcRtti.rva(program, target) != preferred - image.preferredImageBase()) break;
                var section = image.locate(preferred, 1);
                if (section.isEmpty() || !image.sections().get(section.get().sectionNumber() - 1).isExecutable() ||
                        program.getFunctionManager().getFunctionAt(target) == null) break;
                addresses.add(preferred);
            }
            if (addresses.size() == slots.getNumElements()) record(name, new MsvcClassHierarchy.VfTable(offset, addresses));
        }
    }

    private long pointer(ByteBuffer bytes) {
        return width == 8 ? bytes.getLong() : Integer.toUnsignedLong(bytes.getInt());
    }

    private void record(String name, MsvcClassHierarchy.VfTable table) {
        var key = new Key(name, table.objectOffset());
        if (ambiguous.contains(key)) return;
        var group = tables.computeIfAbsent(name, ignored -> new TreeMap<>());
        var old = group.putIfAbsent(table.objectOffset(), table);
        if (old != null && !old.equals(table)) {
            group.remove(table.objectOffset());
            ambiguous.add(key);
        }
    }
}
