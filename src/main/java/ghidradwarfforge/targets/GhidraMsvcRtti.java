package ghidradwarfforge.targets;

import ghidra.app.cmd.data.rtti.Rtti3Model;
import ghidra.app.cmd.data.rtti.Rtti4Model;
import ghidra.app.util.datatype.microsoft.DataValidationOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.InvalidDataTypeException;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.output.FileDigests;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.function.Consumer;

/** Reads Ghidra's analyzed Microsoft RTTI and confirms each name and base descriptor against the original PE. */
public final class GhidraMsvcRtti {
    private GhidraMsvcRtti() { }

    public static List<MsvcClassHierarchy> read(Program program, PeImage image, FileDigests.Observation observed,
            TaskMonitor monitor, Consumer<String> diagnostic) throws IOException, CancelledException {
        if (!matches(program, image)) return List.of();
        var path = observed.path();
        observed.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        try (var channel = FileChannel.open(path)) {
            var result = read(program, image, channel, monitor, diagnostic);
            observed.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
            return result;
        }
    }

    public static List<MsvcClassHierarchy> read(Program program, PeImage image, FileChannel original,
            TaskMonitor monitor, Consumer<String> diagnostic) throws CancelledException {
        if (!matches(program, image)) return List.of();
        var found = new LinkedHashMap<String, MsvcClassHierarchy>();
        var conflicts = new java.util.HashSet<String>();
        var tableReader = new GhidraMsvcVfTables(program, image, original);
        var options = new DataValidationOptions();
        // Referred-to models are checked one at a time under the enclosing monitor and descriptor budget.
        options.setValidateReferredToData(false);
        var data = program.getListing().getDefinedData(true);
        while (data.hasNext()) {
            monitor.checkCancelled();
            var item = data.next();
            String dataType = item.getDataType().getName();
            try {
                if (dataType.equals(Rtti4Model.DATA_TYPE_NAME)) {
                    tableReader.capture(item.getAddress(), options, monitor);
                    continue;
                }
                if (!dataType.equals(Rtti3Model.DATA_TYPE_NAME)) continue;
                var model = new Rtti3Model(program, item.getAddress(), options);
                var hierarchy = hierarchy(program, image, original, model, monitor);
                var key = hierarchy.bases().getFirst().descriptor().uniqueName();
                var old = found.putIfAbsent(key, hierarchy);
                if (old != null && !old.equals(hierarchy) && conflicts.add(key)) {
                    diagnostic.accept("Conflicting Microsoft RTTI for " + key);
                }
            } catch (InvalidDataTypeException | IOException | IllegalArgumentException | ArithmeticException unsupported) {
                diagnostic.accept("Omitted Microsoft RTTI at " + item.getAddress() + " (" + unsupported.getMessage() + ")");
            }
        }
        conflicts.forEach(found::remove);
        var methods = GhidraMsvcMethods.read(program, image, original, monitor, diagnostic);
        return found.entrySet().stream().map(entry -> new MsvcClassHierarchy(
            entry.getValue().bases(), tableReader.forClass(entry.getKey()),
            methods.getOrDefault(entry.getValue().bases().getFirst().descriptor().typeName(), List.of()))).toList();
    }

    static boolean matches(Program program, PeImage image) {
        var target = switch (image.machine()) {
            case 0x14c -> "x86:LE:32:default";
            case 0x8664 -> "x86:LE:64:default";
            case 0xaa64 -> "AARCH64:LE:64:v8A";
            default -> "";
        };
        String compiler = program.getCompilerSpec().getCompilerSpecID().getIdAsString();
        return !target.isEmpty() && target.equals(program.getLanguageID().getIdAsString()) &&
            (compiler.equals("windows") || compiler.equals("clangwindows")) &&
            image.is64Bit() == (program.getDefaultPointerSize() == 8);
    }

    private static MsvcClassHierarchy hierarchy(Program program, PeImage image, FileChannel original,
            Rtti3Model model, TaskMonitor monitor) throws IOException, InvalidDataTypeException, CancelledException {
        long rva = rva(program, model.getAddress());
        var header = image.readImageBytes(original, rva, 16);
        int count = header.getInt(8);
        if (count <= 0 || count > 1000 || count != model.getRtti1Count() || header.getInt(0) != model.getSignature() ||
                header.getInt(4) != model.getAttributes()) throw new IllegalArgumentException("conflicting original hierarchy header");
        var array = model.getRtti2Model();
        long base = reference(image, header.getInt(12));
        if (base != rva(program, array.getAddress())) throw new IllegalArgumentException("changed base class array pointer");
        var pointers = image.readImageBytes(original, base, 4 * count);
        var descriptors = new ArrayList<MsvcClassHierarchy.Descriptor>(count);
        for (int i = 0; i < count; i++) {
            monitor.checkCancelled();
            var row = array.getRtti1Model(i);
            long rowRva = reference(image, pointers.getInt());
            if (rowRva != rva(program, row.getAddress())) throw new IllegalArgumentException("changed base descriptor pointer");
            var bytes = image.readImageBytes(original, rowRva, 24);
            var type = row.getRtti0Model();
            if (type == null || reference(image, bytes.getInt()) != rva(program, type.getAddress())) {
                throw new IllegalArgumentException("changed type descriptor pointer");
            }
            String unique = type.getTypeName();
            String name = type.getOriginalDescriptorTypeNamespace();
            long typeRva = rva(program, type.getAddress());
            if (rva(program, type.getComponentAddressOfTypeName()) != typeRva + 2L * (image.is64Bit() ? 8 : 4) ||
                    !originalName(image, original, typeRva, unique)) {
                throw new IllegalArgumentException("changed type descriptor name");
            }
            var d = new MsvcClassHierarchy.Descriptor(name, unique, bytes.getInt(), bytes.getInt(), bytes.getInt(), bytes.getInt(), bytes.getInt());
            if (d.containedBases() != row.getNumBases() || d.memberDisplacement() != row.getMDisp() ||
                    d.vbptrDisplacement() != row.getPDisp() || d.vbtableDisplacement() != row.getVDisp() ||
                    d.attributes() != row.getAttributes()) throw new IllegalArgumentException("changed base descriptor fields");
            descriptors.add(d);
        }
        return MsvcClassHierarchy.decode(descriptors);
    }

    static boolean originalName(PeImage image, FileChannel original, long typeRva, String name) throws IOException {
        if (name == null || name.isEmpty() || name.length() > 4096 || !StandardCharsets.US_ASCII.newEncoder().canEncode(name)) return false;
        long start = typeRva + 2L * (image.is64Bit() ? 8 : 4);
        return Arrays.equals((name + '\0').getBytes(StandardCharsets.US_ASCII), image.readImageBytes(original, start, name.length() + 1).array());
    }

    static long rva(Program program, Address address) {
        if (address == null || !address.getAddressSpace().equals(program.getImageBase().getAddressSpace())) {
            throw new IllegalArgumentException("RTTI reference outside original image address space");
        }
        return address.subtract(program.getImageBase());
    }

    static long reference(PeImage image, int encoded) {
        long pointer = Integer.toUnsignedLong(encoded);
        return image.is64Bit() ? pointer : pointer - image.preferredImageBase();
    }
}
