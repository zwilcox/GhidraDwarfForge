package ghidradwarfforge.targets;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.pe.PeImage;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Identifies stores into the loaded image for the normal Windows user-mode thread-stack ABI.
 * Both the original executable and Ghidra must agree on the code bytes and the data section.
 */
public final class GhidraWindowsImageStores {
    private final Program program;
    private final PeImage image;
    private final FileChannel original;
    private final boolean arm64;

    private GhidraWindowsImageStores(Program program, PeImage image, FileChannel original) {
        this.program = program;
        this.image = image;
        this.original = original;
        arm64 = image.machine() == 0xaa64;
    }

    public static GhidraWindowsImageStores forProgram(Program program, PeImage image, FileChannel original,
            TaskMonitor monitor) throws IOException, CancelledException {
        if (!image.is64Bit() || !image.usesWindowsUserSubsystem() || !GhidraMsvcRtti.matches(program, image)
                || (image.machine() != 0x8664 && image.machine() != 0xaa64)) return null;
        var directory = image.baseRelocations();
        if (directory.rva() != 0 || directory.size() != 0) {
            if (directory.stripped() || directory.rva() == 0 || directory.size() < 8
                    || directory.size() > 16 * 1024 * 1024) return null;
            var data = image.readImageBytes(original, directory.rva(), (int) directory.size());
            while (data.hasRemaining()) {
                if (data.remaining() < 8) return null;
                long page = Integer.toUnsignedLong(data.getInt());
                long size = Integer.toUnsignedLong(data.getInt());
                if ((page & 4095) != 0 || size < 8 || (size & 3) != 0 || size - 8 > data.remaining()) return null;
                for (int i = 8; i < size; i += 2) {
                    monitor.checkCancelled();
                    int fixup = Short.toUnsignedInt(data.getShort());
                    if ((fixup >>> 12) == 0) continue;
                    if ((fixup >>> 12) != 10) return null;
                    var location = image.locate(image.preferredImageBase() + page + (fixup & 4095), 8);
                    if (location.isEmpty() || image.sections().get(location.get().sectionNumber() - 1).isExecutable()) return null;
                }
            }
        }
        return new GhidraWindowsImageStores(program, image, original);
    }

    /** Only straight-line definitions can supply an ARM64 page at a store. */
    public Set<Address> find(Address entry, List<Instruction> body, TaskMonitor monitor) throws CancelledException {
        Set<Address> starts = new HashSet<>();
        starts.add(entry);
        for (Instruction instruction : body) {
            monitor.checkCancelled();
            starts.addAll(Arrays.asList(instruction.getFlows()));
            starts.addAll(Arrays.asList(instruction.getDefaultFlows()));
        }
        var pages = new WindowsImageStores.Arm64Pages();
        var result = new HashSet<Address>();
        Address next = null;
        for (Instruction instruction : body.stream().sorted(Comparator.comparing(Instruction::getAddress)).toList()) {
            monitor.checkCancelled();
            Address pc = instruction.getAddress();
            if (!pc.equals(next) || starts.contains(pc)) pages.clear();
            next = null;
            if (!pc.getAddressSpace().equals(program.getImageBase().getAddressSpace())
                    || !instruction.getFlowType().isFallthrough()) continue;
            long rva = pc.subtract(program.getImageBase());
            int length = instruction.getLength();
            if (arm64 ? length != 4 : length != 6 && length != 7) continue;
            try {
                var loaded = program.getMemory().getBlock(pc);
                if (loaded == null || !loaded.isExecute() || loaded.isMapped() || loaded.isOverlay()
                        || !loaded.contains(instruction.getMaxAddress()) || !loaded.isLoaded()) continue;
                var section = image.locate(image.preferredImageBase() + rva, length);
                if (section.isEmpty() || !image.sections().get(section.get().sectionNumber() - 1).isExecutable()) continue;
                byte[] bytes = image.readImageBytes(original, rva, length).array();
                if (!Arrays.equals(bytes, instruction.getBytes())) continue;
                next = instruction.getFallThrough();
                WindowsImageStores.Store store = arm64
                    ? pages.step(rva, ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt())
                    : WindowsImageStores.x64(rva, bytes);
                if (store != null && writableImageData(store) && sameMemoryEffect(instruction, store)) result.add(pc);
            }
            catch (IOException | MemoryAccessException unavailable) {
                pages.clear();
            }
        }
        return Set.copyOf(result);
    }

    private boolean sameMemoryEffect(Instruction instruction, WindowsImageStores.Store store) {
        var expected = program.getImageBase().add(store.rva());
        int writes = 0;
        for (var operation : instruction.getPcode()) {
            var destination = operation.getOutput();
            if (destination != null && destination.getAddress().getAddressSpace().isMemorySpace()) {
                if (arm64 || operation.getOpcode() != PcodeOp.COPY || destination.getSize() != store.width()
                        || !expected.equals(destination.getAddress())) return false;
                writes++;
            }
            if (operation.getOpcode() == PcodeOp.STORE) {
                if (!arm64 || operation.getNumInputs() != 3 || !operation.getInput(0).isConstant()
                        || (int) operation.getInput(0).getOffset() != expected.getAddressSpace().getSpaceID()
                        || operation.getInput(2).getSize() != store.width()) return false;
                writes++;
            }
        }
        for (Object result : instruction.getResultObjects()) {
            if (result instanceof Address address && address.getAddressSpace().isMemorySpace() && !expected.equals(address)) return false;
        }
        return writes == 1;
    }

    private boolean writableImageData(WindowsImageStores.Store store) {
        var location = image.locate(image.preferredImageBase() + store.rva(), store.width());
        if (location.isEmpty()) return false;
        var section = image.sections().get(location.get().sectionNumber() - 1);
        Address address = program.getImageBase().add(store.rva());
        var block = program.getMemory().getBlock(address);
        return section.isWritable() && !section.isExecutable() && block != null && block.isLoaded()
            && !block.isExecute() && block.isWrite() && !block.isOverlay() && !block.isMapped()
            && block.contains(address.add(store.width() - 1L));
    }
}
