package ghidradwarfforge.targets;

import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.GhidraVariableStorage;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeProcedureFrame;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** Fixed RSP-based AMD64 frames backed by the original unwind table and decoded stack depth. */
public final class WindowsAmd64Frames {
    private static final int RUNTIME_FUNCTION_BYTES = 12;
    private static final int MAX_TABLE_BYTES = 12_000_000;
    private static final int MAX_FUNCTION_BYTES = 1_048_576;
    private static final PdbContent.Register RSP = new PdbContent.Register("RSP", 0, 64);

    private record RuntimeFunction(long start, long end, long unwind) { }

    private record Unwind(int prologueBytes, long frameBytes, long savedBytes) { }

    private WindowsAmd64Frames() { }

    public static Map<Long, PeProcedureFrame> extract(Program program, PeImage image,
            FileDigests.Observation original, List<FunctionSymbol> functions, TaskMonitor monitor,
            Consumer<String> diagnostic) throws IOException, CancelledException {
        var directory = image.exceptionDirectory();
        if (image.machine() != 0x8664 || !image.is64Bit() || directory.rva() == 0 || directory.size() == 0) {
            return Map.of();
        }
        var path = original.path();
        original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        var result = new HashMap<Long, PeProcedureFrame>();
        long delta = AddressNormalizer.rebaseDelta(program.getImageBase().getOffset(), image.preferredImageBase());
        try (var channel = FileChannel.open(path)) {
            var entries = table(image, channel, directory, monitor);
            for (var symbol : functions) {
                monitor.checkCancelled();
                var entry = entries.get(symbol.address() - image.preferredImageBase());
                if (entry == null || result.containsKey(symbol.address())) continue;
                try {
                    var frame = evidence(program, image, channel, symbol, entry, delta, monitor);
                    if (frame != null) result.put(symbol.address(), frame);
                }
                catch (IOException | MemoryAccessException unavailable) {
                    diagnostic.accept("Omitted AMD64 frame for " + symbol.qualifiedDisplayName() + ": " + unavailable.getMessage());
                }
            }
        }
        catch (IOException unavailable) {
            diagnostic.accept("Omitted AMD64 frames: " + unavailable.getMessage());
        }
        original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        return Map.copyOf(result);
    }

    private static Map<Long, RuntimeFunction> table(PeImage image, FileChannel channel,
            PeImage.ExceptionDirectory directory, TaskMonitor monitor) throws IOException, CancelledException {
        if (directory.size() > MAX_TABLE_BYTES || directory.size() % RUNTIME_FUNCTION_BYTES != 0) {
            throw new IOException("invalid AMD64 runtime function table size");
        }
        var bytes = image.readImageBytes(channel, directory.rva(), (int) directory.size());
        var entries = new HashMap<Long, RuntimeFunction>();
        long previousEnd = 0;
        while (bytes.hasRemaining()) {
            monitor.checkCancelled();
            long start = Integer.toUnsignedLong(bytes.getInt());
            long end = Integer.toUnsignedLong(bytes.getInt());
            long unwind = Integer.toUnsignedLong(bytes.getInt());
            if (start < previousEnd || start >= end || end > image.imageSize()) {
                throw new IOException("unsorted or overlapping AMD64 runtime function table");
            }
            entries.put(start, new RuntimeFunction(start, end, unwind));
            previousEnd = end;
        }
        return entries;
    }

    private static PeProcedureFrame evidence(Program program, PeImage image, FileChannel channel,
            FunctionSymbol symbol, RuntimeFunction entry, long delta, TaskMonitor monitor)
            throws IOException, MemoryAccessException, CancelledException {
        long length = entry.end() - entry.start();
        if (length > MAX_FUNCTION_BYTES || symbol.ranges().size() != 1 ||
                symbol.ranges().getFirst().address() != symbol.address() ||
                symbol.ranges().getFirst().size() != length) return null;
        var unwind = unwind(image, channel, entry.unwind());
        if (unwind == null || unwind.prologueBytes() >= length) return null;
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var address = space.getAddress(AddressNormalizer.toGhidraAddress(symbol.address(), delta, 64));
        var function = program.getFunctionManager().getFunctionAt(address);
        if (function == null) return null;
        byte[] loaded = new byte[(int) length];
        if (program.getMemory().getBytes(address, loaded) != length ||
                !Arrays.equals(image.readImageBytes(channel, entry.start(), loaded.length).array(), loaded)) {
            return null;
        }
        var profile = GhidraVariableStorage.stackDepthProfile(program, function, monitor);
        if (!profile.registerName().equals(RSP.name())) return null;
        var intervals = new ArrayList<PeProcedureFrame.StackInterval>();
        long prologueEnd = symbol.address() + unwind.prologueBytes();
        long functionEnd = symbol.ranges().getFirst().endExclusive();
        boolean framed = false;
        for (var interval : profile.intervals()) {
            monitor.checkCancelled();
            if (!interval.known()) continue;
            long start = AddressNormalizer.toPreferredAddress(interval.start(), delta, 64);
            long end = AddressNormalizer.toElfExclusiveEnd(interval.end(), delta, 64);
            if (Long.compareUnsigned(start, symbol.address()) < 0 || Long.compareUnsigned(end, functionEnd) > 0) continue;
            var role = PdbContent.FrameBase.NONE;
            if (interval.depth() == -unwind.frameBytes() && Long.compareUnsigned(end, prologueEnd) > 0) {
                if (Long.compareUnsigned(start, prologueEnd) < 0) {
                    intervals.add(new PeProcedureFrame.StackInterval(new PdbContent.Range(start, prologueEnd),
                        RSP, interval.depth(), role));
                    start = prologueEnd;
                }
                role = PdbContent.FrameBase.STACK_POINTER;
                framed = true;
            }
            intervals.add(new PeProcedureFrame.StackInterval(new PdbContent.Range(start, end), RSP, interval.depth(), role));
        }
        if (!framed) return null;
        var frame = new PdbContent.Frame(unwind.frameBytes(), unwind.savedBytes(),
            PdbContent.FrameBase.STACK_POINTER, PdbContent.FrameBase.STACK_POINTER);
        return new PeProcedureFrame(length, frame, intervals);
    }

    private static Unwind unwind(PeImage image, FileChannel channel, long rva) throws IOException {
        if (rva == 0 || (rva & 3) != 0) return null;
        var header = image.readImageBytes(channel, rva, 4);
        int prologueBytes = Byte.toUnsignedInt(header.get(1));
        int count = Byte.toUnsignedInt(header.get(2));
        // These records have a fixed stack pointer and no chained or handler-specific state.
        if (header.get(0) != 1 || header.get(3) != 0 || prologueBytes == 0 || count == 0) return null;
        var codes = image.readImageBytes(channel, rva + 4, (count + (count & 1)) * 2);
        long frame = 0;
        long saved = 0;
        int previous = prologueBytes;
        int registers = 0;
        int xmm = 0;
        for (int slot = 0; slot < count; slot++) {
            int offset = Byte.toUnsignedInt(codes.get(slot * 2));
            int code = Byte.toUnsignedInt(codes.get(slot * 2 + 1));
            int register = code >>> 4;
            if (offset > previous || offset == 0) return null;
            previous = offset;
            switch (code & 0xf) {
                case 0 -> { // UWOP_PUSH_NONVOL
                    if (!nonvolatile(register) || (registers & (1 << register)) != 0) return null;
                    registers |= 1 << register;
                    frame += 8;
                    saved += 8;
                }
                case 1 -> { // UWOP_ALLOC_LARGE
                    if (register == 0 && slot + 1 < count) {
                        frame += 8L * Short.toUnsignedInt(codes.getShort(++slot * 2));
                    }
                    else if (register == 1 && slot + 2 < count) {
                        frame += Integer.toUnsignedLong(codes.getInt(++slot * 2));
                        slot++;
                    }
                    else return null;
                }
                case 2 -> frame += register * 8L + 8; // UWOP_ALLOC_SMALL
                case 4, 5 -> { // UWOP_SAVE_NONVOL[_FAR]
                    int extra = (code & 0xf) - 3;
                    if (!nonvolatile(register) || (registers & (1 << register)) != 0 || slot + extra >= count) return null;
                    registers |= 1 << register;
                    saved += 8;
                    slot += extra;
                }
                case 8, 9 -> { // UWOP_SAVE_XMM128[_FAR]
                    int extra = (code & 0xf) - 7;
                    if (register < 6 || (xmm & (1 << register)) != 0 || slot + extra >= count) return null;
                    xmm |= 1 << register;
                    saved += 16;
                    slot += extra;
                }
                default -> { return null; }
            }
        }
        if (frame == 0 || frame > Integer.MAX_VALUE || (frame & 7) != 0 || saved > frame) return null;
        return new Unwind(prologueBytes, frame, saved);
    }

    private static boolean nonvolatile(int register) {
        return register == 3 || register == 5 || register == 6 || register == 7 || register >= 12;
    }
}
