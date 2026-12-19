package ghidradwarfforge.nativeapi;

import ghidradwarfforge.dwarf.DwarfCompilationUnit;
import ghidradwarfforge.output.FixtureArtifactPairPublisher;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionText;
import ghidradwarfforge.source.SyntheticSourceFile.RelativeLine;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import java.io.IOException;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;

/** Rejects invalid generations, preserves both final paths, and retries in the same process. */
public final class ProducerFailureProbe {
    private ProducerFailureProbe() { }

    public static void main(String[] args) throws Exception {
        if (args.length != 6) throw new IllegalArgumentException("input directory address size mode expected-message");
        Path input = Path.of(args[0]);
        Path directory = Files.createDirectory(Path.of(args[1]));
        Path output = directory.resolve("fixture.dbg"), sourcePath = directory.resolve("fixture.dbg.c");
        long address = Long.decode(args[2]), size = Long.decode(args[3]);
        String mode = args[4], expected = args[5];
        var source = SyntheticSourceFile.build("java-failure-fixture", "test",
            List.of(new FunctionText("forge_probe", address,
                "int forge_probe(int value)\n{\n  return value + 7;\n}\n", null,
                List.of(new RelativeLine(3, List.of(address))))));
        var type = new TypeGraph.TypeRef("probe:int");
        var types = new TypeGraph(List.of(new TypeGraph.BaseType(type.key(), "int", 4,
            TypeGraph.BaseEncoding.SIGNED)));
        var signature = new ProgramTypeModel.FunctionSignature("forge_probe", address, type,
            List.of(new TypeGraph.Parameter("value", type, false)), List.of(),
            false, false, "default", "TEST_FIXTURE");
        var model = new ProgramTypeModel(types, List.of(signature), List.of());
        var functions = List.of(new MinimalDwarfSidecarExporter.FunctionSymbol("forge_probe", address, size));
        var fixture = new Fixture(input, output, sourcePath, functions, source, model);
        var original = Snapshot.read(input);
        fixture.publish("valid");
        var baseline = Snapshot.read(output);
        var companion = Snapshot.read(sourcePath);
        for (boolean existing : new boolean[] { true, false }) {
            if (!existing) {
                Files.delete(output);
                Files.delete(sourcePath);
            }
            try {
                fixture.publish(mode);
                throw new AssertionError("fault was accepted: " + mode);
            }
            catch (IllegalArgumentException | IOException | CancellationException rejected) {
                require(expected.equals(rejected.getMessage()), "wrong rejection for " + mode + ": " + rejected);
            }
            if (existing) {
                baseline.requireUnchanged(output);
                companion.requireUnchanged(sourcePath);
            }
            try (var paths = Files.list(directory)) {
                require(paths.count() == (existing ? 2 : 0), "unexpected final or staged files after " + mode);
            }
            original.requireUnchanged(input);
        }
        fixture.publish("valid");
        require(Arrays.equals(baseline.bytes(), Files.readAllBytes(output)), "sidecar retry differs");
        require(Arrays.equals(companion.bytes(), Files.readAllBytes(sourcePath)), "source retry differs");
        original.requireUnchanged(input);
        System.out.println("producer-failure=PASS mode=" + mode +
            " faults=2 existing-preserved=true absent-preserved=true retry-identical=true");
    }

    private record Fixture(Path input, Path output, Path sourcePath,
            List<MinimalDwarfSidecarExporter.FunctionSymbol> functions, SyntheticSourceFile source, ProgramTypeModel model) {
        void publish(String mode) throws Exception {
            FixtureArtifactPairPublisher.stageAndPublish(output, sourcePath, stage -> {
                if (mode.startsWith("elf-")) {
                    byte[] bytes = Files.readAllBytes(input);
                    if (mode.equals("elf-magic")) bytes[0] = 0;
                    else if (mode.equals("elf-machine")) Arrays.fill(bytes, 18, 20, (byte) 0);
                    else throw new AssertionError("unknown ELF control " + mode);
                    Path changed = Files.createTempFile(stage.getParent(), "invalid-input-", ".elf");
                    try {
                        Files.write(changed, bytes);
                        new MinimalDwarfSidecarExporter().export(changed, stage, functions, source, model);
                    }
                    finally {
                        Files.delete(changed);
                    }
                }
                if (mode.startsWith("unit-")) writeUnitControl(mode);
                new MinimalDwarfSidecarExporter().export(input, stage, mode.equals("empty-functions") ? List.of() : functions,
                    source, model, sourcePath.getFileName().toString(), () -> mode.equals("cancel-export"));
            }, stage -> {
                Files.write(stage, source.utf8());
                if (mode.equals("source-write")) throw new IOException("source write interrupted");
            }, () -> {
                if (mode.equals("pre-publish")) throw new CancellationException("cancelled before publication");
            });
        }
    }

    private static void writeUnitControl(String mode) {
        var root = DwarfCompilationUnit.Die.compilationUnit();
        var child = root.child(0x24);
        var sections = Map.of(".debug_line", new byte[1]);
        root.reference(0x49, child);
        switch (mode) {
            case "unit-reference" -> child.reference(0x49, DwarfCompilationUnit.Die.compilationUnit());
            case "unit-offset" -> root.sectionOffset(0x10, ".debug_line", 1);
            case "unit-section" -> sections = Map.of(".debug_info", new byte[1]);
            case "unit-cancel-emit", "unit-cancel-reference" -> { }
            default -> throw new AssertionError("unknown unit control " + mode);
        }
        // The two DIEs each poll once. The third poll occurs when resolving their reference.
        int cancelAt = mode.equals("unit-cancel-emit") ? 2 : mode.equals("unit-cancel-reference") ? 3 : 0;
        var polls = new AtomicInteger();
        DwarfCompilationUnit.write(root, 8, ByteOrder.LITTLE_ENDIAN, sections,
            () -> polls.incrementAndGet() == cancelAt);
    }

    private record Snapshot(byte[] bytes, BasicFileAttributes attributes) {
        static Snapshot read(Path path) throws IOException {
            return new Snapshot(Files.readAllBytes(path), Files.readAttributes(path, BasicFileAttributes.class));
        }

        void requireUnchanged(Path path) throws IOException {
            var now = read(path);
            require(Arrays.equals(bytes, now.bytes) && Objects.equals(attributes.fileKey(), now.attributes.fileKey())
                && attributes.lastModifiedTime().equals(now.attributes.lastModifiedTime()), "file changed: " + path);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
