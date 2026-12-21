package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CancellationException;

public final class CompanionArtifactPublisherSmoke {
    public static void main(String[] args) throws Exception {
        CompanionObservationRecoverySmoke.main(args);
        Path root = Files.createTempDirectory("forge-companion-publisher-");
        try {
            for (boolean existing : List.of(false, true)) {
                for (int failAfter = -2; failAfter < 3; failAfter++) {
                    exercise(root, existing, failAfter);
                }
            }
            // The journal resolves physical parent directories, including Windows short-name aliases.
            PublicationInterruptionSmoke.exercise(root.resolve("."));
            freshPair(root);
            if (root.getFileSystem().supportedFileAttributeViews().contains("posix")) outputPermissions(root);
            multipleFiles(root, 4);
            multipleFiles(root, 5);
            rejectAliases(root);
            if (System.getProperty("os.name").equals("Linux")) {
                unsupportedExchangeHost(root);
                Path actual = Files.createDirectory(root.resolve("physical-parent"));
                Path alias = Files.createSymbolicLink(root.resolve("selected-parent"), actual);
                exercise(alias, false, -1);
            }
            preserveConcurrentChange(root);
            checkedCancellation(root);
            timestampOrdering(root);
            System.out.println("companion-artifact-publisher-smoke=PASS");
        }
        finally {
            try (var files = Files.walk(root)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(path);
                }
            }
        }
    }

    private static void unsupportedExchangeHost(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("unsupported-host"));
        Path input = Files.writeString(directory.resolve("input"), "original");
        var targets = List.of(directory.resolve("debug"), directory.resolve("source"));
        String host = System.getProperty("os.name");
        try {
            System.setProperty("os.name", "Mac OS X");
            for (boolean existing : List.of(false, true)) {
                if (existing) Files.writeString(targets.getFirst(), "previous output");
                try {
                    CompanionArtifactPublisher.validate(input, targets);
                    throw new AssertionError("unsupported host passed export preflight");
                }
                catch (IOException expected) {
                    if (!expected.getMessage().contains("requires a Linux or Windows host (found Mac OS X)")) throw expected;
                }
                try {
                    CompanionArtifactPublisher.stageAndPublish(input, targets,
                        stages -> { throw new AssertionError("writer was called before checking host support"); }, () -> { });
                    throw new AssertionError("unsupported publication succeeded");
                }
                catch (IOException expected) {
                    if (!expected.getMessage().contains("requires a Linux or Windows host (found Mac OS X)")) throw expected;
                }
            }
            try (var files = Files.list(directory)) {
                if (files.count() != 2 || !Files.readString(input).equals("original") ||
                        !Files.readString(targets.getFirst()).equals("previous output")) {
                    throw new AssertionError("unsupported replacement changed the output directory");
                }
            }
        }
        finally {
            System.setProperty("os.name", host);
        }
    }

    private static void outputPermissions(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("permissions"));
        Path input = Files.writeString(directory.resolve("input"), "original");
        var defaults = Files.getPosixFilePermissions(input);
        var targets = List.of(directory.resolve("debug"), directory.resolve("source"), directory.resolve("loader"));
        CompanionArtifactPublisher.GenerationWriter write = stages -> {
            for (Path stage : stages) {
                if (Files.getPosixFilePermissions(stage).contains(PosixFilePermission.GROUP_READ)) {
                    throw new AssertionError("unpublished bytes are group-readable");
                }
                Files.writeString(stage, "new generation");
            }
        };
        CompanionArtifactPublisher.stageAndPublish(input, targets, write, () -> { });
        for (Path target : targets) {
            if (!defaults.equals(Files.getPosixFilePermissions(target))) {
                throw new AssertionError("first export mode differs from ordinary file creation: " + target);
            }
        }

        var debugMode = PosixFilePermissions.fromString("rw-r-----");
        var sourceMode = PosixFilePermissions.fromString("rw----r--");
        Files.setPosixFilePermissions(targets.get(0), debugMode);
        Files.setPosixFilePermissions(targets.get(1), sourceMode);
        Path referent = Files.writeString(directory.resolve("unrelated"), "keep");
        var referentMode = PosixFilePermissions.fromString("rwx------");
        Files.setPosixFilePermissions(referent, referentMode);
        Files.delete(targets.get(2));
        Files.createSymbolicLink(targets.get(2), referent);
        CompanionArtifactPublisher.stageAndPublish(input, targets, write, () -> { });
        if (!debugMode.equals(Files.getPosixFilePermissions(targets.get(0))) ||
                !sourceMode.equals(Files.getPosixFilePermissions(targets.get(1))) ||
                !defaults.equals(Files.getPosixFilePermissions(targets.get(2))) ||
                Files.isSymbolicLink(targets.get(2)) || !referentMode.equals(Files.getPosixFilePermissions(referent)) ||
                !Files.readString(referent).equals("keep")) {
            throw new AssertionError("replacement lost permissions or followed the old symlink");
        }

        var independent = PosixFilePermissions.fromString("rw-------");
        try {
            CompanionArtifactPublisher.stageAndPublish(input, targets, stages -> {
                write.write(stages);
                Files.setPosixFilePermissions(targets.get(0), independent);
            }, () -> { });
            throw new AssertionError("competing permission change was overwritten");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("changed") ||
                    !independent.equals(Files.getPosixFilePermissions(targets.get(0)))) throw expected;
        }
        debuggerScriptPermissions(directory, input, write);
        if (System.getProperty("os.name").equals("Linux")) changingNamedAcl(input, targets, write);
    }

    private static void debuggerScriptPermissions(Path parent, Path input,
            CompanionArtifactPublisher.GenerationWriter write) throws Exception {
        Path dir = Files.createDirectory(parent.resolve("debugger-scripts"));
        Path setfacl = Path.of("/usr/bin/setfacl");
        boolean namedAcl = System.getProperty("os.name").equals("Linux") && Files.isExecutable(setfacl);
        if (namedAcl && new ProcessBuilder(setfacl.toString(), "-m", "d:u:65533:rw-,d:m:rwx", dir.toString())
                .inheritIO().start().waitFor() != 0) throw new AssertionError("cannot set fixture default ACL");

        Path sidecar = dir.resolve("custom.py"); // Even a custom-named sidecar is data.
        Path evidence = dir.resolve("custom.py.unwind.json");
        List<Path> scripts = List.of(dir.resolve("custom.py.gdb.py"), dir.resolve("forge_formatters_fixture.py"));
        var outputs = List.of(sidecar, dir.resolve("custom.py.c"), evidence, scripts.getFirst(), scripts.getLast());
        var dataMode = Files.getPosixFilePermissions(Files.createFile(dir.resolve("ordinary")));
        var privateMode = PosixFilePermissions.fromString("rw-------");
        var sharedMode = PosixFilePermissions.fromString("rw-rw-rw-");
        for (int attempt = 0; attempt < 2; attempt++) {
            CompanionArtifactPublisher.stageAndPublish(input, outputs, write, () -> { });
            for (Path data : outputs.subList(0, 3)) {
                if (!Files.getPosixFilePermissions(data).equals(dataMode)) {
                    throw new AssertionError("incorrect data output permissions: " + data);
                }
            }
            for (Path script : scripts) {
                if (!Files.getPosixFilePermissions(script).equals(privateMode) ||
                        !Files.getOwner(script).equals(Files.getOwner(dir))) {
                    throw new AssertionError("debugger script is not private to the exporting account: " + script);
                }
                if (namedAcl) {
                    var acl = new ProcessBuilder("getfacl", "-cn", "--", script.toString()).start();
                    String text = new String(acl.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                    if (acl.waitFor() != 0 || text.contains("user:65533:")) {
                        throw new AssertionError("debugger script retained named ACL: " + text);
                    }
                }
                if (attempt == 0) {
                    Files.setPosixFilePermissions(script, sharedMode);
                    if (namedAcl && new ProcessBuilder(setfacl.toString(), "-m", "u:65533:rw-", script.toString())
                            .inheritIO().start().waitFor() != 0) throw new AssertionError("cannot set existing script ACL");
                }
            }
        }
    }

    private static void changingNamedAcl(Path input, List<Path> targets,
            CompanionArtifactPublisher.GenerationWriter write) throws Exception {
        Path setfacl = Path.of("/usr/bin/setfacl");
        if (!Files.isExecutable(setfacl)) {
            System.out.println("publication-acl-race=SKIP setfacl unavailable");
            return;
        }
        Path debug = targets.getFirst();
        Files.writeString(debug, "retain these public bytes");
        if (new ProcessBuilder(setfacl.toString(), "-m", "u:65533:---,m:r--", debug.toString()).inheritIO().start().waitFor() != 0) {
            throw new AssertionError("unable to create publication ACL fixture");
        }
        var mode = Files.getPosixFilePermissions(debug);
        try {
            CompanionArtifactPublisher.stageAndPublish(input, targets, stages -> {
                write.write(stages);
                if (new ProcessBuilder(setfacl.toString(), "-n", "-m", "u:65533:r--", debug.toString()).inheritIO().start().waitFor() != 0) {
                    throw new AssertionError("unable to change publication ACL");
                }
            }, () -> { });
            throw new AssertionError("publication overwrote an independent named ACL change");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("changed") || !mode.equals(Files.getPosixFilePermissions(debug)) ||
                    !Files.readString(debug).equals("retain these public bytes")) throw expected;
        }
        System.out.println("publication-acl-race=PASS");
    }

    private static void freshPair(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("fresh-pair"));
        Path input = Files.writeString(directory.resolve("original"), "binary");
        Path sidecar = directory.resolve("original.dbg");
        Path source = directory.resolve("original.dbg.c");
        CompanionArtifactPublisher.GenerationWriter writer = stages -> {
            Files.writeString(stages.get(0), "first sidecar");
            Files.writeString(stages.get(1), "first source");
        };
        CompanionArtifactPublisher.PairOwnership ownership = (path, artifactHash, sourceHash) -> {
            throw new AssertionError("ownership requires a complete previous pair");
        };
        var warning = CompanionArtifactPublisher.stageAndPublishOwnedPair(input, sidecar, source, writer,
            ownership, () -> { }, () -> { });
        if (warning.isPresent()) throw warning.get();
        if (!Files.readString(source).equals("first source")) throw new AssertionError("fresh source not installed");
        Files.delete(source);
        try {
            CompanionArtifactPublisher.stageAndPublishOwnedPair(input, sidecar, source, writer,
                ownership, () -> { }, () -> { });
            throw new AssertionError("owned publication replaced an incomplete pair");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("requires both previous regular files")) throw expected;
        }
        // The compatibility API additionally promises to refuse before the writer runs.
        try {
            CompanionArtifactPublisher.stageAndPublishNewPair(input, sidecar, source,
                stages -> { throw new AssertionError("existing attachment destination reached the writer"); },
                () -> { }, () -> { });
            throw new AssertionError("exclusive attachment pair replaced an existing file");
        }
        catch (java.nio.file.FileAlreadyExistsException expected) {
            if (!Files.readString(sidecar).equals("first sidecar") || Files.exists(source) ||
                    !Files.readString(input).equals("binary")) {
                throw new AssertionError("fresh attachment rejection changed a public file");
            }
        }
    }

    private static void timestampOrdering(Path root) throws Exception {
        long epoch = 1700000000000L;
        for (long difference : new long[] {-2000, 0, 2000}) {
            Path directory = Files.createDirectory(root.resolve("timestamp-" + difference));
            Path input = Files.writeString(directory.resolve("original"), "untouched");
            var originalTime = java.nio.file.attribute.FileTime.fromMillis(epoch - 10000);
            Files.setLastModifiedTime(input, originalTime);
            var sourceTime = java.nio.file.attribute.FileTime.fromMillis(epoch);
            var companionTime = java.nio.file.attribute.FileTime.fromMillis(epoch + 10000);
            List<Path> targets = List.of(directory.resolve("debug"), directory.resolve("source"), directory.resolve("loader"));
            CompanionArtifactPublisher.stageAndPublish(input, targets, stages -> {
                for (int index = 0; index < stages.size(); index++) Files.writeString(stages.get(index), "payload-" + index);
                Files.setLastModifiedTime(stages.get(0), java.nio.file.attribute.FileTime.fromMillis(epoch + difference));
                Files.setLastModifiedTime(stages.get(1), sourceTime);
                Files.setLastModifiedTime(stages.get(2), companionTime);
            }, () -> { }, index -> { });
            long expectedDebugTime = difference > 0 ? epoch + difference : epoch;
            if (Files.getLastModifiedTime(targets.get(0)).toMillis() != expectedDebugTime ||
                    !Files.getLastModifiedTime(targets.get(1)).equals(sourceTime) ||
                    !Files.getLastModifiedTime(targets.get(2)).equals(companionTime)) {
                throw new AssertionError("publication lost deterministic source/debug timestamp ordering: " + difference);
            }
            if (!Files.getLastModifiedTime(input).equals(originalTime) || !Files.readString(input).equals("untouched")) {
                throw new AssertionError("timestamp normalization changed the original executable");
            }
            for (int index = 0; index < targets.size(); index++) {
                if (!Files.readString(targets.get(index)).equals("payload-" + index)) {
                    throw new AssertionError("timestamp normalization changed output bytes");
                }
            }
            try (var files = Files.list(directory)) {
                if (files.count() != 4) throw new AssertionError("timestamp publication left temporary files");
            }
        }
    }

    private static void exercise(Path root, boolean existing, int failAfter) throws Exception {
        Path directory = Files.createDirectory(root.resolve(existing + "-" + failAfter));
        Path input = Files.writeString(directory.resolve("target"), "original");
        Path sidecar = directory.resolve("target.dbg");
        Path source = directory.resolve("target.dbg.c");
        Path companion = directory.resolve("target.dbg.gdb.py");
        List<Path> outputs = List.of(sidecar, source, companion);
        if (existing) {
            for (Path output : outputs) {
                Files.writeString(output, "old:" + output.getFileName());
            }
        }
        boolean[] installed = {false};
        try {
            CompanionArtifactPublisher.stageAndPublish(input, outputs, stages -> {
                    Path a = stages.get(0), b = stages.get(1), c = stages.get(2);
                    if (!Files.isSameFile(a.getParent(), directory) || !Files.isSameFile(b.getParent(), directory) ||
                            !Files.isSameFile(c.getParent(), directory)) {
                        throw new AssertionError("source directory would refer to private staging: selected=" + directory +
                            " stages=" + List.of(a.getParent(), b.getParent(), c.getParent()));
                    }
                    if (!a.getParent().equals(directory)) {
                        System.out.println("companion-stage-parent-alias=" + directory + " -> " + a.getParent());
                    }
                    Files.writeString(a, "new-sidecar");
                    Files.writeString(b, "new-source");
                    if (failAfter == -2) {
                        throw new IOException("generation failed");
                    }
                    Files.writeString(c, "new-companion");
                }, () -> {
                    if (installed[0] && failAfter == 2) {
                        throw new CancellationException("cancelled after complete installation");
                    }
                }, () -> { }, index -> {
                    installed[0] = index == 2;
                    if (index == failAfter && index != 2) {
                        throw new IOException("injected install failure " + index);
                    }
                });
            if (failAfter != -1) {
                throw new AssertionError("expected injected failure");
            }
        }
        catch (IOException | CancellationException expected) {
            if (failAfter == -1 || expected.getSuppressed().length != 0) {
                throw expected;
            }
        }
        if (!Files.readString(input).equals("original")) {
            throw new AssertionError("original was changed");
        }
        for (Path output : outputs) {
            if (failAfter == -1) {
                if (!Files.readString(output).startsWith("new-")) {
                    throw new AssertionError("new generation missing");
                }
            }
            else if (existing) {
                if (!Files.readString(output).equals("old:" + output.getFileName())) {
                    throw new AssertionError("previous generation not restored");
                }
            }
            else if (Files.exists(output)) {
                throw new AssertionError("partial new generation remained");
            }
        }
        try (var children = Files.list(directory)) {
            if (children.anyMatch(path -> path.getFileName().toString().startsWith(".forge-"))) {
                throw new AssertionError("successful recovery leaked staging");
            }
        }
    }

    private static void multipleFiles(Path root, int count) throws Exception {
        for (boolean existing : List.of(false, true)) {
            for (int stop = -2; stop < count; stop++) {
                final int failureAt = stop;
                Path directory = Files.createDirectory(root.resolve("multi-" + count + "-" + existing + "-" + stop));
                Path input = Files.writeString(directory.resolve("input"), "original");
                List<Path> outputs = List.of(directory.resolve("sidecar"), directory.resolve("source"),
                    directory.resolve("loader"), directory.resolve("evidence"), directory.resolve("formatters")).subList(0, count);
                if (existing) for (Path path : outputs) Files.writeString(path, "old:" + path.getFileName());
                try {
                    CompanionArtifactPublisher.stageAndPublish(input, outputs, stages -> {
                        for (int index = 0; index < stages.size(); index++) {
                            Files.writeString(stages.get(index), "new:" + outputs.get(index).getFileName());
                        }
                        if (failureAt == -2) throw new IOException("multi-file serialization failure");
                    }, () -> { }, index -> {
                        if (index == failureAt) throw new CancellationException("multi-file install cancellation");
                    });
                    if (stop != -1) throw new AssertionError("expected multi-file failure");
                }
                catch (IOException | CancellationException expected) {
                    if (stop == -1 || expected.getSuppressed().length != 0) throw expected;
                }
                for (Path path : outputs) {
                    if (stop == -1 || existing) {
                        String expected = (stop == -1 ? "new:" : "old:") + path.getFileName();
                        if (!Files.readString(path).equals(expected)) throw new AssertionError("multi-file rollback lost generation");
                    }
                    else if (Files.exists(path)) throw new AssertionError("partial multi-file generation");
                }
                if (!Files.readString(input).equals("original")) throw new AssertionError("original changed");
                try (var files = Files.list(directory)) {
                    if (files.anyMatch(path -> path.getFileName().toString().startsWith(".forge-"))) {
                        throw new AssertionError("multi-file staging leak");
                    }
                }
                Path alias = Files.createLink(directory.resolve("input-alias"), input);
                try {
                    CompanionArtifactPublisher.validate(input,
                        java.util.stream.Stream.concat(outputs.subList(0, count - 1).stream(), java.util.stream.Stream.of(alias)).toList());
                    throw new AssertionError("final output input alias accepted");
                }
                catch (IOException expected) {
                    if (!expected.getMessage().contains("alias")) throw expected;
                }
                try {
                    CompanionArtifactPublisher.validate(input, outputs, outputs.get(count - 1));
                    throw new AssertionError("final output protected input accepted");
                }
                catch (IOException expected) {
                    if (!expected.getMessage().contains("protected input")) throw expected;
                }
            }
        }
    }

    private static void rejectAliases(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("aliases"));
        Path input = Files.writeString(directory.resolve("input"), "original");
        Path output = Files.writeString(directory.resolve("output"), "sidecar");
        Path alias = Files.createLink(directory.resolve("alias"), input);
        for (Path companion : List.of(input, output, alias)) {
            try {
                CompanionArtifactPublisher.stageAndPublish(input, output, directory.resolve("source"), companion,
                    (a, b, c) -> { throw new AssertionError("writer ran before alias rejection"); }, () -> { });
                throw new AssertionError("alias accepted");
            }
            catch (IOException expected) {
                if (!expected.getMessage().contains("alias")) {
                    throw expected;
                }
            }
        }
        if (!Files.readString(input).equals("original") || !Files.readString(output).equals("sidecar")) {
            throw new AssertionError("alias preflight changed inputs");
        }
        Path library = Files.writeString(directory.resolve("native-library"), "native sentinel");
        try {
            CompanionArtifactPublisher.validate(input, output, directory.resolve("source"), library, library);
            throw new AssertionError("protected native input alias accepted");
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains("protected input")) {
                throw expected;
            }
        }
    }

    private static void checkedCancellation(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("checked-cancellation"));
        Path input = Files.writeString(directory.resolve("input"), "original");
        Path sidecar = directory.resolve("sidecar");
        Files.write(sidecar, new byte[512 * 1024]);
        var expected = new Exception("checked monitor cancellation");
        int[] calls = {0};
        try {
            CompanionArtifactPublisher.stageAndPublish(input, sidecar, directory.resolve("source"),
                directory.resolve("companion"), (a, b, c) -> {
                    throw new AssertionError("writer ran after cancellation while observing old bytes");
                }, () -> {
                    if (++calls[0] == 5) {
                        throw expected;
                    }
                });
            throw new AssertionError("checked cancellation was ignored");
        }
        catch (Exception observed) {
            if (observed != expected) {
                throw observed;
            }
        }
        if (Files.size(sidecar) != 512 * 1024 || !Files.readString(input).equals("original")) {
            throw new AssertionError("cancellation modified previous generation");
        }
        try (var children = Files.list(directory)) {
            if (children.count() != 2) {
                throw new AssertionError("cancelled observation created outputs");
            }
        }
    }

    private static void preserveConcurrentChange(Path root) throws Exception {
        Path directory = Files.createDirectory(root.resolve("concurrent"));
        Path input = Files.writeString(directory.resolve("input"), "original");
        Path sidecar = Files.writeString(directory.resolve("output"), "old");
        try {
            CompanionArtifactPublisher.stageAndPublish(input, sidecar, directory.resolve("source"),
                directory.resolve("companion"), (a, b, c) -> {
                    Files.writeString(a, "new");
                    Files.writeString(b, "source");
                    Files.writeString(c, "companion");
                }, () -> { }, index -> {
                    if (index == 0) {
                        Files.writeString(sidecar, "concurrent user bytes");
                        throw new IOException("injected failure");
                    }
                });
            throw new AssertionError("expected failure");
        }
        catch (IOException expected) {
            if (expected.getSuppressed().length < 2) {
                throw new AssertionError("missing recovery diagnostics", expected);
            }
        }
        if (!Files.readString(sidecar).equals("concurrent user bytes")) {
            throw new AssertionError("rollback overwrote concurrent data");
        }
        try (var paths = Files.walk(directory)) {
            Path backup = paths.filter(path -> path.getFileName().toString().equals("backup-0"))
                .findFirst().orElseThrow();
            if (!Files.readString(backup).equals("old")) {
                throw new AssertionError("verified previous output not retained");
            }
        }
    }
}
