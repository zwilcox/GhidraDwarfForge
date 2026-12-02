package ghidradwarfforge.output;

import ghidradwarfforge.elf.InheritedFrameBytes;
import ghidradwarfforge.elf.OriginalFrameView;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

/** Fresh pinned-checker component of attachment validation, not the complete validator policy. */
public final class StrictDwarfCheck {
    private static final int OUTPUT_LIMIT = 32 * 1024 * 1024;

    public record Evidence(ValidatorSupervisor.Evidence sidecar, ValidatorSupervisor.Evidence original,
            InheritedFrameBytes.Evidence inheritedFrame,
            List<String> corroboratedDiagnostics, AttachmentFileStore.Snapshot originalView) {
        public Evidence { corroboratedDiagnostics = List.copyOf(corroboratedDiagnostics); }
    }

    private StrictDwarfCheck() { }

    /** Corroborate inherited frame diagnostics against the bound original with the same checker. */
    public static Evidence run(AttachmentExportBinding binding, AttachmentReceiptStore.Host host,
            ValidatorSupervisor supervisor, Path tool, Path evidenceParent,
            BooleanSupplier cancelled) throws IOException {
        return run(ArtifactValidationBinding.exported(binding), host, supervisor, tool, evidenceParent, cancelled);
    }

    public static Evidence run(ArtifactValidationBinding binding, AttachmentReceiptStore.Host host,
            ValidatorSupervisor supervisor, Path tool, Path evidenceParent,
            BooleanSupplier cancelled) throws IOException {
        return run(binding, host, supervisor, tool, evidenceParent, cancelled, List.of());
    }

    static Evidence run(ArtifactValidationBinding binding, AttachmentReceiptStore.Host host,
            ValidatorSupervisor supervisor, Path tool, Path evidenceParent, BooleanSupplier cancelled,
            List<String> prefix) throws IOException {
        binding.recheck(host, cancelled);
        var selections = new ArrayList<AttachmentPaths.Selection>();
        for (var entry : binding.files().entrySet()) {
            selections.add(new AttachmentPaths.Selection(entry.getKey(), entry.getValue().path(), AttachmentPaths.Kind.INPUT));
        }
        selections.add(new AttachmentPaths.Selection("strictTool", tool, AttachmentPaths.Kind.INPUT));
        var plan = AttachmentPaths.preflight(selections);
        Path original = binding.files().get("exportOriginal").path();
        Path sidecar = binding.files().get("sidecar").path();
        Path selectedTool = plan.paths().get("strictTool");
        var checked = execute(supervisor, selectedTool, prefix, prefix.isEmpty() ? "--verify" : "--verify-export", sidecar, evidenceParent, cancelled);
        var sidecarReport = inspect(checked, false);
        ValidatorSupervisor.Evidence originalCheck = null;
        InheritedFrameBytes.Evidence frame = null;
        AttachmentFileStore.Snapshot originalView = null;
        if (!sidecarReport.frameDiagnostics().isEmpty()) {
            frame = InheritedFrameBytes.compare(original, sidecar, cancelled);
            Path checkOriginal = original;
            if (frame.fromProgramHeaders()) {
                checkOriginal = OriginalFrameView.create(original, evidenceParent, cancelled);
                originalView = AttachmentFileStore.observe(checkOriginal, host, cancelled);
                host.syncDirectory(checkOriginal.getParent());
                host.syncDirectory(evidenceParent);
            }
            originalCheck = execute(supervisor, selectedTool, prefix, "--verify-original", checkOriginal, evidenceParent, cancelled);
            var originalReport = inspect(originalCheck, true);
            if (!multiplicities(sidecarReport.frameDiagnostics()).equals(multiplicities(originalReport.frameDiagnostics()))) {
                throw new IOException("strict checker frame diagnostic identities/multiplicities differ from original; " +
                    "retained reports: " + checked.directory() + " and " + originalCheck.directory());
            }
            if (!checked.toolSha256().equals(originalCheck.toolSha256()) ||
                    !checked.helperSha256().equals(originalCheck.helperSha256())) {
                throw new IOException("strict checker/helper changed between artifact and original validation");
            }
        }
        binding.recheck(host, cancelled);
        plan.recheck();
        recheckLogs(checked, cancelled);
        if (originalCheck != null) recheckLogs(originalCheck, cancelled);
        if (originalView != null) AttachmentFileStore.unchanged(originalView, host, cancelled);
        return new Evidence(checked, originalCheck, frame, sidecarReport.frameDiagnostics(), originalView);
    }

    private static ValidatorSupervisor.Evidence execute(ValidatorSupervisor supervisor, Path tool, List<String> prefix, String mode,
            Path artifact, Path parent, BooleanSupplier cancelled) throws IOException {
        var args = new ArrayList<>(prefix);
        args.add(mode);
        args.add(artifact.toString());
        var result = supervisor.run(tool, args, parent, Duration.ofMinutes(2), OUTPUT_LIMIT, cancelled);
        if (result.stderrDigest().byteCount() != 0) {
            throw new IOException("strict checker wrote unexplained stderr; retained evidence: " + result.directory());
        }
        return result;
    }

    private static String read(ValidatorSupervisor.Evidence evidence) throws IOException {
        byte[] bytes;
        try (var input = Files.newInputStream(evidence.stdout(), LinkOption.NOFOLLOW_LINKS)) {
            bytes = input.readNBytes(OUTPUT_LIMIT + 1);
        }
        if (bytes.length > OUTPUT_LIMIT) throw new IOException("strict checker report exceeds its bound");
        // The decoder's default REPORT policy refuses malformed UTF-8.
        return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString();
    }

    private static StrictDwarfReport.Analysis inspect(ValidatorSupervisor.Evidence evidence, boolean original)
            throws IOException {
        try { return StrictDwarfReport.inspect(read(evidence), original); }
        catch (IOException invalid) {
            throw new IOException("strict checker report rejected; retained evidence: " + evidence.directory() +
                "; " + invalid.getMessage(), invalid);
        }
    }

    private static Map<String, Integer> multiplicities(List<String> diagnostics) {
        var counts = new HashMap<String, Integer>();
        for (String diagnostic : diagnostics) counts.merge(diagnostic, 1, Integer::sum);
        return counts;
    }

    private static void recheckLogs(ValidatorSupervisor.Evidence evidence, BooleanSupplier cancelled) throws IOException {
        if (!FileDigests.read(evidence.stdout(), cancelled).equals(evidence.stdoutDigest()) ||
                !FileDigests.read(evidence.stderr(), cancelled).equals(evidence.stderrDigest())) {
            throw new IOException("strict checker evidence changed after validation: " + evidence.directory());
        }
    }
}
