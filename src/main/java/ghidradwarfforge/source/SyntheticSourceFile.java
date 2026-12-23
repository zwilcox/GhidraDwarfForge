package ghidradwarfforge.source;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

import ghidradwarfforge.output.FileSystemPaths;

/** Deterministic UTF-8/LF synthetic source and its function line boundaries. */
public record SyntheticSourceFile(byte[] utf8, List<FunctionLines> functions,
        List<SourceLine> mappedLines, List<FunctionTokens> functionTokens) {
    /** Legacy manually assembled sources have unavailable token provenance. */
    public SyntheticSourceFile(byte[] utf8, List<FunctionLines> functions,
            List<SourceLine> mappedLines) {
        this(utf8, functions, mappedLines, List.of());
    }

    /** Per-function token rows before synthetic declaration rows are merged. */
    public record FunctionTokens(String name, long address, List<SourceLine> lines) {
        public FunctionTokens {
            if (name == null || name.isBlank() || lines == null) {
                throw new IllegalArgumentException("invalid function token evidence");
            }
            lines = List.copyOf(lines);
        }
    }

    public record FunctionText(String name, long address, String c,
            String failureDiagnostic, List<RelativeLine> mappedLines, String omissionDiagnostic) {
        public FunctionText(String name, long address, String c, String failureDiagnostic) {
            this(name, address, c, failureDiagnostic, List.of(), null);
        }

        public FunctionText(String name, long address, String c, String failureDiagnostic,
                List<RelativeLine> mappedLines) {
            this(name, address, c, failureDiagnostic, mappedLines, null);
        }

        public static FunctionText omitted(String name, long address, String diagnostic) {
            return new FunctionText(name, address, null, null, List.of(), diagnostic);
        }

        public FunctionText {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException("invalid synthetic-source function");
            }
            if ((c == null ? 0 : 1) + (failureDiagnostic == null ? 0 : 1) +
                    (omissionDiagnostic == null ? 0 : 1) != 1) {
                throw new IllegalArgumentException(
                    "exactly one of C text, failure or intentional omission is required");
            }
            if (omissionDiagnostic != null && omissionDiagnostic.isBlank()) {
                throw new IllegalArgumentException("source omission diagnostic must not be blank");
            }
            mappedLines = List.copyOf(mappedLines);
            if (c == null && !mappedLines.isEmpty()) {
                throw new IllegalArgumentException("unavailable source cannot map executable lines");
            }
        }
    }

    public record RelativeLine(int line, List<Long> addresses) {
        public RelativeLine {
            if (line < 1 || addresses.isEmpty()) {
                throw new IllegalArgumentException("invalid relative source mapping");
            }
            addresses = addresses.stream().distinct().sorted(Long::compareUnsigned).toList();
        }
    }

    public record SourceLine(int line, List<Long> addresses) {
        public SourceLine {
            addresses = List.copyOf(addresses);
        }
    }

    /** The declaration line holds the function's name. It is zero if the text does not show it clearly. */
    public record FunctionLines(String name, long address, int startLine, int endLine,
            boolean decompiled, String failureDiagnostic, String omissionDiagnostic, int declarationLine) {
        public FunctionLines {
            if (decompiled ? failureDiagnostic != null || omissionDiagnostic != null :
                    (failureDiagnostic == null) == (omissionDiagnostic == null)) {
                throw new IllegalArgumentException("inconsistent synthetic-source disposition");
            }
            if (omissionDiagnostic != null && omissionDiagnostic.isBlank()) {
                throw new IllegalArgumentException("source omission diagnostic must not be blank");
            }
            if (declarationLine != 0 && (!decompiled || declarationLine < startLine || declarationLine > endLine)) {
                throw new IllegalArgumentException("declaration line is outside the function's source");
            }
        }

        public FunctionLines(String name, long address, int startLine, int endLine,
                boolean decompiled, String failureDiagnostic, String omissionDiagnostic) {
            this(name, address, startLine, endLine, decompiled, failureDiagnostic, omissionDiagnostic, 0);
        }

        public FunctionLines(String name, long address, int startLine, int endLine,
                boolean decompiled, String failureDiagnostic) {
            this(name, address, startLine, endLine, decompiled, failureDiagnostic, null);
        }
    }

    public SyntheticSourceFile {
        utf8 = utf8.clone();
        functions = List.copyOf(functions);
        mappedLines = List.copyOf(mappedLines);
        functionTokens = List.copyOf(functionTokens);
    }

    @Override
    public byte[] utf8() {
        return utf8.clone();
    }

    ByteBuffer utf8View() {
        return ByteBuffer.wrap(utf8).asReadOnlyBuffer();
    }

    public static SyntheticSourceFile build(String programName, String language,
            List<FunctionText> input) {
        List<FunctionText> ordered = new ArrayList<>(input);
        ordered.sort(Comparator.comparing(FunctionText::address, Long::compareUnsigned)
            .thenComparing(FunctionText::name));
        StringBuilder source = new StringBuilder();
        source.append("/*\n")
            .append(" * Synthetic source reconstructed by GhidraDwarfForge.\n")
            .append(" * This is decompiler output, not recovered original source.\n")
            .append(" * Program: ").append(commentText(programName)).append("\n")
            .append(" * Ghidra language: ").append(commentText(language)).append("\n")
            .append(" */\n\n");
        int line = 8;
        List<FunctionLines> boundaries = new ArrayList<>();
        List<SourceLine> sourceLines = new ArrayList<>();
        List<FunctionTokens> tokens = new ArrayList<>();
        for (FunctionText function : ordered) {
            int startLine = line;
            List<SourceLine> tokenLines = new ArrayList<>();
            boolean decompiled = function.c() != null;
            String text;
            if (decompiled) {
                text = normalizeC(function.c());
            }
            else if (function.omissionDiagnostic() != null) {
                text = "/* Synthetic source intentionally omitted for " + commentText(function.name()) +
                    " at 0x" + Long.toHexString(function.address()) + ": " +
                    commentText(function.omissionDiagnostic()) + " */\n";
            }
            else {
                text = "/* Decompilation unavailable for " + commentText(function.name()) +
                    " at 0x" + Long.toHexString(function.address()) + ": " +
                    commentText(function.failureDiagnostic()) + " */\n";
            }
            source.append(text);
            int textLines = countNewlines(text);
            line += textLines;
            var declaration = decompiled ? declaration(text, function.name()) : null;
            int declarationLine = declaration == null ? 0 : startLine + declaration.line() - 1;
            boundaries.add(new FunctionLines(function.name(), function.address(), startLine,
                line - 1, decompiled, function.failureDiagnostic(), function.omissionDiagnostic(), declarationLine));
            if (decompiled) {
                for (RelativeLine mapping : function.mappedLines()) {
                    if (mapping.line() <= textLines) {
                        SourceLine token = new SourceLine(startLine + mapping.line() - 1,
                            mapping.addresses());
                        sourceLines.add(token);
                        tokenLines.add(token);
                    }
                }
                // The line machine selects the earliest row for each address.
                // A newly recognized split name must not hide an existing token at entry.
                if (declaration != null && (!declaration.split() || tokenLines.stream()
                        .noneMatch(token -> token.addresses().contains(function.address())))) {
                    sourceLines.add(new SourceLine(declarationLine, List.of(function.address())));
                }
            }
            tokens.add(new FunctionTokens(function.name(), function.address(), tokenLines));
            source.append('\n');
            line++;
        }
        return new SyntheticSourceFile(source.toString().getBytes(StandardCharsets.UTF_8),
            boundaries, mergeSourceLines(sourceLines), tokens);
    }

    private record Declaration(int line, boolean split) { }

    /**
     * Only a unique declarator in the signature can supply an entry row.
     * Keep physical newlines across comments and parameter lists so a split
     * declarator maps to the name, even when the opening parenthesis comes later.
     */
    private static Declaration declaration(String text, String functionName) {
        var code = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (text.startsWith("//", i)) {
                int end = text.indexOf('\n', i + 2);
                if (end < 0) break;
                i = end;
                c = '\n';
            }
            else if (text.startsWith("/*", i)) {
                int end = text.indexOf("*/", i + 2);
                if (end < 0) return null;
                code.append(' ');
                for (; i < end; i++) {
                    if (text.charAt(i) == '\n') code.append('\n');
                }
                i = end + 1;
                continue;
            }
            else if (c == '"' || c == '\'') {
                code.append(' ');
                while (++i < text.length() && text.charAt(i) != c) {
                    if (text.charAt(i) == '\\') i++;
                    if (i < text.length() && text.charAt(i) == '\n') code.append('\n');
                }
                if (i >= text.length()) return null;
                continue;
            }
            if (c == '{') break;
            code.append(c);
        }
        int start = maskParameterLists(code);
        if (start < 0) return null;
        var declarator = Pattern.compile("(?<![A-Za-z0-9_$])" + Pattern.quote(functionName) + "\\s*\\(");
        var match = declarator.matcher(code).region(start, code.length());
        if (!match.find()) return null;
        int line = 1 + countNewlines(code.substring(0, match.start()));
        var declaration = new Declaration(line, match.group().indexOf('\n') >= 0);
        return match.find() ? null : declaration;
    }

    // In int (*factory(int n))(int), the outer pair groups the declarator.
    // Walk from the outside in so a callback or expression inside a parameter
    // list stays hidden even if it contains a pointer declarator of its own.
    private static int maskParameterLists(StringBuilder code) {
        var openings = new ArrayDeque<Integer>();
        int[] closing = new int[code.length()];
        int start = 0;
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == '(') openings.push(i);
            if (c == ')') {
                if (openings.isEmpty()) return -1;
                closing[openings.pop()] = i;
            }
            if (c == ';' && openings.isEmpty()) start = i + 1;
        }
        if (!openings.isEmpty()) return -1;
        for (int i = start; i < code.length(); i++) {
            if (code.charAt(i) != '(') continue;
            int end = closing[i];
            char first = nextNonSpace(code, i + 1);
            char suffix = nextNonSpace(code, end + 1);
            if ((first == '*' || first == '&') && (suffix == '(' || suffix == '[')) continue;
            while (++i < end) {
                if (code.charAt(i) != '\n') code.setCharAt(i, ' ');
            }
        }
        return start;
    }

    private static char nextNonSpace(StringBuilder code, int index) {
        while (index < code.length() && Character.isWhitespace(code.charAt(index))) index++;
        return index == code.length() ? '\0' : code.charAt(index);
    }

    private static List<SourceLine> mergeSourceLines(List<SourceLine> input) {
        Map<Integer, List<Long>> merged = new TreeMap<>();
        for (SourceLine sourceLine : input) {
            merged.computeIfAbsent(sourceLine.line(), ignored -> new ArrayList<>())
                .addAll(sourceLine.addresses());
        }
        return merged.entrySet().stream()
            .map(entry -> new SourceLine(entry.getKey(), entry.getValue().stream()
                .distinct().sorted(Long::compareUnsigned).toList()))
            .toList();
    }

    public void writeAtomically(Path output) throws IOException {
        Path target = FileSystemPaths.resolveLeaf(output, "source output path");
        Path parent = target.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw new IOException("source output directory does not exist: " + parent);
        }
        Path temporary = Files.createTempFile(parent, ".ghidra-dwarf-forge-source-", ".tmp");
        boolean moved = false;
        try {
            Files.write(temporary, utf8);
            try {
                Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            }
            catch (AtomicMoveNotSupportedException unsupported) {
                throw new IOException("output filesystem does not support atomic replacement",
                    unsupported);
            }
            moved = true;
        }
        finally {
            if (!moved) {
                Files.deleteIfExists(temporary);
            }
        }
    }

    private static String normalizeC(String value) {
        String normalized = value.replace("\r\n", "\n").replace('\r', '\n');
        int end = normalized.length();
        while (end > 0 && (normalized.charAt(end - 1) == '\n' ||
                normalized.charAt(end - 1) == ' ' || normalized.charAt(end - 1) == '\t')) {
            end--;
        }
        return normalized.substring(0, end) + "\n";
    }

    private static String commentText(String value) {
        if (value == null || value.isBlank()) {
            return "<unavailable>";
        }
        return value.replace("*/", "* /").replace('\r', ' ').replace('\n', ' ');
    }

    private static int countNewlines(String value) {
        int result = 0;
        for (int index = 0; index < value.length(); index++) {
            if (value.charAt(index) == '\n') {
                result++;
            }
        }
        return result;
    }
}
