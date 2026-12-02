# Third-party notices

GhidraDwarfForge is licensed under the MIT License in `LICENSE`. That license
applies to project-authored work. The dependencies listed below retain their
upstream licenses.

## Bundled Java decoder

ELF Zstandard debug sections are decoded with Airlift aircompressor 2.0.3.
Its Java classes are included in the extension JAR. Its Apache License 2.0
and upstream notices are included at `META-INF/aircompressor/` in that JAR.
[Upstream source](https://github.com/airlift/aircompressor/tree/2.0.3)

## Host-provided dependencies

The extension JAR contains the Java DWARF writer and the Java validator process
supervisor for Linux and Windows. Its corresponding Java source archive is in `lib/`.

### Ghidra

Ghidra 12.2 is required to build and run this extension but is not
redistributed by GhidraDwarfForge. Ghidra is licensed under the Apache License
2.0: <https://github.com/NationalSecurityAgency/ghidra>.

### Java Native Access

GhidraDwarfForge uses the JNA 5.14.0 classes supplied by Ghidra 12.2 and does
not bundle a private JNA copy. JNA is dual-licensed under Apache License 2.0 or
LGPL 2.1-or-later: <https://github.com/java-native-access/jna>.
