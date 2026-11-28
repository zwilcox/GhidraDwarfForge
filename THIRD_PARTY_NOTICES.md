# Third-party notices

GhidraDwarfForge is licensed under the MIT License in `LICENSE`. That license
applies to project-authored work. The dependencies listed below retain their
upstream licenses.

## Host-provided dependencies

The extension includes its Java DWARF writer and the project’s Linux and Windows
validator supervisors. The supervisor sources are included under
`native/supervisor/` in the release bundle.

### Ghidra

Ghidra 12.2 is required to build and run this extension but is not
redistributed by GhidraDwarfForge. Ghidra is licensed under the Apache License
2.0: <https://github.com/NationalSecurityAgency/ghidra>.

### Java Native Access

GhidraDwarfForge uses the JNA 5.14.0 classes supplied by Ghidra 12.2 and does
not bundle a private JNA copy. JNA is dual-licensed under Apache License 2.0 or
LGPL 2.1-or-later: <https://github.com/java-native-access/jna>.
