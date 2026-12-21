# PDB writer design

**PRESENT.** This is the Track A design for the Java PDB writer in [#261](https://github.com/zwilcox/GhidraDwarfForge/issues/261), from the M0 prototype in [#262](https://github.com/zwilcox/GhidraDwarfForge/issues/262). Milestones M1 to M8 are in place. The table below lists what each adds, [What the writer writes now](#what-the-writer-writes-now) gives the evidence for each, [Variable locations](#variable-locations) gives the rules for each kind of variable storage, and [Limits](#limits) collects what is still UNVERIFIED or UNCERTAIN. The writer lives in `ghidradwarfforge.pdb`. It reads the neutral export model and the PE writer context defined by the M0 contract in [#263](https://github.com/zwilcox/GhidraDwarfForge/issues/263), and depends on no Ghidra, `elf`, `dwarf` or `encoding` class. Its tests construct the model directly and run in `src/portableTest`.

Linked GitHub Actions runs record the evidence when it was written. GitHub keeps their logs and artifacts for 90 days; after that, the commits and the tests named here are the lasting record.

## M0 prototype evidence

**HISTORICAL, CONFIRMED on hosted runners.** `src/test/pdb/prototype/build_prototype.py` compiles a freestanding C fixture with clang and lld-link on Linux for x64 and ARM64. It then derives the PDBs below from lld's own PDB by editing it in place. The line records name a synthetic `fixture.dbg.c` at remapped lines, the MD5 file checksum is the synthetic file's, and the recorded source path changes. Every stream keeps its size. `windbg_checks.py` runs each scenario as one `cdb` session against the running fixture. A required scenario passes only when the session shows the expected source line, prints the breakpoint's end marker and `cdb` exits with 0. `test_windbg_checks.py` replays a recorded x64 transcript, complete, cut short and with a nonzero exit, to check that grading. The PDB prototype workflow ran both on push to a `work/pdb-*` branch until #191 A19 retired it. CI's extension build now runs `test_windbg_checks.py`, and the five compiler-reference workflows and the `pdb-cdb` job check PDBs in cdb. None of it is part of the extension.

Each session runs from the results directory with the `_NT_` path variables cleared. It uses the scenario's symbol path, and a source path only where the scenario sets one:

```
cdb -G -lines -y <scenario> [-srcpath <sources>] -c "$<script" <scenario>\fixture.exe
  !sym noisy; .sympath <scenario>; [.srcpath <sources>]; .reload /f <module>.exe; lm v m <module>
  ln <module>+<rva>; x <module>!*
  bp <module>+<rva> "ln @$ip; lsa @$ip; k; dv /t /v; dt <module>!point; q"; g
```

`<rva>` is the address of fixture.c line 7, the first statement of `scale`, which the synthetic file has at line 22. `<module>` is `fixture`, or `renamed` for the images whose CodeView record names `renamed.pdb`. Run [47687288758](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47687288758) at `6091c112` recorded these answers. Each job's `pdb-prototype-windbg-*` artifact keeps the full session logs:

| Question | Answer | Output on x64 and ARM64 |
| --- | --- | --- |
| Does WinDbg break in the function and show the synthetic line? | **CONFIRMED.** Private symbols load. The breakpoint shows the synthetic file at line 22 with its text, the stack, three locals with types, and the `point` layout. | `fixture  C (private pdb symbols)`, then `.../fixture.dbg.c(22)`, `>   22:     total = p->x * factor;`, `struct point * p = ...`, `int factor = 0n5` |
| Is `cdb` available on `windows-2025`? | **CONFIRMED,** preinstalled. | `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`, version 10.0.26100.9457 AMD64 |
| Is `cdb` available on `windows-11-arm`? | **CONFIRMED,** preinstalled; no SDK install is needed. | `C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe`, version 10.0.26100.6584 ARM64 |
| Does a PE with no debug directory load the PDB? | **CONFIRMED.** An ordinary `.reload /f` finds `<module>.pdb` on the symbol path and loads it as unmatched, with private symbols and lines. `.reload /i` and `.symopt+0x40` also load it. | `fixture.exe missing debug info.  Searching for pdb anyway`, `fixture - private symbols & lines`, `...\fixture.pdb - unmatched` |
| Does an NB10 image match a PDB 7.00 file by signature and age? | **CONFIRMED.** The PDB info stream holds the NB10 signature and age. With a different signature, nothing loads. | `fixture  C (private pdb symbols)`; with the wrong signature, `fixture.pdb - mismatched pdb` and `fixture - no symbols loaded` |
| Does an RSDS image reject a PDB with another GUID? | **CONFIRMED.** | `fixture.pdb - mismatched pdb`, `Couldn't load mismatched pdb` |
| What happens when the source differs from the recorded checksum? | **CONFIRMED for cdb:** an edited file with the same line count is displayed with no warning. **UNVERIFIED:** whether the WinDbg GUI warns. | `>   22:     total = p->x * factor;` with no checksum message |
| Is a `yaml2pdb` PDB usable? | **No.** LLVM 18's `yaml2pdb` writes no section contributions, section map, section header stream, publics or globals. Only public symbols load, `ln` finds no source and locals need private symbols. | `fixture - public symbols & lines`, `Private symbols (symbols.pri) are required for locals.` |

The writer also depends on how WinDbg finds the PDB and the source:

| Question | Answer | Output on x64 and ARM64 |
| --- | --- | --- |
| Which PDB file does WinDbg look up for an image with a CodeView record? | **CONFIRMED:** the leaf name recorded in the RSDS or NB10 record. The module's own name is not tried, and cdb names the module after the recorded leaf. | NB10 record naming `renamed.pdb` beside `fixture.pdb`: `...\renamed.pdb - file not found`, `no symbols loaded`. With `renamed.pdb` present: `ModLoad: ... renamed.exe`, `renamed  C (private pdb symbols)`. RSDS behaves the same. |
| Is the source found beside the PDB with no source path? | **No.** It is found only at the path the PDB records. With a Linux absolute path or a bare file name recorded, `ln` shows the recorded name and `lsa` shows nothing, although `fixture.dbg.c` is beside the PDB. | `Source search path is: <empty>`, `fixture.dbg.c(22)`, no source lines |
| Is the source found at the recorded Windows path? | **CONFIRMED,** with no source path set. | `D:\a\...\fixture.dbg.c(22)`, `>   22:     total = p->x * factor;` |
| Does a source path find it? | **CONFIRMED.** `.srcpath <directory>` finds `fixture.dbg.c` in that directory when the PDB records a Linux absolute path, and when it records only the file name. | `>   22:     total = p->x * factor;` |

Track B chooses the recorded string, and the writer records exactly the name it is given. The [export contract](PE-PDB-CONTRACT.md) ([#263](https://github.com/zwilcox/GhidraDwarfForge/issues/263)) records each source's published leaf name, such as `probe.pdb.c`, so the PDB doesn't depend on the directory or host that exported it. A session sets `.srcpath+ <directory of the source>`, which the last row above confirms. The PDB file takes the leaf name recorded in the image's CodeView record, and the module stem only when there is none.

## Streams and records by milestone

Each milestone adds to the streams of the previous one. lld's PDB for the fixture is the reference. It has 15 streams, and by M4 the writer emits the same kinds of stream.

| Milestone | Streams and records |
| --- | --- |
| M1 [#264](https://github.com/zwilcox/GhidraDwarfForge/issues/264) | MSF 7.00 superblock with 4096-byte blocks, both free page maps and the stream directory. Stream 0 is empty. PDB info stream: version VC70, signature, age, GUID, the named stream map (`/LinkInfo`, `/names`) and the VC140 feature code. Empty TPI and IPI streams with headers. A DBI header carrying the machine and the same age, with empty substreams. An empty `/names` table. |
| M2 [#266](https://github.com/zwilcox/GhidraDwarfForge/issues/266) | DBI module info for one module per source module plus `* Linker *`, section contributions, the section map, file info and the optional debug header. The section header stream copies the original 40-byte headers. Symbol record stream. Publics stream with `S_PUB32`, its hash table and address map. Globals stream with `S_PROCREF`, `S_LPROCREF`, `S_GDATA32` and `S_LDATA32` and its hash table. Each module stream starts with the C13 signature and holds `S_OBJNAME`, `S_COMPILE3` and `S_GPROC32` or `S_LPROC32` through `S_END`, with parent, end and next offsets. Addresses are section and offset from the caller's section table. |
| M3 [#268](https://github.com/zwilcox/GhidraDwarfForge/issues/268) | TPI records from `LF_POINTER` to `LF_ARGLIST`, with forward references and later definitions. IPI `LF_FUNC_ID`, `LF_STRING_ID` and `LF_BUILDINFO`. TPI and IPI hash streams with hash values, index offsets and an empty adjuster table. `S_UDT` in globals, and each procedure's type index. |
| M4 [#270](https://github.com/zwilcox/GhidraDwarfForge/issues/270) | `DEBUG_S_FILECHKSMS` and `DEBUG_S_LINES` in each module's C13 data, the `/names` strings and hash table, and DBI file info listing each module's sources. Several sources per module, and a line at several disjoint ranges. |
| M5 [#272](https://github.com/zwilcox/GhidraDwarfForge/issues/272) | `S_FRAMEPROC`, `S_LOCAL` with `S_DEFRANGE_REGISTER`, `S_DEFRANGE_FRAMEPOINTER_REL`, `S_DEFRANGE_REGISTER_REL` and `S_DEFRANGE_SUBFIELD_REGISTER` with gaps, `S_BLOCK32` and function-scope `S_LDATA32`. The AMD64 register table. |
| M6 [#274](https://github.com/zwilcox/GhidraDwarfForge/issues/274) | x86 frame data records, in `DEBUG_S_FRAMEDATA`'s record format, in the frame data stream named in the optional debug header. `S_REGREL32`, and on x86 `S_BPREL32`, for variables whose location holds for the whole function, parameters first, in scopes where MSVC's order allows them. x86 and ARM64 register tables and machine types. |
| M7 [#276](https://github.com/zwilcox/GhidraDwarfForge/issues/276) | C++ class, base, virtual table, nested type, static member and member function records, `LF_MFUNC_ID`, and unique names. |
| M8 [#278](https://github.com/zwilcox/GhidraDwarfForge/issues/278) | Register tables and machine types for ARM32, MIPS, PowerPC and SH4. |

## What the writer writes now

**PRESENT, M1 ([#264](https://github.com/zwilcox/GhidraDwarfForge/issues/264)).** `PdbWriter.write` given a `PdbContent` with only an identity and machine, and no sections, modules or symbols, writes the M1 row above:
- the MSF container, with 4096-byte blocks, both free page maps at every 4096-block interval, and the stream directory with its block map;
- stream 0 empty, then the PDB info stream, empty TPI and IPI streams, the DBI header with the same age, an empty `/LinkInfo` and an empty `/names` table.

`PdbIdentity` takes the 16 GUID bytes as they appear on the wire, an unsigned 32-bit age of at least 1, and the info stream's signature.

`PdbWriterTest` covers the following, with `llvm-pdbutil` required on hosted Linux runners:
- each encoding, and a second write giving the same bytes;
- identity validation;
- streams that cross a free page map interval;
- `llvm-pdbutil dump` of the summary, streams, string table, modules, files, types, ids, globals and publics, which reads back the GUID and age, names the info and `/names` streams and reports no error.

`PdbPackageBoundaryTest` keeps the package free of Ghidra and of the project's other packages. The sources are classified as binary correctness in `critical-sources.json`, and `mutation-check.py` has 22 mutants for them, each detected by a JUnit assertion.

**PRESENT, M2 ([#266](https://github.com/zwilcox/GhidraDwarfForge/issues/266)).** `PdbWriter.write(content)` writes the M2 row above from a `PdbContent`. The content holds:
- the caller's identity, the COFF machine and the preferred image base;
- the image's sections as `PdbSection`s, each with its original 40-byte header, which the section header stream copies unchanged;
- modules with their procedures and fixed-address variables;
- public symbols.

Addresses are preferred-image virtual addresses. `SectionTable` turns each into a one-based section number and an offset, as the contract's rebasing example does. It rejects an address outside every section, a procedure that runs past its section's end, and overlapping sections. Until M3 writes type records, a procedure or variable takes a built-in type index or none. The constructors without a type argument mean none.

Each module stream holds `S_OBJNAME`, `S_COMPILE3`, then each procedure's `S_GPROC32` or `S_LPROC32` through `S_END`, then `S_LDATA32` for each variable without external linkage. The globals stream refers to each procedure with `S_PROCREF` or `S_LPROCREF` and holds the variables' `S_GDATA32` and `S_LDATA32`. The publics stream holds `S_PUB32` with its address map.

On AMD64, `S_COMPILE3`'s version string is `GhidraDwarfForge CodeView compatible with clang`; on every other machine it is `GhidraDwarfForge`, and `LF_BUILDINFO` names the producer `GhidraDwarfForge` everywhere. WinDbg decides from that string how to read a parameter that is an aggregate passed by value. If `clang` is a separate, lowercase, space-delimited word of the string, cdb takes the parameter's type and location as describing the object, as clang's records and the writer's do. Otherwise, on x64, cdb shows an aggregate that the ABI passes by reference (one not 1, 2, 4 or 8 bytes long) as a pointer to it, and it reads the object's first bytes as that pointer. Neither the language nor the version numbers matter. **CONFIRMED** with cdb on `windows-2025` x64:
- In runs [49010673936](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49010673936), [49010923643](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49010923643) and [49011230594](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49011230594), only this string changed in otherwise identical PDBs. The writer's, lld's and clang 23.1.7's PDBs each flipped between the two readings with it. With the clang reading, `S_DEFRANGE_REGISTER_REL` at entry and `S_DEFRANGE_REGISTER_REL_INDIR` after the spill gave the object's correct values. The strings `Clang`, `clangx`, `clang-compatible` and `(CodeView for clang)` don't count.
- In run [49011352976](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49011352976), this string passed #291's strict comparison on its MSYS2 clang 23.1.7 fixture.

UNVERIFIED: whether cdb treats ARM64's by-reference aggregates, those over 16 bytes, the same way. No probe has covered them, so the label stays on AMD64, where the evidence is.

Both hash tables use LLVM's bucket count. The reference reader searches a bucket in order and stops at the first name that compares above the one it wants. Its comparison puts shorter names first, then compares two ASCII names without case and any other pair byte by byte. Within a bucket, records are sorted by that comparison and then by record offset, as LLVM sorts them. ASCII names that differ only in case go in byte order instead; the reader returns the first of them either way.

Between ASCII names and other names of one length the comparison isn't transitive. In bucket 60, `azkkvkbo` sorts before `Bjscwfzj` without case, `Bjscwfzj` before `Zépjvvz` by bytes, and `Zépjvvz` before `azkkvkbo`. In every order of those three, the search stops before one of them. So in a mixed bucket:
- ASCII names keep their sorted order, and other names keep theirs;
- each other name goes right after the last ASCII name that compares below it.

The search then finds every ASCII name. It misses another name only when that name and two ASCII names form such a cycle. Java's sort would reject that comparison, and LLVM's sort leaves the order unspecified.

A symbol record longer than LLVM's `MaxRecordLength`, 0xff00 bytes, is rejected; its 16-bit length field couldn't hold one much longer. A PDB holds at most 65,523 modules, so module streams and an ownership stream after them stay below stream 0xffff, which DBI uses to mean no stream.

Two overloads serve the exporter:
- `write(content, cancelled)` asks the supplier before starting, before each module and before assembling the file, and throws `CancellationException` when it returns true.
- `write(content, cancelled, ownership)` adds the caller's marker as the named stream `/GhidraDwarfForge/ownership`, after every other stream, so no other stream changes number. The writer doesn't interpret the marker; its contents are designed in [#267](https://github.com/zwilcox/GhidraDwarfForge/issues/267). A null marker gives exactly the bytes of `write(content, cancelled)`.

`PdbSymbolsTest` covers:
- the symbol records, the globals and publics hash tables and the section map, which match lld's for the prototype fixture;
- the contract's rebasing example, and section and content validation;
- `llvm-pdbutil` listing every symbol and finding each by name, including names that share a bucket;
- the processor name for every machine the contract lists;
- repeated writes, cancellation points and the ownership stream;
- the bucket order: a test-side model of the reference search finds every name in buckets without a cycle, and every ASCII name in a bucket of 64 mixed names whose sort with the reference comparison made Java's sort throw. `llvm-pdbutil` finds all 67 names of that bucket and the cycle;
- the record length limit and the module limit.

**HISTORICAL.** The `pdb-prototype` workflow, retired by #191 A19, compiled the writer. It wrote a PDB for the prototype's matched x64 and ARM64 images from the procedures, variables and publics in lld's PDB. Its required `forge-writer-names` scenario loaded that PDB in cdb and checked four things: `x` lists `entry`, `scale` and `global_counter`; `ln` names `scale`; a breakpoint set by that name stops there; and `k` names it in the top frame. `test_windbg_checks.py` grades a recorded transcript the same way. **CONFIRMED** in [run 47716642143](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47716642143): cdb loaded the writer's PDB with private PDB symbols on x64 and ARM64, and the scenario passed on both. `k` also showed `entry` below `scale`.

Eleven more sources are classified, and `mutation-check.py` has 62 PDB mutants, each detected by a JUnit assertion.

**PRESENT, M3 ([#268](https://github.com/zwilcox/GhidraDwarfForge/issues/268)).** `PdbContent` now carries `PdbTypes`: void, base, pointer and reference, qualified, array, typedef, enum, structure and union, procedure and opaque types, each under a caller's key. Procedures, variables and type names refer to types by key, and null means no type. `TypeTable` gives each key a type index:
- Base types use simple type indices, and a plain pointer to a base type uses the simple pointer modes.
- A pointer, qualifier or signature refers to a structure, union or opaque type through a forward reference, as compilers write them. The definition follows once the current top-level type is done, so types may refer to each other in cycles. An array they refer to before it is complete refers to its elements the same way, so `struct S { S (*p)[2]; }` keeps its member's type whichever type comes first. Otherwise a member or array element held by value refers to the definition itself, and an enum is always written complete.
- Each enumerator is read in its enum's size and signedness. A signed enum's enumerators get signed numeric leaves, so a negative value reads back negative. An unsigned enum's get unsigned leaves, so `0x8000000000000000` and `0xffffffffffffffff` in an 8-byte unsigned enum read back as clang 16 writes them, not as negative numbers.
- Identical records share one index.
- A field list that would exceed the record limit continues through `LF_INDEX`.
- Unnamed structure and union members are flattened into the enclosing type, as compilers write them.
- A type that contains itself by value, or an unnamed member that isn't a structure or union, is rejected.
- A type is rejected if building it needs more than 256 types at once, through typedefs, pointers, qualifiers, arrays, members or signatures. A deep but acyclic model then fails with a diagnostic instead of exhausting the Java stack. The tests check every recursive path at that depth on half of HotSpot's default thread stack.

The TPI stream holds `LF_POINTER`, `LF_MODIFIER`, `LF_ARRAY`, `LF_STRUCTURE`, `LF_UNION`, `LF_ENUM`, `LF_FIELDLIST`, `LF_BITFIELD`, `LF_PROCEDURE` and `LF_ARGLIST`. The IPI stream holds `LF_FUNC_ID` for each function with a signature, and `LF_STRING_ID` and `LF_BUILDINFO` for each module. Both streams have hash streams with the reference hash values, index offsets at the first record and at each 8 KiB crossing, and an empty adjuster table. As LLVM's `hashTypeRecord` does, a structure, union or enum definition is hashed by its name, or by its unique name when it is scoped. A forward reference, an anonymous type with a unique name and every other record are hashed by their bytes. The globals stream gains `S_UDT` for each named type and typedef, and each procedure, variable and `S_UDT` record carries its type index.

A procedure also has a `Scope`, which lists its parameters and locals in order. Each `Local` has a name, a type key and a parameter flag. It becomes an `S_LOCAL` record between the procedure record and its `S_END`, with no location, so a debugger can list the variable and its type but can't show its value. A parameter may be unnamed: as clang writes one, its `S_LOCAL` keeps its type and position under an empty name. An unknown type key is rejected.

`ghidradwarfforge.pdbmodel.PdbTypeMapper` builds `PdbTypes` from a program's `ProgramTypeModel`. Each node of the type graph becomes one PDB type with the same key, in graph order, and signatures with the same shape share one procedure type. Where CodeView can't express a node exactly, the mapper keeps its name and size. For example, a floating type whose value is narrower than its storage, such as an x87 extended value padded to 12 or 16 bytes, becomes an opaque type of its full size. An array of it keeps its stride, which CodeView's 10-byte 80-bit type would lose; clang 16 writes `__float128` for a 16-byte one and no type for a 12-byte one. It and its two package-private helpers are the writer's only classes that depend on the project's other packages, which is why they sit outside `ghidradwarfforge.pdb`. `PdbClassLayouts` joins Ghidra's class types to the original image's Microsoft RTTI by unambiguous qualified name. `PdbMemberFunctions` makes a function a member function only when a saved class method and an original decorated export agree on its class and entry address. On x86, the one target where the compiler's default has its own CodeView convention, the mapper writes every named convention and writes Ghidra's `default` as the compiler's default. On other targets it names only conventions Ghidra marks as non-default, and writes a member function's `__thiscall` as the default.

`PdbTypesTest` and `PdbTypeMapperTest` compare with clang 16 and lld 18 PDBs of `src/test/pdb/types/types.c` on x86_64 and i686, and of `unique.cpp` for unique names:
- `TypeLayouts`, a test-side reader of `llvm-pdbutil dump -types`, prints each type's members, offsets, sizes and bit positions; the writer's layouts equal the `.layout` files from clang's PDBs;
- records without type indices match clang byte for byte, and definitions match apart from their field list's index;
- the TPI and IPI hash streams and index offsets match the reference PDBs;
- recursive and mutually recursive structures, anonymous members, same-named types in different scopes and a field list that needs continuation records;
- procedures' variables, including an unnamed parameter and an untyped local, are written in order before the `S_END` the procedure record points to;
- `llvm-pdbutil` reads types and ids with no errors, and the output is deterministic.

In the hosted check, the writer's PDB for the prototype also carries `fixture.c`'s types and lld's parameters and locals. The names scenario lists the functions with `x /f /v`, and it requires `x` to print `scale (struct point *, int)` and `entry (void)`. It also requires `dt fixture!point` to show `x`, `y` and `next` at offsets 0, 4 and 8 as `Int4B`, `Int4B` and `Ptr64 point`. With the M2 writer, `dt` found no `point`. **CONFIRMED** in [run 47718202455](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47718202455) on x64 and ARM64.

cdb's `x` builds a function's parameter list from its parameters' `S_LOCAL` records, not from its `LF_PROCEDURE`. In [run 47717666934](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47717666934), with type records but no parameter records, `x` printed `scale (void)` for the writer's PDB, while lld's PDB gave `scale (struct point *, int)`. In [run 47718501389](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47718501389) of a later branch, the writer's PDB had parameter records, some without locations, and `x` printed the signature on x64 and ARM64. **CONFIRMED** on both machines. That's why parameter records come with the types.

The TPI and IPI hash streams follow the module streams, so a PDB now holds at most 65,521 modules. Five more sources are classified, and `mutation-check.py` has 108 PDB mutants.

**PRESENT, M4 ([#270](https://github.com/zwilcox/GhidraDwarfForge/issues/270)).** A module now lists its source files and its lines:
- `SourceFile(name, kind, checksum)` gives the name to record and the caller's checksum kind (none, MD5, SHA-1 or SHA-256) and bytes. Names must be unique within a module.
- `Line(file, number, start, end)` maps the half-open address range [start, end) to a line of one of the module's files. Several `Line`s may name the same line, so one source line can map to discontiguous code.
- A `Procedure` can list separated ranges for the rest of a discontiguous body.

`LineRecords` checks the lines:
- every line names a known file;
- no two lines overlap;
- no two ranges of a module's procedures overlap, as no two Ghidra function bodies do;
- each range lies inside one range of a procedure in the same module.

The lines and the procedure ranges are each sorted once and walked together, so the work grows with their number. In Track B's measurement of the first version, which searched every range for each line, 64,000 functions with eight lines each took 28 s to check and write. The current version takes under half a second. The writer asks `cancelled` before each procedure, each line and each run of lines as well as before each module, because an export can put every procedure in one module.

Lines are sorted by address and cut into runs at each gap and at each change of procedure range. Adjacent rows with the same file and line become one entry. Each module stream then holds, after its symbols, one `DEBUG_S_LINES` subsection per run and a `DEBUG_S_FILECHKSMS` subsection, in lld's order. A module without files writes neither. The file names go into `/names` with its hash table, and the DBI file info lists each module's files. A separated range becomes an `S_SEPCODE` and its own `S_END`, right after its procedure's `S_END` at the module's top level, where Microsoft's PDBs put it. Its parent pointer is 0, and it names its procedure by the procedure's address. It also has a section contribution of its own, so an address lookup reaches the module's lines. The procedure's variables stay inside the procedure.

`PdbLinesTest` compares with clang 16 and lld 18 on `src/test/pdb/lines/lines.c` and its two headers:
- The line and checksum subsections match lld's byte for byte, apart from the `/names` offsets.
- `llvm-pdbutil dump -l` lists exactly the model's address and line pairs.
- A reader independent of the writer looks up every byte of `.text`. A mapped address finds the model's line and no other, and an unmapped address finds none.
- No record exists for a line the model didn't map. A file without lines is still listed, and a module without files has no line information.
- Separated code follows its procedure at the top level and has its own section contribution.
- Content the records can't express is rejected, and the output is deterministic.

LLVM 18 doesn't decode `S_SEPCODE`'s fields. The writer follows `SEPCODESYM` in Microsoft's `cvinfo.h`, and only the test's reader checks the fields. Its placement follows two sources:
- In [Microsoft's PDB sources](https://github.com/microsoft/microsoft-pdb/blob/master/PDB/dbi/mod.cpp), the linker's `EnterLevel` sets each scope's parent pointer to the scope that encloses it.
- A [parser of a Microsoft-built PDB](https://auscitte.github.io/posts/Code-Fragments-With-Pdbparse) finds each `S_SEPCODE` right after its procedure's `S_END`.

Track B checked the placement on hosted x64 cdb with a fixture whose procedure has a hot range at RVA `0x1020` and a separated range at `0x1040`, with another function between them:
- **HISTORICAL**, [run 47852223007](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47852223007): with `S_SEPCODE` nested inside its procedure, cdb showed the right line in the separated range, but `ln` and `k` named the intervening function, `gap_control+0x1d`. All four values of the two flag bits gave the same result.
- **CONFIRMED**, [run 47855741416](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47855741416): with `S_SEPCODE` at the top level and flags 0, cdb stopped at the same address, RVA `0x1045`, and showed line 21. `ln` and the top frame of `k` named `curated_split_body+0x25`.

In the hosted check, the writer's PDB for the prototype also carries lld's line ranges, renumbered for the synthetic source and recorded as `fixture.dbg.c` with its MD5. A second required scenario, `forge-writer-lines`, breaks at the line's address. Like the patched PDBs' scenarios, it requires `lsa` to show `fixture.dbg.c:22` and its text. **CONFIRMED** in [run 47718220309](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47718220309): on x64 and ARM64, cdb showed `fixture.dbg.c:22`, `total = p->x * factor;`. At the breakpoint set by name, the names scenario showed `scale`'s opening line, 19.

One more source is classified, and `mutation-check.py` has 144 PDB mutants.

**PRESENT, M5 ([#272](https://github.com/zwilcox/GhidraDwarfForge/issues/272)).** A `Procedure` now has a `Frame`, and M3's `Scope` and `Local` grow. The earlier constructors remain:
- `Frame(size, calleeSavedBytes, locals, parameters)` becomes `S_FRAMEPROC`. Locals and parameters each name a frame base: none, stack pointer, frame pointer or base pointer. A null frame writes no `S_FRAMEPROC`.
- A `Scope` holds parameters and locals, static variables and nested `Block`s, each block with a half-open range and a scope of its own.
- A `Local` has a name, a type key, a parameter flag, its locations and an optimized-out flag. A local with no locations has no value to show. Only one the caller marks as optimized away carries that flag, and such a local can't have a location.
- A location holds over sorted, disjoint half-open ranges. It is one of four kinds:
  - `InRegister`, written as `S_DEFRANGE_REGISTER`;
  - `FrameRelative`, a signed offset from the frame base for that kind of variable, written as `S_DEFRANGE_FRAMEPOINTER_REL`;
  - `RegisterRelative`, a signed offset from a register, written as `S_DEFRANGE_REGISTER_REL`;
  - `RegisterPiece`, part of the value at a byte offset held in a register, written as `S_DEFRANGE_SUBFIELD_REGISTER`.

A register is its canonical name in the target's Ghidra language plus the bits the value occupies, as the contract has it. `CodeViewRegisters` maps these to CodeView numbers for AMD64, from `cvconst.h`: the general purpose registers and their 32-, 16- and 8-bit parts, AH to DH, R8 to R15 and their parts, ST0 to ST7, XMM0 to XMM15 and YMM0 to YMM15. As in clang, a scalar in an XMM, YMM or ZMM register's low 32, 64 or 128 bits uses the XMM register. `find` and `bits` are public, so an exporter can report a register slice the writer can't express, or one written as a wider register, instead of failing. The table is part of the audited architecture-specific boundary in `architecture-neutrality.sh`.

`LocalRecords` rejects:
- a register without a number;
- a frame-relative location without a frame base for its kind of variable;
- a range outside the procedure's ranges;
- overlapping locations of one variable. Two pieces overlap only if their address ranges meet and they share a byte of the value. A piece covers the value's bytes from its offset, as many as its register's bits fill;
- a block outside its parent, and sibling blocks that overlap;
- unknown types.

A `Scope` refuses a function static flagged as global, so every static is written as `S_LDATA32`.

The records follow clang's order: `S_FRAMEPROC`, then each scope's `S_LOCAL`s with their locations, its statics as `S_LDATA32`, and its `S_BLOCK32`s, each closed by `S_END`. Ranges are joined and split the way LLVM's `encodeDefRange` does: touching ranges merge, gaps are kept while the whole span stays within 0xF000 bytes, and a longer range takes several records.

`PdbLocalsTest` compares with clang 16 and lld 18 PDBs of `src/test/pdb/locals/locals.c` at `-O0` and `-O2`:
- `ProcedureSymbols` numbers the records inside each procedure and names types and scope pointers. It drops what the writer doesn't write: `S_CONSTANT` and the compiler flags in `S_FRAMEPROC`. In that form, `llvm-pdbutil` prints the writer's procedures as it prints lld's, which the `.symbols` files hold.
- Two procedure bodies match lld's bytes, apart from type indices, compiler flags and absolute scope pointers.
- The fixture covers parameters, locals, a function static, nested and sibling scopes that shadow names, a realigned frame, registers and a value split across registers.
- Further tests cover gaps and long ranges, piece offsets, the register table against LLVM's names, the `find` and `bits` queries and every rejection.

In the hosted check, the writer's PDB for the prototype also carries lld's frames, variables and frame-relative locations. On x64 the `forge-writer-lines` scenario also requires `dv` at the breakpoint to show `struct point * p`, `int factor = 0n5` and `int total`. lld's ARM64 PDB places them relative to `ARM64_SP`, and the ARM64 register table comes in M6 ([#274](https://github.com/zwilcox/GhidraDwarfForge/issues/274)). So on ARM64 the writer's PDB declares the variables without locations, and the scenario doesn't check them. **CONFIRMED** in [run 47718501389](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47718501389):
- On x64 at line 22, `dv` showed `p`, `factor = 0n5` and `total` at stack addresses from the writer's frame-relative locations.
- At `scale`'s entry, before the locations' ranges begin, and on ARM64, where there are no locations, cdb showed each variable as `<value unavailable>`. The writer invents no location.

Two more sources are classified, and `mutation-check.py` has 185 PDB mutants.

**PRESENT, M6 ([#274](https://github.com/zwilcox/GhidraDwarfForge/issues/274)).** `PdbContent` now carries x86 frame data, and the writer handles x86 and ARM64 images. The seven-argument constructor remains and gives no frame data.

`FrameData(address, size, parameterBytes, prologueEnd, rows)` describes one function. Its rows hold what a `CallFramePlan` frame's rows hold, each from its address until the next row:
- `FrameRow(address, cfa, cfaOffset, saved, localBytes, realignment)`. The CFA is a register plus an offset. A null register means the debugger has to search for the return address, which clang asks for until a frame pointer holds the CFA.
- Each `SavedRegister` has its offset from the CFA.
- `Realignment(offset, alignment)` records that the stack pointer, `offset` bytes below the CFA, was rounded down to a multiple of `alignment`.

`FrameDataRecords` writes one 32-byte record per row, sorted by address. Each record holds:
- the RVA and the bytes to the function's end;
- the local and parameter bytes;
- 0 for the maximum stack, as LLVM writes it;
- the program's `/names` offset;
- the prologue bytes left;
- 4 bytes per saved register;
- the function-start flag, on each function's first row.

The programs are phrased as LLVM's `X86WinCOFFTargetStreamer` phrases them. `$T0` is where the return address is, so a row after `push ebp; mov ebp, esp` reads `$T0 $ebp 4 + = $eip $T0 ^ = $esp $T0 4 + = $ebp $T0 4 - ^ =`. In a realigned frame `$T1` takes that role and `$T0` is the virtual frame.

The records get their own stream, after the hash streams and before any ownership marker. Slot 9 (`NewFPO`) of the DBI optional debug header names it. Like lld, the writer puts no `DEBUG_S_FRAMEDATA` subsection in the module streams.

`FrameDataRecords` rejects:
- frame data on any machine but x86;
- a function outside the sections, of zero length or overlapping another;
- a prologue ending outside its function;
- a first row that isn't at the function's start;
- rows out of order or outside the function;
- a searching row with a CFA offset or a realignment;
- a CFA less than 4 bytes above its register;
- a saved register less than 8 bytes below the CFA;
- a CFA base or saved register other than the eight full-width general-purpose registers, EAX to EDI. A partial register such as AL would lose the upper bits of the stack address, and a record counts 4 bytes for each saved register. Variable locations can still use the byte and word registers;
- more saved registers or prologue bytes than a record holds;
- a realignment that isn't a power of two from 2 to 2^31, or that starts less than 4 bytes below the CFA.

`CodeViewRegisters` gains the x86 and ARM64 tables. The numbers come from `cvconst.h` and LLVM 18's `CodeViewRegisters.def`, and the names from Ghidra 12.2's `ia.sinc` and `AARCH64instructions.sinc`:
- x86: EAX to EDI with their 16-bit parts, AL to BL and AH to BH, and ST0 to ST7. The low 32, 64 or 128 bits of XMMn, YMMn or ZMMn map to XMM0 to XMM7, since LLVM lists no x86 YMM register.
- ARM64: x0 to x30 and their 32-bit parts W0 to W30; LLVM names X29 and X30 FP and LR. Also xzr and wzr, and sp; CodeView has no WSP. The 128-, 64-, 32-, 16- and 8-bit parts of z0 to z31 map to Q, D, S, H and B.

A variable in the procedure's own scope can become a single record, as MSVC writes it, when its one location holds over exactly the procedure's code:
- a register-relative location becomes `S_REGREL32`;
- on x86, when the variable's frame base is EBP, a frame-relative location becomes `S_BPREL32`. `CodeViewRegisters.framePointerRecord` makes that choice, from the parameters' frame base for a parameter and the locals' for a local. Other frame bases keep `S_LOCAL` and `S_DEFRANGE_FRAMEPOINTER_REL`.

A single record has no parameter flag, so cdb reads these records only in MSVC's order. `LocalRecords.singleRecords` lets a scope have them only when all of these hold:
- the scope's parameters come before its other variables;
- every parameter is a single record;
- the procedure's type has exactly that many parameters and no variable argument list.

Then the parameters come first, followed by the other single records, then the scope's `S_LOCAL` records. Any other scope keeps `S_LOCAL` for every variable. Variables in blocks keep `S_LOCAL`, as clang writes them. `llvm-pdbutil` reads both forms.

What the hosted runs showed for `scale(point *p, int factor)` and its local `total`:
- **CONFIRMED:** with `total` as `S_REGREL32` after the parameters' `S_LOCAL` records, `dv` showed `p` and `factor` but not `total`. That happened on ARM64 ([run 47724170977](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47724170977)) and on x64 ([run 47726922364](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47726922364)), and in lld's own PDB rewritten the same way ([run 47728880861](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47728880861)). `llvm-pdbutil` read the record as lld's location: `RSP` + 4 and `ARM64_SP` + 12.
- **CONFIRMED:** with `total` first, `dv` showed all three variables, but `x` gave `scale` the signature `(int, struct point *, int)`. cdb took the leading record as a parameter. That happened in the writer's PDB (run 47728880861 and [run 47732241537](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47732241537)) and in lld's ([run 47733878444](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47733878444)).
- **CONFIRMED:** with every variable as `S_REGREL32`, parameters first, `dv` showed all three at lld's addresses and `x` gave `(struct point *, int)`, on both lanes, in lld's PDB and in the writer's (run 47728880861). The procedure flags and the debug range made no difference.
- **UNCERTAIN:** why. These results fit a reader that takes a scope's leading records as the parameters, as many as the type has, and stops reading single records at the first `S_LOCAL`. The writer's rule produces only the confirmed form, whatever the reason.

cdb reading `S_BPREL32` remains **UNVERIFIED**. The x86 lane reads parameters from `S_LOCAL` records with ESP-relative ranges, and its fixture produces no `S_BPREL32`. [#275](https://github.com/zwilcox/GhidraDwarfForge/pull/298#issuecomment-7683164293)

`PdbMachinesTest` compares with clang 16 and lld 18 PDBs of `locals.c` for i686 and aarch64, at `-O0` and `-O2`. `locals.c` gives the commands:
- The procedures, in `ProcedureSymbols` form, match lld's `.symbols` files, with 32-bit addresses from the i686 images' 0x400000 base. The one exception is x86 `-O2`'s `split`: clang places its argument in pieces relative to `VFRAME`, which the content has no form for, so the comparison leaves it out.
- The frame data matches the new FPO table that `llvm-pdbutil dump -fpo` prints for lld's PDBs, held in `locals-i686-O0.fpo` and `locals-i686-O2.fpo`. That includes the realigned `aligned`.
- `llvm-pdbutil dump -all` reads all four PDBs without errors, and `pdb2yaml` reports the machine as `x86` and `Arm64`.
- Further tests cover the register tables against LLVM's names, registers outside a table, programs, record fields, the stream in slot 9 with and without an ownership marker, every rejection, whole-function variables, the conditions on single records, and determinism.

In the hosted check, the writer's ARM64 PDB carries lld's `ARM64_SP`-relative locations as `RegisterRelative` locations on `sp`. On x64, lld measures `scale`'s variables from the frame base, which `S_FRAMEPROC` names as RSP after the prologue; on ARM64, from `ARM64_SP`. The prototype gives the writer those offsets from `RSP` or `sp` over the whole function, so the writer writes all three variables as `S_REGREL32`, parameters first, as MSVC would. The breakpoint is past the prologue, so the variables' addresses are the same there. `forge-writer-names` requires the signature `(struct point *, int)`, and `forge-writer-lines` requires `dv` to show `p`, `factor = 0n5` and `total`, on both lanes. **CONFIRMED** in run 47733878444 at `4047c256`, where both passed on x64 and ARM64. Three scenarios that aren't required rewrite lld's PDB: `total` as `S_REGREL32` after the parameters, ahead of them, and every variable as `S_REGREL32`. Track B's [#275](https://github.com/zwilcox/GhidraDwarfForge/issues/275) owns the x86 lane.

`FrameDataRecords` is in the audited architecture-specific set of `architecture-neutrality.sh`. The frame data stream follows the type hash streams, so a PDB now holds at most 65,520 modules. One more source is classified, and `mutation-check.py` has 255 PDB mutants.

**PRESENT, M7 ([#276](https://github.com/zwilcox/GhidraDwarfForge/issues/276)).** `PdbTypes` now describes C++ classes. The earlier constructors remain, and C types are written as before. Names carry their namespaces and enclosing classes, such as `shapes::Tagged::Tag`:
- `Aggregate` gains `cxx`, a `Cxx` holding whether it is a class or a structure, its decorated unique name, and its parts:
  - each `BaseClass` and its offset, written as `LF_BCLASS`;
  - each `VirtualBase`, written as `LF_VBCLASS`, or `LF_IVBCLASS` when inherited only through another base, with its table pointer's offset and table index;
  - the slots of its primary virtual function table, as an `LF_VTSHAPE` that the class record names, and whether the class introduces the table pointer, written as `LF_VFUNCTAB`;
  - each `StaticMember`, written as `LF_STMEMBER`;
  - each `Method`, with its access, kind and, for a method that adds a slot, its slot's offset;
  - each `NestedType`, written as `LF_NESTTYPE`;
  - whether it has a constructor or destructor.
- `Member` gains an access, and `Enum` a unique name.
- `MemberFunction` is a method's type, `LF_MFUNCTION`: its class, the pointer type of `this`, its parameters, convention and `this` adjustment, and whether it is a constructor. A procedure may have one, and its id is then `LF_MFUNC_ID`, named without its class.

`TypeTable` writes them as clang 16 does:
- a class's field list holds its bases, virtual bases, table pointer, data members, static members, methods and nested types, in that order;
- a method name with one method is an `LF_ONEMETHOD`, and one with several is an `LF_METHOD` naming an `LF_METHODLIST`. Each overload counts as a member;
- bases, nested types and a member function's class refer to forward references;
- `this` is a const pointer, and a virtual base table pointer is `const int *`;
- a type listed among a class's nested types is marked nested, and the class marks that it contains one;
- a table shape writes each pair of slots as `0x55` and an odd last slot as `0x00`. That is what clang 16 wrote for classes with one to five virtual functions. **UNCERTAIN:** what a debugger makes of the zero kind; the writer matches clang's bytes.

The writer departs from clang 16 in one case. When it flattens an unnamed member, each of that member's members becomes no more accessible than the unnamed member itself. In C++, an anonymous union's members are members of the enclosing class with the anonymous member's access. **CONFIRMED** with clang 16.0.6 and `llvm-pdbutil` 18: clang gives them the enclosing record's default access instead:
- in a class, a public anonymous union's members are private, as are a protected anonymous structure's;
- in a structure, a private anonymous union's members are public.

The two agree when the unnamed member has the record's default access. `classes.cpp` has no unnamed members, so the comparisons with clang are unaffected.

`PdbTypes` rejects a base that isn't a structure or class, a union with bases or a table pointer, a method whose type isn't a member function of its class, a static method with `this` or another method without it, a `this` type that isn't a pointer, a table pointer without slots, a slot offset on a method that adds no slot, and a table index of 0.

`PdbClassesTest` compares with clang 16 and lld 18 PDBs of `classes.cpp` for x86_64 and i686. `classes.cpp` gives the commands:
- `TypeLayouts` gains a C++ mode, which adds each class's member count, options and table shape, every field with its access and attributes, member function types with their class, `this` and adjustment, and pointer widths. The definitions, `S_UDT` names and function ids equal lld's for single (`Square`), multiple (`Tagged`) and virtual (`Shared`, `Left` and `Right`) inheritance, and for the diamond (`Diamond`), on both targets. The i686 build covers `thiscall` and 32-bit layouts.
- Each procedure's record, with its member function type, equals lld's.
- `llvm-pdbutil dump -all` reads both PDBs without errors.
- Further tests cover table shapes, method attributes, overload lists, variadic methods, every rejection and determinism.

**CONFIRMED** in cdb on x64 and ARM64 by [#277](https://github.com/zwilcox/GhidraDwarfForge/pull/299#issuecomment-7680412004), which fills the model from the original image's Microsoft RTTI and Ghidra's class types. See [Limits](#limits).

M7 adds no source file. `mutation-check.py` has 323 PDB mutants.

**PRESENT, M8 ([#278](https://github.com/zwilcox/GhidraDwarfForge/issues/278)).** The writer handles the experimental targets that [#263](https://github.com/zwilcox/GhidraDwarfForge/issues/263) records: ARM32 (`ARMNT`, 0x01c4), MIPS R4000 (0x0166), PowerPC (0x01f0) and SH4 (0x01a6). `S_COMPILE3` already named their CPUs: `CV_CFL_ARMNT`, `CV_CFL_MIPSR4000`, `CV_CFL_PPC601` and `CV_CFL_SH4`.

`CodeViewRegisters` gains a register table for each. The keys are Ghidra 12.2's base registers in the language its PE loader selects, and the numbers are cvconst.h's:
- ARM, `ARM:LE:32:v8`: `r0` to `r12`, `sp` and `lr` are `CV_ARM_R0` to `CV_ARM_LR`. `s0` to `s31`, `d0` to `d31` and `q0` to `q15` are `CV_ARM_FSn`, `CV_ARM_NDn` and `CV_ARM_NQn`. Each is a slice of Ghidra's `qn`.
- MIPS, `MIPS:LE:32:default`: `zero` to `ra` are `CV_M4_IntZERO` to `CV_M4_IntRA`. `f0` to `f31` are `CV_M4_FltF0` to `CV_M4_FltF31`, the halves of Ghidra's `f0_1` to `f30_31`.
- PowerPC, `PowerPC:LE:32:default`: `r0` to `r31` are `CV_PPC_GPR0` to `CV_PPC_GPR31`, numbered from 1. `f0` to `f31`, the high halves of Ghidra's `vs0` to `vs31`, are `CV_PPC_FPR0` to `CV_PPC_FPR31`.
- SH4, `SuperH4:LE:32:default`: `r0` to `r15` are `CV_SH3_IntR0` to `CV_SH3_IntR13`, then `CV_SH3_IntFp` and `CV_SH3_IntSp`. `fr0` to `fr15` are `CV_SH_FpR0` to `CV_SH_FpR15`. Ghidra places them in `fv0`, `fv4`, `fv8` and `fv12`, with each pair's odd register in the lower bits.

CodeView has no number for a MIPS register pair, SH4's `drn` or PowerPC's condition fields. The writer reports a location in one as one it can't express.

Where the tables come from:
- **CONFIRMED:** a headless Ghidra 12.2 script listed each register's base register, lowest bit and width in the four languages, and the tables follow that listing.
- **CONFIRMED:** Ghidra 12.2's PDB reader (`RegisterName`) gives the same names for every MIPS and PowerPC number and for SH4's general registers. The one difference is that it names MIPS 28 `t2`, where cvconst.h has `CV_M4_IntS2`. It has no names for SH4's floating point registers.

`S_FRAMEPROC` names a frame base by one of four codes, and each machine gives each code its own register. **CONFIRMED** with the writer's PDBs: `llvm-pdbutil` 18 decodes codes 1 and 2 as `VFRAME` and `EBP` on x86, and as `RSP` and `RBP` on x64. On ARMNT, ARM64, MIPS, PowerPC and SH4 it decodes them as no register. clang 16 writes none on ARMNT. So `CodeViewRegisters.frameBases` limits frame bases to x86, x64 and ARM64. On the four experimental targets the writer rejects a procedure with a frame base, and with it every frame-relative location. Content gives them register-relative locations, as clang does on ARMNT. ARM64 keeps M6's behavior. **UNCERTAIN:** which register cdb takes each ARM64 code for; no check here writes one.

The writer adds no other records for these targets. lld's ARM32 PDBs carry no frame data either.

`PdbTargetsTest` covers them:
- The procedures of clang 16 `-O0` and `-O2` builds of `locals.c` for thumbv7, linked by lld 18, equal lld's in `ProcedureSymbols` form. They hold variables relative to `sp`, in registers and in register pieces. `locals.c` gives the commands.
- `llvm-pdbutil dump -all` reads a test PDB for each target without errors. The DBI header carries each machine, and `S_COMPILE3` its CPU. `llvm-pdbutil` 18 names the registers of x86, x64, ARM and ARM64 only, and prints other machines' numbers with x86 names, or as `unknown`.
- The ARM table is checked by the names `llvm-pdbutil` prints for its slices. Each table is checked against cvconst.h's numbers at its ends and at its named registers, along with slices that CodeView doesn't number.
- Every frame base on the experimental targets is rejected.

**UNVERIFIED:** no debugger has read a PDB for these targets. They are statically checked, as #261 decides.

M8 adds no source file. `mutation-check.py` has 351 PDB mutants.

## Variable locations

**PRESENT.** [#273](https://github.com/zwilcox/GhidraDwarfForge/issues/273) implemented these rules, and the [release notes](PE-PDB-RELEASE.md#merged-milestone-evidence) link its evidence. The exporter uses the current Ghidra declaration for the name and type. It determines separately where the value can be read at each instruction. The recorded address range uses preferred image addresses, includes its start, and excludes its end. A location ends at the first point where the supporting evidence ends.

| Ghidra storage | CodeView representation | Evidence required |
| --- | --- | --- |
| Register | `S_DEFRANGE_REGISTER` | The target register table has an entry for the exact canonical register and physical bit slice. The slice holds the declared value throughout the interval. |
| Stack | `S_DEFRANGE_FRAMEPOINTER_REL` or `S_DEFRANGE_REGISTER_REL` | A known relationship connects the Ghidra stack offset to the active frame or stack register at each covered PC. A change in stack depth divides the interval. A parameter's reserved home slot is usable only after evidence establishes the store. |
| Register-relative | `S_DEFRANGE_REGISTER_REL` | The base is an encodable address-width register, the signed displacement fits the record, and the neutral evidence identifies the stored value at that address. |
| Absolute memory | A scoped `S_LDATA32` for an independently established function static, or a data symbol for a global | The declaration identifies a static object and its address maps to the original PE. An ordinary local whose current value happens to reside at an absolute address requires a per-interval omission for that storage. |
| Indirect memory | Omission with the original evidence and a reason | The supported CodeView forms cannot express the extra pointer read required by this storage. Reading the pointer slot would display the pointer's bits as the variable's value. |
| Composite | `S_DEFRANGE_SUBFIELD_REGISTER` for each representable register piece | The pieces describe the whole object in its recorded memory order. Every register slice maps exactly, each piece starts on a byte boundary, and every object offset fits the record. If one piece is inexpressible, the report identifies the unavailable interval and the offending piece. |
| Unavailable | Name and type when representable, plus the original omission reason | Preserve the difference between an unknown lifetime, an unmapped register, a clobber, and a value known to be optimized away. |

The PE writer encodes section-relative offsets only after checking the original section and procedure or lexical block that contains the interval. Address gaps remain visible to the debugger. A declaration can consequently have both readable and unavailable intervals. An unsupported interval for one local leaves the rest of the function available.

The location report must identify the function, parameter or local, instruction range when known, and reason for an omission. Counts are per variable interval. Two register pieces describing a single interval count once. If one interval requires a change of frame anchor, report each segment with its own outcome.

The joint Windows check uses the original executable and the PDB produced by the packaged exporter. It examines `dv /t /v` at two distinct stops, compares the recovered names, types and values with known fixture assignments, and records the actual instruction addresses. Structural verification checks the corresponding defranges and gaps. See the [shared PE/PDB contract](PE-PDB-CONTRACT.md).

The x64 fixture checks its two breakpoints against the linked executable's instructions. It compares the original exception-directory entry and fixed stack allocation with the disassembly before accepting stack-slot evidence. It then decodes the compiler and Forge CodeView records, including gaps, and checks both PDBs against the same live process values in separate debugger sessions. [Microsoft x64 unwind format](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)

A saved lexical block with discontiguous visibility needs one CodeView block per contiguous intersection with its enclosing block or procedure. Each record keeps the saved name and type and limits its defranges to that intersection. A function static is a scoped data symbol only when its complete fixed address maps into the image. When several declarations share a storage key, the report identifies the ambiguity for each declaration.

For a newly returned value, the continuation PC can also identify a suspended caller while the callee still owns the return register. The first observable location for that result needs a later decoded instruction boundary and a proven surviving carrier. Independently live caller values retain their own intervals. [Hosted caller-frame observations](https://github.com/zwilcox/GhidraDwarfForge/issues/261#issuecomment-7464751123)

An analyst can attribute a later stack assignment to the saved variable by recording a write reference on the instruction operand. The exporter checks that Ghidra resolves the reference to that variable, that the slot still holds it on every incoming path, and that the instruction writes its full width at the same stack offset. The new range starts after the assignment. A partial store, ambiguous owner or earlier unaccounted overwrite ends the old range.

## Limits

The writer's records are compared with lld's and clang's PDBs. For MIPS, PowerPC and SH4, which lld doesn't link, the comparison is with cvconst.h. `llvm-pdbutil` 18 reads every test PDB without errors. #261 checks x64, x86 and ARM64 live in WinDbg, and ARM32, MIPS, PowerPC and SH4 statically. The hosted cdb checks run on x64, on ARM64, and on x86 under WOW64. These limits remain:
- **x86** is **CONFIRMED** in cdb under WOW64. With the writer's frame data, `k` walks five frames through functions built without frame pointers. Its four in-fixture return addresses match the linked calls. cdb reads parameters at two stops from `S_LOCAL` records with ESP-relative `S_DEFRANGE_REGISTER_REL` ranges. `S_BPREL32` remains **UNVERIFIED** because the fixture does not produce it. [#298](https://github.com/zwilcox/GhidraDwarfForge/pull/298#issuecomment-7683164293)
- **Experimental targets:** **UNVERIFIED**, no debugger has read a PDB for ARM32, MIPS, PowerPC or SH4. They are checked statically, as #261 decides. `llvm-pdbutil` 18 names only x86, x64, ARM and ARM64 registers. The writer rejects frame bases on these targets.
- **ARM64 frame bases:** **UNCERTAIN**, which register cdb takes for each `S_FRAMEPROC` frame base code on ARM64. No check writes one, and register-relative locations avoid the question.
- **C++ records** are **CONFIRMED** in cdb on x64 and ARM64. The writer and compiler PDBs give the same results for `dt` on the recovered classes, for `this` in a member function and in its caller's frame, and for nine member values. The debugger's interpretation of the zero kind of an odd last table slot remains **UNCERTAIN**. That slot matches clang's bytes. [#299](https://github.com/zwilcox/GhidraDwarfForge/pull/299#issuecomment-7680412004)
- **Compiler string on ARM64:** **UNVERIFIED**, whether cdb needs `clang` in `S_COMPILE3` to read ARM64's by-reference aggregates, those over 16 bytes. The writer names clang only on AMD64, where cdb was shown to need it ([#293](https://github.com/zwilcox/GhidraDwarfForge/pull/293)).
- **Parameter order:** **UNCERTAIN**, why cdb reads a scope's leading single records as its parameters. The writer writes only the forms the hosted runs confirmed.
- **Source checksums:** **UNVERIFIED**, whether the WinDbg GUI warns when a source differs from its recorded checksum. cdb doesn't.

## Determinism rules

- The same model and writer context give the same bytes. A JUnit test writes each case twice and compares, and golden digests guard the encodings.
- Identity comes from the writer context: GUID as 16 wire bytes, age, and the info stream signature. The writer never reads the clock, the host name, the user, the locale, the working directory or the destination path. The DBI age equals the info stream age.
- Streams appear in a fixed order. Within a stream, records follow model order, and the model's order is itself deterministic. Unordered Java collections are never iterated to produce output.
- Hash tables use the reference hash functions: the PDB string hash for the named stream map, `/names` and the symbol hashes, and the TPI hash for type records. Bucket count and the order of records within a bucket follow LLVM's writer, so equal input gives equal tables.
- The publics address map is sorted by section, offset and then name bytes. Section contributions are sorted by section and offset.
- Strings are UTF-8 and compared by bytes. Type record padding uses the `LF_PAD` bytes. Every other pad byte, unused block and free block is zero.
- Free page maps mark exactly the unused blocks. The directory and every stream occupy blocks in ascending order.

## Specification sources

- [LLVM PDB file format](https://llvm.org/docs/PDB/index.html), the MSF, PDB info, DBI, TPI/IPI, publics, globals, symbol, C13 and hash table pages.
- LLVM's `lib/DebugInfo/MSF`, `lib/DebugInfo/PDB/Native` and `lib/DebugInfo/CodeView`, and lld's `COFF/PDB.cpp`, for record layouts and hash behavior the documentation leaves open.
- Microsoft's [microsoft-pdb](https://github.com/microsoft/microsoft-pdb) repository, chiefly `include/cvinfo.h` for record kinds, register numbers and machine types.
- The [PE/COFF specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) for section headers and the debug directory, and the [symbol path](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/symbol-path) and [source path](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/source-path) documentation for WinDbg's lookup.
- Validation: `llvm-pdbutil dump` and `llvm-pdbutil pretty`, Ghidra 12.2's PDB import, and `cdb` on hosted runners.
