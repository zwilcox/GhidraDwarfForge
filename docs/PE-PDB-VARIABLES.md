# Variable locations in a PE export

**PLANNED for #273.** The exporter uses the current Ghidra declaration for the name and type. It determines separately where the value can be read at each instruction. The recorded address range uses preferred image addresses, includes its start, and excludes its end. A location ends at the first point where the supporting evidence ends.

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
