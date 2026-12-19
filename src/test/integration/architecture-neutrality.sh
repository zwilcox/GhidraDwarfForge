#!/usr/bin/env bash
set -euo pipefail

repository_dir=$(realpath "$(dirname "$0")/../../..")
python3 - "$repository_dir" <<'PYTHON'
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
source = root / "src/main/java"
# Register/target descriptions, typed ELF metadata readers, the PDB machine-to-CodeView
# CPU and register tables, and the PDB writer's x86 frame data encoder are the audited
# architecture-specific boundary. Keep exact paths, not basename exceptions.
audited = {
    "ghidradwarfforge/targets/CxxAbiProfile.java",
    "ghidradwarfforge/targets/GhidraMsvcRtti.java",
    "ghidradwarfforge/targets/GhidraWindowsImageStores.java",
    "ghidradwarfforge/targets/WindowsImageStores.java",
    "ghidradwarfforge/targets/UnwindAbiProfile.java",
    "ghidradwarfforge/targets/UnwindRelocationProfile.java",
    "ghidradwarfforge/targets/UnwindSectionProfile.java",
    "ghidradwarfforge/targets/I386ParameterAllocation.java",
    "ghidradwarfforge/targets/WindowsX64CallingConvention.java",
    "ghidradwarfforge/targets/WindowsAmd64Frames.java",
    "ghidradwarfforge/targets/WindowsI386Capture.java",
    "ghidradwarfforge/targets/WindowsI386FrameRows.java",
    "ghidradwarfforge/targets/WindowsI386Frames.java",
    "ghidradwarfforge/targets/WindowsI386Input.java",
    "ghidradwarfforge/targets/WindowsI386StackFrames.java",
    "ghidradwarfforge/targets/Aarch64ParameterAllocation.java",
    "ghidradwarfforge/targets/ArmHfaParameterAllocation.java",
    "ghidradwarfforge/targets/ArmCompositeParameterAllocation.java",
    "ghidradwarfforge/targets/MipsWideParameterAllocation.java",
    "ghidradwarfforge/targets/DwarfValidationProfile.java",
    "ghidradwarfforge/elf/DwarfTarget.java",
    "ghidradwarfforge/elf/ElfRegisterProfile.java",
    "ghidradwarfforge/pe/PeTarget.java",
    "ghidradwarfforge/firmware/FirmwareTarget.java",
    "ghidradwarfforge/elf/Arm32EndianProfile.java",
    "ghidradwarfforge/dwarf/DwarfRegisterTable.java",
    "ghidradwarfforge/GhidraArm32FunctionModes.java",
    "ghidradwarfforge/GhidraArm32Mode.java",
    "ghidradwarfforge/GhidraArm32SectionModes.java",
    "ghidradwarfforge/GhidraCortexM3Profile.java",
    "ghidradwarfforge/GhidraCortexMCode.java",
    "ghidradwarfforge/elf/CortexM3Profile.java",
    "ghidradwarfforge/elf/Arm32ModeSymbols.java",
    "ghidradwarfforge/elf/Arm32SectionModes.java",
    "ghidradwarfforge/elf/Arm32FunctionAliasSymbols.java",
    "ghidradwarfforge/elf/Arm32SymbolValues.java",
    "ghidradwarfforge/elf/Arm32CallAbi.java",
    "ghidradwarfforge/elf/Arm32CallPolicy.java",
    "ghidradwarfforge/elf/MipsAbiFlags.java",
    "ghidradwarfforge/elf/MipsFunctionAliasSymbols.java",
    "ghidradwarfforge/pdb/SymbolRecords.java",
    "ghidradwarfforge/pdb/CodeViewRegisters.java",
    "ghidradwarfforge/pdb/FrameDataRecords.java",
}
pattern = re.compile(r"\b(i386|x86|x86_32|em_386|eax|ecx|edx|ebx|esp|ebp|esi|edi|eip|eflags|x86_64|aarch64|arm32|mips32|mipsel|em_x86_64|em_aarch64|"
    r"em_arm|em_mips|thumb|tmode|rax|rbp|rsp|rdi|rsi|sp|lr|pc|"
    r"x([0-9]|[12][0-9]|30)|w([0-9]|[12][0-9]|30)|"
    r"r([0-9]|[12][0-9]|3[01]))\b", re.IGNORECASE)
files = sorted(source.rglob("*.java"))
if not files:
    raise SystemExit("architecture check found no Java sources")
violations = []
for path in files:
    if path.relative_to(source).as_posix() in audited:
        continue
    for line, text in enumerate(path.read_text().splitlines(), 1):
        if pattern.search(text):
            violations.append(f"{path.relative_to(root)}:{line}:{text}")
if violations:
    print("architecture-specific target logic escaped its audited boundary:", file=sys.stderr)
    print("\n".join(violations), file=sys.stderr)
    raise SystemExit(1)
print("architecture-specific-files=" + ",".join(sorted(audited)))
print("architecture-neutrality=PASS")
PYTHON
