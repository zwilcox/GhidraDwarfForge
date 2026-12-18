use crate::Result;
use gimli::{Endianity, RunTimeEndian};
use object::{
    Architecture, File, Object, ObjectSection, ObjectSymbol, ReadRef, Relocation, RelocationFlags,
    RelocationKind, RelocationTarget, SectionIndex, elf,
};
use std::borrow::Cow;

fn difference(r: &Relocation) -> Option<elf::RelocationType> {
    let RelocationFlags::Elf { r_type } = r.flags() else {
        return None;
    };
    matches!(
        r_type,
        elf::R_RISCV_ADD8
            | elf::R_RISCV_SUB8
            | elf::R_RISCV_SET8
            | elf::R_RISCV_SET6
            | elf::R_RISCV_SUB6
            | elf::R_RISCV_ADD16
            | elf::R_RISCV_SUB16
            | elf::R_RISCV_SET16
            | elf::R_RISCV_ADD32
            | elf::R_RISCV_SUB32
            | elf::R_RISCV_SET32
            | elf::R_RISCV_ADD64
            | elf::R_RISCV_SUB64
            | elf::R_RISCV_SET_ULEB128
            | elf::R_RISCV_SUB_ULEB128
    )
    .then_some(r_type)
}

fn width(r_type: elf::RelocationType, bytes: &[u8], at: usize) -> Result<usize> {
    Ok(match r_type {
        elf::R_RISCV_ADD8
        | elf::R_RISCV_SUB8
        | elf::R_RISCV_SET8
        | elf::R_RISCV_SET6
        | elf::R_RISCV_SUB6 => 1,
        elf::R_RISCV_ADD16 | elf::R_RISCV_SUB16 | elf::R_RISCV_SET16 => 2,
        elf::R_RISCV_ADD32 | elf::R_RISCV_SUB32 | elf::R_RISCV_SET32 => 4,
        elf::R_RISCV_ADD64 | elf::R_RISCV_SUB64 => 8,
        // A linker rewrites a ULEB128 field in place and keeps the assembler's encoded length.
        elf::R_RISCV_SET_ULEB128 | elf::R_RISCV_SUB_ULEB128 => bytes
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take(10)
            .position(|octet| octet & 0x80 == 0)
            .map(|last| last + 1)
            .ok_or(
                "RISC-V ULEB128 relocation field is unterminated, overlong or outside section",
            )?,
        _ => unreachable!("not a RISC-V difference relocation"),
    })
}

pub fn is_difference(architecture: Architecture, r: &Relocation) -> bool {
    matches!(architecture, Architecture::Riscv32 | Architecture::Riscv64) && difference(r).is_some()
}

fn operand<'a, R: ReadRef<'a>>(file: &File<'a, R>, r: &Relocation) -> Result<(SectionIndex, u64)> {
    if r.has_implicit_addend() {
        return Err("RISC-V difference requires explicit addends".into());
    }
    let (section, value) = match r.target() {
        RelocationTarget::Symbol(index) => {
            let symbol = file.symbol_by_index(index)?;
            (
                symbol
                    .section_index()
                    .ok_or("undefined RISC-V difference operand")?,
                symbol.address(),
            )
        }
        RelocationTarget::Section(index) => (index, 0),
        _ => return Err("RISC-V difference requires section symbols".into()),
    };
    file.section_by_index(section)?;
    Ok((section, value.wrapping_add_signed(r.addend())))
}

// Relaxation leaves label differences as paired relocations. Packed CFI opcodes,
// line advances and constant DIE attributes all read the physical bytes directly.
pub fn apply<'a, R: ReadRef<'a>>(
    file: &File<'a, R>,
    section: &impl ObjectSection<'a>,
    bytes: &mut Cow<'a, [u8]>,
    mut endian: RunTimeEndian,
) -> Result<()> {
    if !matches!(
        file.architecture(),
        Architecture::Riscv32 | Architecture::Riscv64
    ) || !section.relocations().any(|(_, r)| difference(&r).is_some())
    {
        return Ok(());
    }
    let mut occupied = Vec::new();
    occupied.try_reserve_exact(bytes.len().div_ceil(8))?;
    occupied.resize(bytes.len().div_ceil(8), 0u8);
    let mut entries = section.relocations();
    while let Some((at, r)) = entries.next() {
        if r.kind() == RelocationKind::None {
            continue;
        }
        let start = usize::try_from(at)?;
        let pair = difference(&r);
        let size = match (pair, r.flags()) {
            (Some(op), _) => width(op, bytes, start)?,
            (
                _,
                RelocationFlags::Elf {
                    r_type: elf::R_RISCV_32_PCREL,
                },
            ) => 4,
            _ => usize::from(r.size()).div_ceil(8),
        };
        let end = start
            .checked_add(size)
            .filter(|&end| end <= bytes.len())
            .ok_or("RISC-V relocation outside section")?;
        for i in start..end {
            let mask = 1 << (i % 8);
            if occupied[i / 8] & mask != 0 {
                return Err("overlapping RISC-V relocations".into());
            }
            occupied[i / 8] |= mask;
        }
        let Some(op) = pair else { continue };
        let sub = match op {
            elf::R_RISCV_SET6 => elf::R_RISCV_SUB6,
            elf::R_RISCV_SET_ULEB128 => elf::R_RISCV_SUB_ULEB128,
            elf::R_RISCV_SET8 | elf::R_RISCV_ADD8 => elf::R_RISCV_SUB8,
            elf::R_RISCV_SET16 | elf::R_RISCV_ADD16 => elf::R_RISCV_SUB16,
            elf::R_RISCV_SET32 | elf::R_RISCV_ADD32 => elf::R_RISCV_SUB32,
            elf::R_RISCV_ADD64 => elf::R_RISCV_SUB64,
            _ => return Err("RISC-V subtraction without an initial relocation".into()),
        };
        let (_, next) = entries
            .next()
            .filter(|(second_at, next)| *second_at == at && difference(next) == Some(sub))
            .ok_or("missing matching RISC-V difference relocation")?;
        let (left_section, left) = operand(file, &r)?;
        let (right_section, right) = operand(file, &next)?;
        if left_section != right_section {
            return Err("RISC-V difference spans unlinked sections".into());
        }
        let dest = &mut bytes.to_mut()[start..end];
        let mut value = left.wrapping_sub(right);
        if op == elf::R_RISCV_SET_ULEB128 {
            if size < 10 && value >> (7 * size) != 0 {
                return Err("RISC-V ULEB128 difference exceeds its field".into());
            }
            for (index, octet) in dest.iter_mut().enumerate() {
                let continuation = if index + 1 < size { 0x80 } else { 0 };
                *octet = continuation | (value >> (7 * index)) as u8 & 0x7f;
            }
            continue;
        }
        if (elf::R_RISCV_ADD8..=elf::R_RISCV_ADD64).contains(&op) {
            value = value.wrapping_add(endian.read_uint(dest));
        }
        match size {
            1 if op == elf::R_RISCV_SET6 => dest[0] = (dest[0] & 0xc0) | (value as u8 & 0x3f),
            1 => dest[0] = value as u8,
            2 => endian.write_u16(dest, value as u16),
            4 => endian.write_u32(dest, value as u32),
            8 => endian.write_u64(dest, value),
            _ => unreachable!(),
        }
    }
    Ok(())
}
