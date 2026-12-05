use crate::Result;
use gimli::{EndianSlice, Endianity, Reader, RunTimeEndian};
use object::{
    File, Object, ObjectKind, ObjectSection, ObjectSymbol, ReadRef, RelocationEncoding,
    RelocationKind, RelocationTarget, SectionKind, SymbolSection,
};
use std::{borrow::Cow, collections::BTreeMap};

// A relocatable C++ object can name a personality function supplied by the
// runtime at final link. Its address is never used to evaluate unwind rows.
// Allow that unresolved symbol only at the exact pointer encoded by a CIE's P.
fn check_external_personalities(
    bytes: &[u8],
    endian: RunTimeEndian,
    width: usize,
    mut external: BTreeMap<usize, (usize, bool)>,
) -> Result<()> {
    let base = EndianSlice::new(bytes, endian);
    let mut input = base;
    while !external.is_empty() && !input.is_empty() {
        let (length, format) = input.read_initial_length()?;
        if length == 0 {
            break;
        }
        let mut body = input.split(length)?;
        if external
            .range(body.offset_from(base)..input.offset_from(base))
            .next()
            .is_none()
        {
            continue;
        }
        // A four-byte zero followed by a valid version identifies the LSB
        // CIE; an eight-byte zero followed by the version identifies GNU.
        let mut probe = body;
        let gnu = format == gimli::Format::Dwarf64
            && probe.len() >= 9
            && probe.read_u64()? == 0
            && matches!(probe.read_u8()?, 1 | 3 | 4);
        let identity = if gnu {
            body.read_u64()?
        } else {
            u64::from(body.read_u32()?)
        };
        if identity != 0 {
            continue;
        }
        let version = body.read_u8()?;
        let name = body.read_null_terminated_slice()?;
        if !name.slice().starts_with(b"z") || !name.slice().contains(&b'P') {
            continue;
        }
        let pointer_width = if version == 4 && gnu {
            let address_size = body.read_u8()?;
            if body.read_u8()? != 0 {
                return Err("segmented CFI personality pointer".into());
            }
            usize::from(address_size)
        } else {
            width
        };
        body.read_uleb128()?;
        body.read_sleb128()?;
        if version == 1 {
            body.read_u8()?;
        } else {
            body.read_uleb128()?;
        }
        let count = usize::try_from(body.read_uleb128()?)?;
        let mut fields = body.split(count)?;
        for &ch in name.slice() {
            match ch {
                b'L' | b'R' => fields.skip(1)?,
                b'P' => {
                    let encoding = gimli::DwEhPe(fields.read_u8()?);
                    let size = match encoding.format() {
                        gimli::DW_EH_PE_absptr => pointer_width,
                        gimli::DW_EH_PE_udata2 | gimli::DW_EH_PE_sdata2 => 2,
                        gimli::DW_EH_PE_udata4 | gimli::DW_EH_PE_sdata4 => 4,
                        gimli::DW_EH_PE_udata8 | gimli::DW_EH_PE_sdata8 => 8,
                        _ => break,
                    };
                    let at = fields.offset_from(base);
                    fields.skip(size)?;
                    let relative = match encoding.application() {
                        gimli::DW_EH_PE_absptr => false,
                        gimli::DW_EH_PE_pcrel => true,
                        _ => break,
                    };
                    if external.get(&at) == Some(&(size, relative)) {
                        external.remove(&at);
                    }
                    break;
                }
                b'z' | b'S' | b'B' | b'G' => (),
                _ => return Err("unsupported external CFI augmentation".into()),
            }
        }
    }
    if !external.is_empty() {
        return Err("unresolved CFI relocation outside a personality pointer".into());
    }
    Ok(())
}

fn write_relocated_field(
    field: &mut [u8],
    mut endian: RunTimeEndian,
    mut value: i128,
    implicit: bool,
    signed: bool,
) -> Result<()> {
    let bits = field.len() * 8;
    let modulus = 1_i128 << bits;
    if implicit {
        let raw = i128::from(endian.read_uint(field));
        // An in-place negative addend has the same field bits as a high unsigned offset.
        value += raw;
        if raw >= modulus / 2 && (signed || value >= modulus) {
            value -= modulus;
        }
    }
    let fits = if signed {
        (-modulus / 2..modulus / 2).contains(&value)
    } else {
        (0..modulus).contains(&value)
    };
    if !fits {
        return Err("CFI relocation does not fit its field".into());
    }
    let value = value as u64;
    match bits {
        8 => field[0] = value as u8,
        16 => endian.write_u16(field, value as u16),
        32 => endian.write_u32(field, value as u32),
        64 => endian.write_u64(field, value),
        _ => unreachable!(),
    }
    Ok(())
}

// Relocate the original section before normalizing IRIX records or decoding CFI.
// CIE pointers and DW_EH_PE_sdata4 fields are read as plain integers by gimli.
pub(super) fn frame_bytes<'a, R: ReadRef<'a>>(
    file: &File<'a, R>,
    section: &impl ObjectSection<'a>,
    endian: RunTimeEndian,
) -> Result<Cow<'a, [u8]>> {
    let mut bytes = section.uncompressed_data()?;
    if file.kind() != ObjectKind::Relocatable {
        return Ok(bytes);
    }
    crate::riscv_differences::apply(file, section, &mut bytes, endian)?;
    let mut external = BTreeMap::new();
    let mut occupied = Vec::new();
    for (offset, relocation) in section.relocations() {
        if relocation.kind() == RelocationKind::None
            || crate::riscv_differences::is_difference(file.architecture(), &relocation)
        {
            continue;
        }
        // object 0.41 leaves the following PC-relative tuples unclassified.
        let (kind, encoding, bits) = match (file.architecture(), relocation.flags()) {
            (
                object::Architecture::PowerPc | object::Architecture::PowerPc64,
                object::RelocationFlags::Elf {
                    r_type: object::elf::R_PPC_REL32,
                },
            )
            | (
                object::Architecture::Riscv32 | object::Architecture::Riscv64,
                object::RelocationFlags::Elf {
                    r_type: object::elf::R_RISCV_32_PCREL,
                },
            ) => (RelocationKind::Relative, RelocationEncoding::Generic, 32),
            _ => (relocation.kind(), relocation.encoding(), relocation.size()),
        };
        let relative = kind == RelocationKind::Relative;
        let signed = relative || encoding == RelocationEncoding::X86Signed;
        if !(relative || kind == RelocationKind::Absolute)
            || !matches!(
                encoding,
                RelocationEncoding::Generic | RelocationEncoding::X86Signed
            )
            || relocation.subtractor().is_some()
            || !matches!(bits, 8 | 16 | 32 | 64)
        {
            return Err(format!("unsupported CFI relocation {:?}", relocation.flags()).into());
        }
        let start = usize::try_from(offset)?;
        let end = start
            .checked_add(usize::from(bits / 8))
            .ok_or("CFI relocation size overflow")?;
        if end > bytes.len() {
            return Err("overlapping or out-of-bounds CFI relocation".into());
        }
        // ELF does not require relocation order. One bit per input byte bounds
        // overlap checking even for a table containing many duplicate offsets.
        if occupied.is_empty() {
            let size = bytes.len().div_ceil(8);
            occupied.try_reserve_exact(size)?;
            occupied.resize(size, 0_u8);
        }
        for byte in start..end {
            let mask = 1 << (byte % 8);
            if occupied[byte / 8] & mask != 0 {
                return Err("overlapping CFI relocation".into());
            }
            occupied[byte / 8] |= mask;
        }
        let (symbol, target_section) = match relocation.target() {
            RelocationTarget::Symbol(index) => {
                let symbol = file.symbol_by_index(index)?;
                match symbol.section() {
                    SymbolSection::Section(index) => (symbol.address(), Some(index)),
                    SymbolSection::Absolute => (symbol.address(), None),
                    SymbolSection::Undefined if section.name_bytes()? == b".eh_frame" => {
                        external.insert(start, (end - start, relative));
                        continue;
                    }
                    _ => return Err("unresolved CFI relocation target".into()),
                }
            }
            RelocationTarget::Section(index) => (0, Some(index)),
            RelocationTarget::Absolute => (0, None),
            _ => return Err("unsupported CFI relocation target".into()),
        };
        let mut value = i128::from(symbol) + i128::from(relocation.addend());
        if let Some(index) = target_section {
            let target = file.section_by_index(index)?;
            if matches!(
                target.name_bytes()?,
                b".debug_frame" | b".zdebug_frame" | b".eh_frame"
            ) && index != section.index()
            {
                return Err("CFI relocation crosses frame contributions".into());
            }
            if target.kind() != SectionKind::Debug {
                value += i128::from(target.address());
            }
        }
        if relative {
            value -= i128::from(section.address()) + i128::from(offset);
        }
        write_relocated_field(
            &mut bytes.to_mut()[start..end],
            endian,
            value,
            relocation.has_implicit_addend(),
            signed,
        )?;
    }
    if !external.is_empty() {
        check_external_personalities(&bytes, endian, if file.is_64() { 8 } else { 4 }, external)?;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_pc_relative_limits() {
        let mut word = [0; 4];
        write_relocated_field(&mut word, RunTimeEndian::Little, -0x8000_0000, false, true).unwrap();
        assert_eq!(word, i32::MIN.to_le_bytes());
        write_relocated_field(&mut word, RunTimeEndian::Little, 0x7fff_ffff, false, true).unwrap();
        assert_eq!(word, i32::MAX.to_le_bytes());
        for value in [-0x8000_0001, 0x8000_0000] {
            assert!(
                write_relocated_field(&mut word, RunTimeEndian::Little, value, false, true)
                    .is_err()
            );
            assert_eq!(word, i32::MAX.to_le_bytes());
        }
    }

    #[test]
    fn implicit_addend_preserves_field_byte_order() {
        for endian in [RunTimeEndian::Little, RunTimeEndian::Big] {
            let mut word = [0; 4];
            endian.write_u32(&mut word, 0xffff_fff0);
            write_relocated_field(&mut word, endian, 0x100, true, false).unwrap();
            assert_eq!(endian.read_u32(&word), 0xf0);
            write_relocated_field(&mut word, endian, -0x200, true, true).unwrap();
            assert_eq!(endian.read_i32(&word), -0x110);
        }
    }

    #[test]
    fn absolute_rela_replaces_the_field_without_narrowing() {
        let mut word = [0xaa; 8];
        write_relocated_field(
            &mut word,
            RunTimeEndian::Big,
            i128::from(u64::MAX),
            false,
            false,
        )
        .unwrap();
        assert_eq!(word, u64::MAX.to_be_bytes());
        assert!(
            write_relocated_field(
                &mut word[..4],
                RunTimeEndian::Big,
                0x1_0000_0007,
                false,
                false
            )
            .is_err()
        );
        assert_eq!(word, u64::MAX.to_be_bytes());
    }
}
