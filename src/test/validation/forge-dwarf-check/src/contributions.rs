use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    ops::Range,
};

use gimli::{EndianSlice, Reader as _, RunTimeEndian, SectionId};
use object::{
    File, Object, ObjectKind, ObjectSection, ObjectSymbol, ReadRef, RelocationKind, RelocationMap,
    RelocationTarget, SectionIndex, elf,
    read::elf::{ElfFile, FileHeader, SectionHeader},
};

use crate::Result;

// A relocatable object can contain multiple identically named sections, one
// per ELF group. The section index, not the section name, identifies a target.
fn group_memberships<'a, H: FileHeader, R: ReadRef<'a>>(
    file: &ElfFile<'a, H, R>,
) -> Result<Vec<usize>> {
    let endian = file.endian();
    let table = file.elf_section_table();
    let mut groups = vec![0; table.len()];
    for (index, section) in table.enumerate() {
        if section.sh_type(endian) != elf::SHT_GROUP {
            continue;
        }
        let size = section.sh_size(endian).into();
        if section.sh_flags(endian).0 != 0
            || section.sh_entsize(endian).into() != 4
            || size < 4
            || size % 4 != 0
            || size / 4 > table.len() as u64 + 1
        {
            return Err("invalid ELF section group".into());
        }
        let signature = section.sh_info(endian) as usize;
        let symbols = table.section(section.link(endian))?;
        let symbol_size = std::mem::size_of::<H::Sym>() as u64;
        let symbol_bytes = symbols.sh_size(endian).into();
        if !matches!(symbols.sh_type(endian), elf::SHT_SYMTAB | elf::SHT_DYNSYM)
            || symbols.sh_entsize(endian).into() != symbol_size
            || symbol_bytes % symbol_size != 0
            || signature == 0
            || signature as u64 >= symbol_bytes / symbol_size
        {
            return Err("invalid ELF section group signature index".into());
        }
        let (_, members) = section
            .group(endian, file.data())?
            .ok_or("missing ELF section group")?;
        for member in members {
            let member = SectionIndex(member.get(endian) as usize);
            if member.0 <= index.0
                || !table
                    .section(member)?
                    .sh_flags(endian)
                    .contains(elf::SHF_GROUP)
                || groups[member.0] != 0
            {
                return Err("invalid or repeated ELF section group member".into());
            }
            groups[member.0] = index.0;
        }
    }
    for (index, section) in table.enumerate() {
        if section.sh_flags(endian).contains(elf::SHF_GROUP) && groups[index.0] == 0 {
            return Err("ELF section marked as grouped has no group".into());
        }
        if matches!(
            section.sh_type(endian),
            elf::SHT_REL | elf::SHT_RELA | elf::SHT_CREL
        ) {
            let target = section.sh_info(endian) as usize;
            if let Some(&group) = groups.get(target)
                && group != groups[index.0]
            {
                return Err("ELF relocation section belongs to a different group".into());
            }
        }
    }
    Ok(groups)
}

fn debug_name(name: &[u8]) -> Option<&[u8]> {
    name.strip_prefix(b".debug_")
        .or_else(|| name.strip_prefix(b".zdebug_"))
}

pub struct Contributions<'a> {
    sections: HashMap<&'a [u8], Vec<SectionIndex>>,
    unit_ranges: HashMap<SectionIndex, Range<u64>>,
}

impl<'a> Contributions<'a> {
    pub fn new<R: ReadRef<'a>>(file: &File<'a, R>) -> Result<Self> {
        let groups = match file {
            File::Elf32(f) if file.kind() == ObjectKind::Relocatable => group_memberships(f)?,
            File::Elf64(f) if file.kind() == ObjectKind::Relocatable => group_memberships(f)?,
            _ => Vec::new(),
        };
        let mut sections: HashMap<_, Vec<_>> = HashMap::new();
        let mut names = HashSet::new();
        let mut eh_groups = HashSet::new();
        for section in file.sections() {
            let raw_name = section.name_bytes()?;
            let group = groups.get(section.index().0).copied().unwrap_or(0);
            if raw_name == b".eh_frame" && !eh_groups.insert(group) {
                return Err("duplicate DWARF section .eh_frame".into());
            }
            let Some(name) = debug_name(raw_name) else {
                continue;
            };
            if !names.insert((name, group)) {
                return Err("duplicate DWARF section".into());
            }
            sections.entry(name).or_default().push(section.index());
        }
        let mut unit_ranges = HashMap::new();
        for (&name, indices) in &sections {
            // The unwind reader parses each physical frame table independently.
            if indices.len() < 2 || name == b"frame" {
                continue;
            }
            if name != b"info" && name != b"types" {
                return Err(format!(
                    "multiple grouped .debug_{} sections are unsupported",
                    String::from_utf8_lossy(name)
                )
                .into());
            }
            let mut start = 0_u64;
            for &index in indices {
                let length = file
                    .section_by_index(index)?
                    .compressed_file_range()?
                    .uncompressed_size;
                let end = start
                    .checked_add(length)
                    .ok_or("combined DWARF section size overflow")?;
                unit_ranges.insert(index, start..end);
                start = end;
            }
        }
        Ok(Self {
            sections,
            unit_ranges,
        })
    }

    pub fn load<R: ReadRef<'a>>(
        &self,
        file: &File<'a, R>,
        id: SectionId,
        endian: RunTimeEndian,
    ) -> Result<SectionData<'a>> {
        let mut data = SectionData {
            bytes: Cow::Borrowed(&[]),
            relocations: Default::default(),
        };
        let Some(indices) =
            debug_name(id.name().as_bytes()).and_then(|name| self.sections.get(name))
        else {
            return Ok(data);
        };
        for &index in indices {
            let section = file.section_by_index(index)?;
            let mut bytes = section.uncompressed_data()?;
            let start = data.bytes.len() as u64;
            if let Some(range) = self.unit_ranges.get(&index) {
                if range.start != start || bytes.len() as u64 != range.end - range.start {
                    return Err("grouped DWARF unit section size mismatch".into());
                }
                // A length in one physical section must never consume bytes from its neighbor.
                let mut input = EndianSlice::new(&bytes, endian);
                while !input.is_empty() {
                    let (length, _) = input.read_initial_length()?;
                    input.skip(length)?;
                }
            }
            if file.kind() == ObjectKind::Relocatable {
                crate::riscv_differences::apply(file, &section, &mut bytes, endian)?;
                for (field, relocation) in section.relocations() {
                    if relocation.kind() == RelocationKind::None
                        || crate::riscv_differences::is_difference(file.architecture(), &relocation)
                    {
                        continue;
                    }
                    let width = u64::from(relocation.size()).div_ceil(8);
                    let logical_field = start
                        .checked_add(field)
                        .ok_or("debug relocation offset overflow")?;
                    let target = match relocation.target() {
                        RelocationTarget::Symbol(symbol) if !self.unit_ranges.is_empty() => {
                            file.symbol_by_index(symbol)?.section_index()
                        }
                        RelocationTarget::Section(section) => Some(section),
                        _ => None,
                    };
                    if let Some(range) = target.and_then(|index| self.unit_ranges.get(&index)) {
                        data.relocations
                            .destinations
                            .insert(logical_field, range.clone());
                    }
                    data.relocations
                        .fields
                        .add(file, logical_field, relocation)?;
                    if field >= bytes.len() as u64 || width > bytes.len() as u64 - field {
                        return Err("debug relocation exceeds its physical section".into());
                    }
                }
            }
            if indices.len() == 1 {
                data.bytes = bytes;
            } else {
                let output = data.bytes.to_mut();
                output.try_reserve(bytes.len())?;
                output.extend_from_slice(&bytes);
            }
        }
        Ok(data)
    }
}

pub struct SectionData<'a> {
    pub bytes: Cow<'a, [u8]>,
    pub relocations: SectionRelocations,
}

#[derive(Debug, Default)]
pub struct SectionRelocations {
    fields: RelocationMap,
    destinations: HashMap<u64, Range<u64>>,
}

impl SectionRelocations {
    pub fn relocate(&self, field: usize, value: u64) -> gimli::Result<u64> {
        let value = self.fields.relocate(field as u64, value);
        if let Some(range) = self.destinations.get(&(field as u64)) {
            if value >= range.end - range.start {
                return Err(gimli::Error::UnsupportedOffset);
            }
            return Ok(range.start + value);
        }
        Ok(value)
    }
}
