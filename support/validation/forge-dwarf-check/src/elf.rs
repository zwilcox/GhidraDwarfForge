use object::{
    File, Object, ObjectSection, SectionFlags, elf,
    read::elf::{FileHeader, SectionHeader},
};

use crate::Result;

fn check_header<H: FileHeader>(header: &H, bytes: &[u8]) -> Result<()> {
    let endian = header.endian()?;
    let ehsize = u64::from(header.e_ehsize(endian));
    let phoff: u64 = header.e_phoff(endian).into();
    let shoff: u64 = header.e_shoff(endian).into();
    let phnum = header.e_phnum(endian);
    if ehsize != std::mem::size_of::<H>() as u64
        || (phnum != 0 && phoff < ehsize)
        || (phnum == 0 && phoff != 0)
        || (shoff != 0 && shoff < ehsize)
    {
        return Err("inconsistent ELF header and table offsets".into());
    }
    if let Some(zero) = header.section_0(endian, bytes)? {
        let info = zero.sh_info(endian);
        if zero.sh_name(endian) != 0
            || zero.sh_type(endian) != elf::SHT_NULL
            || zero.sh_flags(endian).0 != 0
            || zero.sh_addr(endian).into() != 0
            || zero.sh_offset(endian).into() != 0
            || zero.sh_addralign(endian).into() != 0
            || zero.sh_entsize(endian).into() != 0
            || (header.e_shnum(endian) != 0 && zero.sh_size(endian).into() != 0)
            || (header.e_shstrndx(endian) != elf::SHN_XINDEX && zero.sh_link(endian) != 0)
            || (phnum != elf::PN_XNUM && info != 0)
            || (phnum == elf::PN_XNUM && info < u32::from(elf::PN_XNUM))
        {
            return Err("invalid ELF extended section-zero fields".into());
        }
    } else if header.e_shnum(endian) != 0
        || header.e_shstrndx(endian) != elf::SHN_UNDEF
        || phnum == elf::PN_XNUM
    {
        return Err("missing ELF section header table".into());
    }
    Ok(())
}

pub struct ExecutableRanges(Vec<(u64, u64)>);

impl ExecutableRanges {
    // A CU can span several disjoint executable sections.
    pub fn contains_envelope(&self, begin: u64, end: u64) -> bool {
        self.0
            .first()
            .zip(self.0.last())
            .is_some_and(|(first, last)| {
                first.0 <= begin && begin < last.1 && begin <= end && end <= last.1
            })
    }

    pub fn contains(&self, begin: u64, end: u64) -> bool {
        if end < begin {
            return false;
        }
        let i = self.0.partition_point(|&(start, _)| start <= begin);
        i != 0 && begin < self.0[i - 1].1 && end <= self.0[i - 1].1
    }
}

pub fn executable_ranges(file: &File<'_>, bytes: &[u8]) -> Result<ExecutableRanges> {
    match file {
        File::Elf32(f) => check_header(f.elf_header(), bytes)?,
        File::Elf64(f) => check_header(f.elf_header(), bytes)?,
        _ => return Err("expected an ELF file".into()),
    }
    let mut ranges = Vec::new();
    let mut debug_sections = std::collections::HashSet::new();
    for section in file.sections() {
        if let Some((offset, size)) = section.file_range() {
            if size != 0
                && offset
                    .checked_add(size)
                    .is_none_or(|end| end > bytes.len() as u64)
            {
                return Err("ELF section outside file".into());
            }
        }
        let name = section.name_bytes()?;
        if let Some(name) = name
            .strip_prefix(b".debug_")
            .or_else(|| name.strip_prefix(b".zdebug_"))
        {
            if !debug_sections.insert(name) {
                return Err("duplicate DWARF section".into());
            }
        }
        let SectionFlags::Elf { sh_flags, .. } = section.flags() else {
            continue;
        };
        let mask = elf::SHF_ALLOC | elf::SHF_EXECINSTR;
        if sh_flags & mask == mask && section.size() != 0 {
            let begin = section.address();
            let end = begin
                .checked_add(section.size())
                .ok_or("executable section address overflow")?;
            ranges.push((begin, end));
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (begin, end) in ranges {
        if let Some(previous) = merged.last_mut().filter(|r| begin <= r.1) {
            previous.1 = previous.1.max(end);
        } else {
            merged.push((begin, end));
        }
    }
    Ok(ExecutableRanges(merged))
}
