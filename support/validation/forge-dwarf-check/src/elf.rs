use object::{
    File, Object, ObjectSection, ReadRef, SectionFlags, elf,
    read::elf::{FileHeader, SectionHeader},
};

use crate::Result;

fn check_header<'a, H: FileHeader, R: ReadRef<'a>>(header: &H, bytes: R) -> Result<()> {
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

pub struct ExecutableRanges {
    code: Vec<(u64, u128)>,
    allocated: Vec<(u64, u128)>,
}

impl ExecutableRanges {
    // A CU can span several disjoint executable sections.
    pub fn contains_envelope(&self, begin: u64, end: u64) -> bool {
        self.code
            .first()
            .zip(self.code.last())
            .is_some_and(|(first, last)| {
                first.0 <= begin
                    && u128::from(begin) < last.1
                    && begin <= end
                    && u128::from(end) <= last.1
            })
    }

    pub fn contains(&self, begin: u64, end: u64) -> bool {
        contains(&self.code, begin, end)
    }

    pub fn contains_allocation(&self, begin: u64, end: u64) -> bool {
        contains(&self.allocated, begin, end)
    }
}

fn contains(ranges: &[(u64, u128)], begin: u64, end: u64) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= begin);
    i != 0
        && begin <= end
        && u128::from(begin) < ranges[i - 1].1
        && u128::from(end) <= ranges[i - 1].1
}

pub fn executable_ranges<'a, R: ReadRef<'a>>(
    file: &File<'a, R>,
    bytes: R,
    size_on_disk: u64,
) -> Result<ExecutableRanges> {
    let address_limit: u128 = match file {
        File::Elf32(f) => {
            check_header(f.elf_header(), bytes)?;
            1 << 32
        }
        File::Elf64(f) => {
            check_header(f.elf_header(), bytes)?;
            1 << 64
        }
        _ => return Err("expected an ELF file".into()),
    };
    let mut ranges = Vec::new();
    let mut allocated = Vec::new();
    let mut debug_sections = std::collections::HashSet::new();
    for section in file.sections() {
        if let Some((offset, size)) = section.file_range() {
            if size != 0
                && offset
                    .checked_add(size)
                    .is_none_or(|end| end > size_on_disk)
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
        if sh_flags & elf::SHF_ALLOC == elf::SHF_ALLOC && section.size() != 0 {
            let begin = section.address();
            let end = u128::from(begin) + u128::from(section.size());
            if end > address_limit {
                return Err("allocated section address overflow".into());
            }
            allocated.push((begin, end));
            if sh_flags & elf::SHF_EXECINSTR == elf::SHF_EXECINSTR {
                ranges.push((begin, end));
            }
        }
    }
    Ok(ExecutableRanges {
        code: merge(ranges),
        allocated: merge(allocated),
    })
}

fn merge(mut ranges: Vec<(u64, u128)>) -> Vec<(u64, u128)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u128)> = Vec::new();
    for (begin, end) in ranges {
        if let Some(previous) = merged.last_mut().filter(|r| u128::from(begin) <= r.1) {
            previous.1 = previous.1.max(end);
        } else {
            merged.push((begin, end));
        }
    }
    merged
}
