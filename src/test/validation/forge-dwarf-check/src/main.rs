use std::{env, error::Error, ffi::OsStr, fs, path::Path, process::ExitCode};

use gimli::{DwarfSections, EndianSlice, Relocate, RelocateReader, RunTimeEndian};
use object::{Object, ObjectKind, ObjectSection, ReadCache, RelocationMap};

mod elf;
mod frames;
mod lists;
mod units;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Reader<'a> = RelocateReader<EndianSlice<'a, RunTimeEndian>, DwarfRelocations<'a>>;

#[derive(Debug, Clone, Copy)]
struct DwarfRelocations<'a>(&'a RelocationMap);

impl Relocate for DwarfRelocations<'_> {
    fn relocate_address(&self, offset: usize, value: u64) -> gimli::Result<u64> {
        Ok(self.0.relocate(offset as u64, value))
    }

    fn relocate_offset(&self, offset: usize, value: usize) -> gimli::Result<usize> {
        usize::try_from(self.0.relocate(offset as u64, value as u64))
            .map_err(|_| gimli::Error::UnsupportedOffset)
    }
}

fn verify(path: &Path, original: bool) -> Result<()> {
    let input = fs::File::open(path)?;
    let before = input.metadata()?;
    let cache = ReadCache::new(&input);
    let file = object::File::parse(&cache)?;
    let code = elf::executable_ranges(&file, &cache, before.len())?;
    let endian = if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let sections = DwarfSections::load(|id| -> Result<_> {
        match file.section_by_name(id.name()) {
            Some(section) => {
                let relocations = if file.kind() == ObjectKind::Relocatable {
                    section.relocation_map()?
                } else {
                    RelocationMap::default()
                };
                Ok((id, section.uncompressed_data()?, relocations))
            }
            None => Ok((
                id,
                std::borrow::Cow::Borrowed(&[][..]),
                RelocationMap::default(),
            )),
        }
    })?;
    let mut loc_bytes = None;
    let mut rng_bytes = None;
    let dwarf = sections.borrow(|(id, bytes, relocations)| {
        let reader = RelocateReader::new(
            EndianSlice::new(bytes, endian),
            DwarfRelocations(relocations),
        );
        match id {
            gimli::SectionId::DebugLocLists => loc_bytes = Some(reader.clone()),
            gimli::SectionId::DebugRngLists => rng_bytes = Some(reader.clone()),
            _ => {}
        }
        reader
    });
    let mut locations =
        lists::ListSection::new(gimli::SectionId::DebugLocLists, loc_bytes.unwrap())?;
    let mut ranges = lists::ListSection::new(gimli::SectionId::DebugRngLists, rng_bytes.unwrap())?;
    let counts = units::verify(&dwarf, &code, original, &mut locations, &mut ranges)?;
    let frames = frames::verify(&file, endian)?;
    let after = input.metadata()?;
    if after.len() != before.len() || after.modified()? != before.modified()? {
        return Err("input changed during validation".into());
    }
    for record in &frames.alignment {
        println!("{record}");
    }
    println!(
        "forge-dwarf-check 1 units={} entries={} attributes={} references={} ranges={} line_rows={} locations={} expressions={} frames={} frame_alignment={}",
        counts.units,
        counts.entries,
        counts.attributes,
        counts.references,
        counts.ranges,
        counts.line_rows,
        counts.locations,
        counts.expressions,
        frames.count,
        frames.alignment.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [opt] if opt == OsStr::new("--version") => {
            println!("forge-dwarf-check {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [opt, path] if opt == OsStr::new("--verify") || opt == OsStr::new("--verify-original") => {
            match verify(Path::new(path), opt == OsStr::new("--verify-original")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("forge-dwarf-check: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!(
                "usage: forge-dwarf-check --verify <sidecar> | --verify-original <original> | --version"
            );
            ExitCode::from(2)
        }
    }
}
