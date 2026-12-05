#[path = "frame_reader.rs"]
mod frame_reader;
#[path = "frame_relocations.rs"]
mod frame_relocations;
use crate::Result;
use frame_reader::FrameReader;
use frame_relocations::frame_bytes;
use gimli::{
    _UnwindSectionPrivate, BaseAddresses, CieOffsetEncoding, CieOrFde, DebugFrame, EhFrame,
    EhFrameOffset, EndianSlice, Endianity, Format, Reader, RunTimeEndian, UnwindContext,
    UnwindOffset, UnwindSection, Vendor,
};
use object::{File, Object, ObjectSection};
use std::{borrow::Cow, collections::HashMap};

// GNU GDB uses an eight-byte CIE ID/pointer for extended-length EH records.
// Delegate row and expression decoding to the same pinned gimli implementation.
// The encoded section and the position of every relative pointer stay intact.
#[derive(Clone, Debug)]
struct GnuEhFrame<R: Reader>(EhFrame<R>);

impl<R: Reader> _UnwindSectionPrivate<R> for GnuEhFrame<R> {
    fn section(&self) -> &R {
        self.0.section()
    }
    fn has_zero_terminator() -> bool {
        true
    }
    fn is_cie(_: Format, id: u64) -> bool {
        id == 0
    }
    fn cie_offset_encoding(format: Format) -> CieOffsetEncoding {
        match format {
            Format::Dwarf32 => CieOffsetEncoding::U32,
            Format::Dwarf64 => CieOffsetEncoding::U64,
        }
    }
    fn resolve_cie_offset(&self, base: R::Offset, offset: R::Offset) -> Option<R::Offset> {
        self.0.resolve_cie_offset(base, offset)
    }
    fn has_address_and_segment_sizes(version: u8) -> bool {
        version == 4
    }
    fn address_size(&self) -> u8 {
        self.0.address_size()
    }
    fn vendor(&self) -> Vendor {
        self.0.vendor()
    }
}
impl<R: Reader> UnwindSection<R> for GnuEhFrame<R> {
    type Offset = EhFrameOffset<R::Offset>;
}

fn has_extended_record(data: &[u8], endian: RunTimeEndian) -> Result<bool> {
    let mut records = EndianSlice::new(data, endian);
    while !records.is_empty() {
        let (length, format) = records.read_initial_length()?;
        if length == 0 {
            break;
        }
        if format == Format::Dwarf64 {
            return Ok(true);
        }
        records.skip(length)?;
    }
    Ok(false)
}

#[derive(Default)]
pub struct Frames {
    pub count: usize,
    pub alignment: Vec<String>,
}

impl Frames {
    fn entries<'a, S: UnwindSection<FrameReader<'a>>>(
        &mut self,
        section: &S,
        bases: &BaseAddresses,
        data: &[u8],
        endian: RunTimeEndian,
        eh: bool,
    ) -> Result<()> {
        let mut entries = section.entries(bases);
        let mut cies = HashMap::new();
        let mut context = UnwindContext::new();
        while let Some(entry) = entries.next()? {
            let (kind, offset, length, width) = match entry {
                CieOrFde::Cie(cie) => {
                    let mut instructions = cie.instructions(section, bases);
                    while instructions.next()?.is_some() {}
                    let fields = ("cie", cie.offset(), cie.entry_len(), cie.address_size());
                    cies.insert(cie.offset(), cie);
                    fields
                }
                CieOrFde::Fde(partial) => {
                    let fde = partial.parse(|_, _, offset| {
                        let address = UnwindOffset::into(offset);
                        cies.get(&address)
                            .cloned()
                            .ok_or(gimli::Error::NoEntryAtGivenOffset(address as u64))
                    })?;
                    let mut table = fde.rows(section, bases, &mut context)?;
                    while table.next_row()?.is_some() {}
                    (
                        "fde",
                        fde.offset(),
                        fde.entry_len(),
                        fde.cie().address_size(),
                    )
                }
            };
            let prefix = if endian.read_u32(&data[offset..]) == u32::MAX {
                12
            } else {
                4
            };
            let size = length.checked_add(prefix).ok_or("frame length overflow")?;
            if width == 0 {
                return Err("zero CFI address size".into());
            }
            if size % usize::from(width) != 0 {
                if !eh {
                    return Err("misaligned .debug_frame entry".into());
                }
                if self.alignment.len() == 65_536 {
                    return Err("frame diagnostic count exceeds 65536".into());
                }
                self.alignment.try_reserve(1)?;
                self.alignment.push(format!("frame_alignment section=.eh_frame kind={kind} offset={offset} size={size} address_size={width}"));
            }
            self.count += 1;
        }
        Ok(())
    }
}

// IRIX used a bare eight-byte big-endian initial length before DWARF64
// standardized its marker. Adjust absolute CIE pointers when inserting markers.
fn debug_frame_data<'a>(
    data: &'a [u8],
    endian: RunTimeEndian,
    wide: bool,
) -> Result<Cow<'a, [u8]>> {
    if data.is_empty() || data.get(..4) != Some(&[0; 4]) {
        return Ok(Cow::Borrowed(data));
    }
    if !wide || endian != RunTimeEndian::Big {
        return Err("zero .debug_frame entry length".into());
    }
    let mut at = 0;
    let mut mapped = HashMap::new();
    let mut output = Vec::new();
    while at < data.len() {
        let length = data.get(at..at + 8).ok_or("truncated IRIX frame length")?;
        let size = usize::try_from(endian.read_u64(length))?;
        let end = (at + 8)
            .checked_add(size)
            .ok_or("IRIX frame size overflow")?;
        let body = data.get(at + 8..end).ok_or("truncated IRIX frame")?;
        let cie = endian.read_u64(body.get(..8).ok_or("missing IRIX CIE pointer")?);
        let adjusted = if cie == u64::MAX {
            mapped.insert(at as u64, output.len() as u64);
            cie
        } else {
            *mapped
                .get(&cie)
                .ok_or("IRIX FDE does not reference a CIE boundary")?
        };
        // The legacy layout's alignment is measured before adding the marker.
        // DW_CFA_nop bytes keep that alignment after normalization.
        let padding = 4;
        if (8 + size) % 8 != 0 {
            return Err("misaligned IRIX frame".into());
        }
        output.extend_from_slice(&u32::MAX.to_be_bytes());
        output.extend_from_slice(&((size + padding) as u64).to_be_bytes());
        output.extend_from_slice(&adjusted.to_be_bytes());
        output.extend_from_slice(&body[8..]);
        output.extend_from_slice(&[0; 4]);
        at = end;
    }
    Ok(Cow::Owned(output))
}

pub fn verify<'a, R: object::ReadRef<'a>>(
    file: &File<'a, R>,
    endian: RunTimeEndian,
) -> Result<Frames> {
    let mut frames = Frames {
        count: 0,
        alignment: Vec::new(),
    };
    let mut bases = BaseAddresses::default();
    if let Some(text) = file.section_by_name(".text") {
        bases = bases.set_text(text.address());
    }
    if let Some(got) = file.section_by_name(".got") {
        bases = bases.set_got(got.address());
    }
    let vendor = match file.architecture() {
        object::Architecture::Aarch64 | object::Architecture::Aarch64_Ilp32 => {
            gimli::Vendor::AArch64
        }
        _ => gimli::Vendor::Default,
    };
    let width = if file.is_64() { 8 } else { 4 };
    for section in file.sections() {
        let name = section.name_bytes()?;
        if name == b".eh_frame" {
            let data = frame_bytes(file, &section, endian)?;
            let mut frame = EhFrame::from(FrameReader::new(
                &data,
                endian,
                vendor == gimli::Vendor::AArch64,
            ));
            frame.set_address_size(width);
            frame.set_vendor(vendor);
            let bases = bases.clone().set_eh_frame(section.address());
            if has_extended_record(&data, endian)? {
                // An extended FDE may reference an ordinary CIE. Validate both
                // complete interpretations before admitting an unwitnessed width.
                let mut standard = Frames::default();
                let mut gnu = Frames::default();
                let standard_result = standard.entries(&frame, &bases, &data, endian, true);
                let gnu_result = gnu.entries(&GnuEhFrame(frame), &bases, &data, endian, true);
                let accepted = match (standard_result, gnu_result) {
                    (Ok(()), Err(_)) => standard,
                    (Err(_), Ok(())) => gnu,
                    (Ok(()), Ok(())) => {
                        return Err("ambiguous extended .eh_frame CIE pointer width".into());
                    }
                    (Err(lsb), Err(gnu)) => {
                        return Err(format!("{lsb} (GNU interpretation: {gnu})").into());
                    }
                };
                if frames.alignment.len() + accepted.alignment.len() > 65_536 {
                    return Err("frame diagnostic count exceeds 65536".into());
                }
                frames.count += accepted.count;
                frames.alignment.extend(accepted.alignment);
            } else {
                frames.entries(&frame, &bases, &data, endian, true)?;
            }
        } else if name == b".debug_frame" || name == b".zdebug_frame" {
            let bytes = frame_bytes(file, &section, endian)?;
            let data = debug_frame_data(&bytes, endian, file.is_64())?;
            let mut frame = DebugFrame::from(FrameReader::new(
                &data,
                endian,
                vendor == gimli::Vendor::AArch64,
            ));
            frame.set_address_size(width);
            frame.set_vendor(vendor);
            frames.entries(&frame, &bases, &data, endian, false)?;
        }
    }
    Ok(frames)
}
