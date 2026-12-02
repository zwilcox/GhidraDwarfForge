use std::collections::HashSet;

use gimli::{AttributeValue, Encoding, Format, Reader as _, SectionId};

use crate::{Reader, Result};

struct Contribution {
    table: usize,
    entries: usize,
    end: usize,
    address_size: u8,
    format: Format,
}

pub struct ListSection<'a> {
    id: SectionId,
    bytes: Reader<'a>,
    contributions: Vec<Contribution>,
    verified: HashSet<usize>,
}

impl<'a> ListSection<'a> {
    pub fn new(id: SectionId, bytes: Reader<'a>) -> Result<Self> {
        let mut input = bytes.clone();
        let mut contributions = Vec::new();
        while !input.is_empty() {
            let (length, format) = input.read_initial_length()?;
            let mut body = input.split(length)?;
            let end = input.offset_from(&bytes);
            if body.read_u16()? != 5 {
                return Err(format!("{} contribution requires DWARF version 5", id.name()).into());
            }
            let address_size = body.read_address_size()?;
            if body.read_u8()? != 0 {
                return Err(format!("{} segmented addresses are unsupported", id.name()).into());
            }
            let count = usize::try_from(body.read_u32()?)?;
            let table = body.offset_from(&bytes);
            let table_size = count
                .checked_mul(usize::from(format.word_size()))
                .ok_or("list offset table size overflow")?;
            body.skip(table_size)?;
            let entries = body.offset_from(&bytes);
            contributions.push(Contribution {
                table,
                entries,
                end,
                address_size,
                format,
            });
        }
        Ok(Self {
            id,
            bytes,
            contributions,
            verified: HashSet::new(),
        })
    }

    // gimli's semantic iterators start at a section offset and treat EOF as
    // termination. Check the declared contribution and the on-disk terminator
    // before using those iterators to resolve addresses and expressions.
    pub fn check(
        &mut self,
        encoding: Encoding,
        base: usize,
        value: &AttributeValue<Reader<'_>>,
    ) -> Result<()> {
        if encoding.version < 5 {
            return Ok(());
        }
        let (position, index) = match value {
            AttributeValue::LocationListsRef(offset) => (offset.0, None),
            AttributeValue::RangeListsRef(offset) => (offset.0, None),
            AttributeValue::DebugLocListsIndex(index) => (base, Some(index.0)),
            AttributeValue::DebugRngListsIndex(index) => (base, Some(index.0)),
            _ => return Err("invalid DWARF list offset form".into()),
        };
        let i = self.contributions.partition_point(|c| c.end <= position);
        let c = self
            .contributions
            .get(i)
            .ok_or("list offset outside contributions")?;
        if c.address_size != encoding.address_size {
            return Err("list contribution address size differs from unit".into());
        }
        let offset = if let Some(index) = index {
            let width = usize::from(c.format.word_size());
            if base != c.table
                || c.format != encoding.format
                || index >= (c.entries - c.table) / width
            {
                return Err("invalid DWARF list offset table index or base".into());
            }
            let mut item = self.bytes.clone();
            item.skip(base + index * width)?;
            base.checked_add(item.read_offset(c.format)?)
                .ok_or("list offset overflow")?
        } else {
            position
        };
        if !(c.entries..c.end).contains(&offset) {
            return Err("list offset outside contribution entries".into());
        }
        if !self.verified.contains(&offset) {
            let mut section = self.bytes.clone();
            section.skip(offset)?;
            let mut list = section.split(c.end - offset)?;
            check_entries(&mut list, self.id, c.address_size)?;
            self.verified.insert(offset);
        }
        Ok(())
    }
}

fn check_entries(input: &mut Reader<'_>, id: SectionId, width: u8) -> Result<()> {
    use gimli::constants as g;
    let locations = id == SectionId::DebugLocLists;
    loop {
        if input.is_empty() {
            return Err(format!("{} list lacks an explicit terminator", id.name()).into());
        }
        let op = input.read_u8()?;
        // Match equivalent RLE and LLE operand layouts. A location description
        // follows each location range and DW_LLE_default_location.
        let (addresses, integers, expression) = match (locations, g::DwLle(op), g::DwRle(op)) {
            (true, g::DW_LLE_end_of_list, _) | (false, _, g::DW_RLE_end_of_list) => return Ok(()),
            (true, g::DW_LLE_base_addressx, _) | (false, _, g::DW_RLE_base_addressx) => {
                (0, 1, false)
            }
            (true, g::DW_LLE_base_address, _) | (false, _, g::DW_RLE_base_address) => (1, 0, false),
            (true, g::DW_LLE_startx_endx | g::DW_LLE_startx_length | g::DW_LLE_offset_pair, _)
            | (false, _, g::DW_RLE_startx_endx | g::DW_RLE_startx_length | g::DW_RLE_offset_pair) => {
                (0, 2, locations)
            }
            (true, g::DW_LLE_start_end, _) | (false, _, g::DW_RLE_start_end) => (2, 0, locations),
            (true, g::DW_LLE_start_length, _) | (false, _, g::DW_RLE_start_length) => {
                (1, 1, locations)
            }
            (true, g::DW_LLE_default_location, _) => (0, 0, true),
            _ => return Err(format!("unknown {} entry 0x{op:x}", id.name()).into()),
        };
        input.skip(addresses * usize::from(width))?;
        for _ in 0..integers {
            input.read_uleb128()?;
        }
        if expression {
            let length = usize::try_from(input.read_uleb128()?)?;
            input.skip(length)?;
        }
    }
}
