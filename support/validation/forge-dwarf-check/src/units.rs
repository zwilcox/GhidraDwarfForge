use std::collections::{HashMap, HashSet};

use crate::elf::ExecutableRanges;
use crate::{Reader, Result};
use gimli::{
    self as g, AttributeValue as Value, DwAt, DwTag, Dwarf, Encoding, Expression, Operation, Unit,
};

#[derive(Default)]
pub struct Counts {
    pub units: usize,
    pub entries: usize,
    pub attributes: usize,
    pub references: usize,
    pub ranges: usize,
    pub line_rows: usize,
    pub locations: usize,
    pub expressions: usize,
}

fn is_type(tag: DwTag) -> bool {
    matches!(
        tag,
        g::DW_TAG_array_type
            | g::DW_TAG_class_type
            | g::DW_TAG_enumeration_type
            | g::DW_TAG_pointer_type
            | g::DW_TAG_reference_type
            | g::DW_TAG_string_type
            | g::DW_TAG_structure_type
            | g::DW_TAG_subroutine_type
            | g::DW_TAG_typedef
            | g::DW_TAG_union_type
            | g::DW_TAG_ptr_to_member_type
            | g::DW_TAG_set_type
            | g::DW_TAG_subrange_type
            | g::DW_TAG_base_type
            | g::DW_TAG_const_type
            | g::DW_TAG_file_type
            | g::DW_TAG_packed_type
            | g::DW_TAG_thrown_type
            | g::DW_TAG_volatile_type
            | g::DW_TAG_restrict_type
            | g::DW_TAG_interface_type
            | g::DW_TAG_unspecified_type
            | g::DW_TAG_shared_type
            | g::DW_TAG_rvalue_reference_type
            | g::DW_TAG_coarray_type
            | g::DW_TAG_dynamic_type
            | g::DW_TAG_atomic_type
            | g::DW_TAG_immutable_type
            | g::DW_TAG_generic_subrange
            | g::DW_TAG_template_alias
    )
}

fn expression(
    value: Expression<Reader<'_>>,
    encoding: Encoding,
    counts: &mut Counts,
) -> Result<()> {
    // Nested entry values contain real DWARF expressions too.
    let mut pending = vec![value];
    while let Some(expr) = pending.pop() {
        counts.expressions += 1;
        let mut operations = expr.operations(encoding);
        while let Some(operation) = operations.next()? {
            if let Operation::EntryValue { expression } = operation {
                pending.push(Expression(expression));
            }
        }
    }
    Ok(())
}

fn lines(unit: &Unit<Reader<'_>>, code: &ExecutableRanges, counts: &mut Counts) -> Result<()> {
    let Some(mut program) = unit.line_program.clone() else {
        return Ok(());
    };
    let mut instructions = program.header().instructions();
    let mut row = g::LineRow::new(program.header());
    let mut tombstone = false;
    let mut first = None;
    let mut previous = None;
    while let Some(instruction) = instructions.next_instruction(program.header())? {
        let set_address = match &instruction {
            g::LineInstruction::SetAddress(address) => Some(*address),
            _ => None,
        };
        let emitted = row.execute(instruction, &mut program)?;
        if let Some(address) = set_address {
            // gimli skips a decreasing set_address as a discarded linker range.
            // A backward jump into live code must still fail this validation.
            if previous.is_some_and(|last| address < last) && code.contains(address, address) {
                return Err("line address decreases within a sequence".into());
            }
            tombstone = row.address() != address;
        }
        if !emitted {
            continue;
        }
        if tombstone {
            if row.end_sequence() {
                tombstone = false;
            }
            row.reset(program.header());
            continue;
        }
        counts.line_rows += 1;
        let address = row.address();
        if previous.is_some_and(|p| p > address) {
            return Err("line address decreases within a sequence".into());
        }
        if row.end_sequence() {
            if let Some(start) = first {
                if !code.contains(start, address) {
                    return Err("line sequence outside a valid .text range".into());
                }
            }
            first = None;
            previous = None;
        } else {
            if program.header().file(row.file_index()).is_none() {
                return Err("line row references absent file".into());
            }
            if !code.contains(address, address) {
                return Err("line row outside a valid .text range".into());
            }
            first.get_or_insert(address);
            previous = Some(address);
        }
        row.reset(program.header());
    }
    if previous.is_some() {
        return Err("final row is missing DW_LNE_end_sequence".into());
    }
    Ok(())
}

#[derive(Default)]
struct References {
    entries: HashMap<usize, DwTag>,
    pending: Vec<(usize, DwAt)>,
}

impl References {
    fn verify(self) -> Result<()> {
        for (target, attr) in self.pending {
            let Some(&tag) = self.entries.get(&target) else {
                return Err(format!("{attr} target 0x{target:x} is not a DIE boundary").into());
            };
            let allowed = match attr {
                g::DW_AT_type | g::DW_AT_containing_type => is_type(tag),
                g::DW_AT_call_parameter => tag == g::DW_TAG_formal_parameter,
                g::DW_AT_call_origin => tag == g::DW_TAG_subprogram,
                g::DW_AT_sibling => true, // A sibling may point to the end of a child list.
                _ => tag != g::DW_TAG_null,
            };
            if !allowed {
                return Err(format!("{attr} refers to {tag} at 0x{target:x}").into());
            }
        }
        Ok(())
    }
}

fn attributes(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    entry: &g::DebuggingInformationEntry<Reader<'_>>,
    refs: &mut References,
    counts: &mut Counts,
    code: &ExecutableRanges,
) -> Result<()> {
    let mut seen = HashSet::new();
    let tag = entry.tag();
    for attr in entry.attrs() {
        counts.attributes += 1;
        let name = attr.name();
        if !seen.insert(name) {
            return Err(format!("duplicate {name} on {tag}").into());
        }
        match name {
            g::DW_AT_GNU_vector => {
                if tag != g::DW_TAG_array_type
                    || !matches!(attr.form(), g::DW_FORM_flag | g::DW_FORM_flag_present)
                {
                    return Err("DW_AT_GNU_vector requires an array type and flag form".into());
                }
            }
            g::DW_AT_GNU_locviews if attr.form() != g::DW_FORM_sec_offset => {
                return Err("DW_AT_GNU_locviews requires a location-section offset".into());
            }
            g::DW_AT_low_pc | g::DW_AT_return_addr if tag == g::DW_TAG_subroutine_type => {
                return Err(format!("{name} is invalid on {tag}").into());
            }
            g::DW_AT_calling_convention => {
                let Some(value) = attr.udata_value() else {
                    return Err("invalid calling convention form".into());
                };
                if !(1..=5).contains(&value) && !(0x40..=0xff).contains(&value) {
                    return Err(format!("unknown DW_AT_calling_convention 0x{value:x}").into());
                }
            }
            _ => {}
        }
        let value = attr.value();
        let target = match value {
            Value::UnitRef(offset) => {
                if offset.0 >= unit.header.length_including_self() {
                    return Err("reference outside its CU".into());
                }
                Some(
                    offset
                        .to_debug_info_offset(&unit.header)
                        .ok_or("invalid CU offset")?
                        .0,
                )
            }
            Value::DebugInfoRef(offset) => Some(offset.0),
            Value::DebugStrRef(_) | Value::DebugStrOffsetsIndex(_) | Value::DebugLineStrRef(_) => {
                dwarf.attr_string(unit, value)?;
                None
            }
            Value::Exprloc(expr) => {
                expression(expr, unit.encoding(), counts)?;
                None
            }
            Value::LocationListsRef(_) | Value::DebugLocListsIndex(_) => {
                let mut locations = dwarf
                    .attr_locations(unit, value)?
                    .ok_or("invalid location list")?;
                while let Some(location) = locations.next()? {
                    let range = location.range;
                    // DW_LLE_default_location covers all addresses by definition.
                    if !(range.begin == 0 && range.end == u64::MAX)
                        && !code.contains(range.begin, range.end)
                    {
                        return Err(format!(
                            "location 0x{:x}..0x{:x} outside a valid .text range",
                            range.begin, range.end
                        )
                        .into());
                    }
                    counts.locations += 1;
                    expression(location.data, unit.encoding(), counts)?;
                }
                None
            }
            _ => None,
        };
        if let Some(offset) = target {
            refs.pending.push((offset, name));
            counts.references += 1;
        } else if matches!(
            name,
            g::DW_AT_type
                | g::DW_AT_containing_type
                | g::DW_AT_call_origin
                | g::DW_AT_call_parameter
                | g::DW_AT_specification
                | g::DW_AT_abstract_origin
        ) {
            return Err(format!("{name} lacks a resolvable reference").into());
        }
    }
    Ok(())
}

fn ranges(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    entry: &g::DebuggingInformationEntry<Reader<'_>>,
    code: &ExecutableRanges,
    counts: &mut Counts,
) -> Result<()> {
    let mut check = |begin, end| -> Result<()> {
        let inside = if entry.tag() == g::DW_TAG_compile_unit {
            code.contains_envelope(begin, end)
        } else {
            code.contains(begin, end)
        };
        if end < begin || (begin < end && !inside) {
            return Err(format!(
                "{} range 0x{begin:x}..0x{end:x} outside a valid .text range",
                entry.tag()
            )
            .into());
        }
        counts.ranges += 1;
        Ok(())
    };
    if let Some(attr) = entry.attr_value(g::DW_AT_ranges) {
        let mut list = dwarf
            .attr_ranges(unit, attr)?
            .ok_or("invalid DW_AT_ranges form")?;
        while let Some(range) = list.next()? {
            check(range.begin, range.end)?;
        }
    } else if let Some(high) = entry.attr_value(g::DW_AT_high_pc) {
        let low = entry
            .attr_value(g::DW_AT_low_pc)
            .ok_or("DW_AT_high_pc without DW_AT_low_pc")?;
        let begin = dwarf
            .attr_address(unit, low)?
            .ok_or("invalid DW_AT_low_pc form")?;
        let end = match high {
            Value::Udata(size) => begin.checked_add(size).ok_or("DW_AT_high_pc overflow")?,
            value => dwarf
                .attr_address(unit, value)?
                .ok_or("invalid DW_AT_high_pc form")?,
        };
        check(begin, end)?;
    }
    Ok(())
}

pub fn verify(
    dwarf: &Dwarf<Reader<'_>>,
    code: &ExecutableRanges,
    original: bool,
) -> Result<Counts> {
    let mut counts = Counts::default();
    let mut refs = References::default();
    let mut headers = dwarf.units();
    while let Some(header) = headers.next()? {
        let unit = dwarf.unit(header)?;
        let mut entries = unit.entries();
        let mut parents = Vec::new();
        let mut root = false;
        while entries.next_entry()? {
            let offset = entries
                .offset()
                .to_debug_info_offset(&unit.header)
                .ok_or("invalid DIE offset")?
                .0;
            let Some(entry) = entries.current() else {
                refs.entries.insert(offset, g::DW_TAG_null);
                parents.pop().ok_or("unexpected null DIE")?;
                continue;
            };
            refs.entries.insert(offset, entry.tag());
            if parents.is_empty() {
                if root
                    || !matches!(
                        entry.tag(),
                        g::DW_TAG_compile_unit
                            | g::DW_TAG_partial_unit
                            | g::DW_TAG_type_unit
                            | g::DW_TAG_skeleton_unit
                    )
                {
                    return Err("invalid root DIE".into());
                }
                root = true;
            }
            if entry.tag() == g::DW_TAG_call_site_parameter
                && parents.last() != Some(&g::DW_TAG_call_site)
            {
                return Err("call-site parameter outside call site".into());
            }
            if entry.has_children() {
                parents.push(entry.tag());
            }
            attributes(dwarf, &unit, entry, &mut refs, &mut counts, code)?;
            ranges(dwarf, &unit, entry, code, &mut counts)?;
            counts.entries += 1;
        }
        if !root || !parents.is_empty() {
            return Err("incomplete DIE tree".into());
        }
        lines(&unit, code, &mut counts)?;
        counts.units += 1;
    }
    if counts.units == 0 && !original {
        return Err("missing DWARF compilation unit".into());
    }
    refs.verify()?;
    Ok(counts)
}
