use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::elf::ExecutableRanges;
use crate::lists::ListSection;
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
        let mut operations = expr.clone().operations(encoding);
        while let Some(operation) = operations.next()? {
            match operation {
                Operation::EntryValue { expression } => pending.push(Expression(expression)),
                Operation::Bra { target } | Operation::Skip { target } => {
                    use gimli::Reader as _;
                    let next = operations.offset_from(&expr);
                    let destination = next.checked_add_signed(isize::from(target));
                    if destination.is_none_or(|offset| offset > expr.0.len()) {
                        return Err("branch outside its DWARF expression".into());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

// The line program can advance to the exclusive end of the last instruction.
// Keep that PC wide while gimli decodes the instructions and file table.
#[derive(Default)]
struct LinePosition {
    address: u128,
    op_index: u128,
}

impl LinePosition {
    fn advance(&mut self, operations: u64, encoding: &g::LineEncoding) {
        let operations = self.op_index + u128::from(operations);
        let max_ops = u128::from(encoding.maximum_operations_per_instruction);
        self.address += u128::from(encoding.minimum_instruction_length) * (operations / max_ops);
        self.op_index = operations % max_ops;
    }
}

fn lines(
    unit: &Unit<Reader<'_>>,
    code: &ExecutableRanges,
    allow_cleared: bool,
    counts: &mut Counts,
) -> Result<u128> {
    use g::LineInstruction as Op;
    let Some(mut program) = unit.line_program.clone() else {
        return Ok(0);
    };
    let header = program.header();
    let encoding = header.line_encoding();
    let opcode_base = header.opcode_base();
    let limit = 1u128 << (8 * header.address_size());
    let mut instructions = header.instructions();
    let mut position = LinePosition::default();
    let mut file = 1;
    let mut discarded = false;
    let mut cleared_sequence = false;
    let mut cleared_end = 0;
    let mut first = None;
    let mut previous = None;
    while let Some(instruction) = instructions.next_instruction(program.header())? {
        let emission = match instruction {
            Op::SetAddress(value) => {
                let address = u128::from(value);
                let live = code.contains(value, address);
                if live && previous.is_some_and(|last| address < last) {
                    return Err("line address decreases within a sequence".into());
                }
                // Some linkers use zero, -1, or -2 for discarded code. ELF may
                // also map those addresses as real instructions.
                cleared_sequence = allow_cleared && address == 0 && previous.is_none();
                discarded = !cleared_sequence
                    && !live
                    && (address < position.address || address >= limit - 2);
                if !discarded {
                    position = LinePosition {
                        address,
                        op_index: 0,
                    };
                }
                continue;
            }
            Op::SetFile(value) => {
                file = value;
                continue;
            }
            Op::DefineFile(entry) => {
                g::LineProgram::add_file(&mut program, entry);
                continue;
            }
            Op::EndSequence => Some(true),
            _ if discarded => continue,
            Op::Copy => Some(false),
            Op::FixedAddPc(bytes) => {
                position.address += u128::from(bytes);
                position.op_index = 0;
                None
            }
            Op::AdvancePc(operations) => {
                position.advance(operations, &encoding);
                None
            }
            Op::ConstAddPc => {
                position.advance(
                    u64::from((255 - opcode_base) / encoding.line_range),
                    &encoding,
                );
                None
            }
            Op::Special(opcode) => {
                position.advance(
                    u64::from((opcode - opcode_base) / encoding.line_range),
                    &encoding,
                );
                Some(false)
            }
            _ => continue,
        };
        if position.address > limit {
            return Err("line address outside a valid address range".into());
        }
        let Some(end) = emission else {
            continue;
        };
        if !discarded {
            if previous.is_some_and(|last| position.address < last) {
                return Err("line address decreases within a sequence".into());
            }
            if !end {
                if program.header().file(file).is_none() {
                    return Err("line row references absent file".into());
                }
                if first.is_none() {
                    first = Some(
                        u64::try_from(position.address)
                            .map_err(|_| "line starts outside a valid .text range")?,
                    );
                }
                previous = Some(position.address);
            }
            if cleared_sequence {
                if first.is_some() {
                    cleared_end = cleared_end.max(position.address.max(1));
                }
            } else {
                if first.is_some_and(|start| !code.contains(start, position.address)) {
                    return Err("line sequence outside a valid .text range".into());
                }
                counts.line_rows += 1;
            }
        }
        if end {
            position = LinePosition::default();
            file = 1;
            discarded = false;
            cleared_sequence = false;
            first = None;
            previous = None;
        }
    }
    if previous.is_some() {
        return Err("final row is missing DW_LNE_end_sequence".into());
    }
    Ok(cleared_end)
}

type DieOffset = (g::SectionId, usize);

#[derive(Clone, Copy)]
enum Target {
    Die(DieOffset),
    Signature(g::DebugTypeSignature),
}

#[derive(Default)]
struct References {
    entries: HashMap<DieOffset, DwTag>,
    signatures: HashMap<g::DebugTypeSignature, DieOffset>,
    pending: Vec<(Target, DwAt)>,
}

impl References {
    fn verify(self) -> Result<()> {
        for (target, attr) in self.pending {
            let (section, offset) = match target {
                Target::Die(offset) => offset,
                Target::Signature(signature) => {
                    *self.signatures.get(&signature).ok_or_else(|| {
                        format!(
                            "{attr} references unknown type signature 0x{:016x}",
                            signature.0
                        )
                    })?
                }
            };
            let Some(&tag) = self.entries.get(&(section, offset)) else {
                return Err(format!(
                    "{attr} target {}+0x{offset:x} is not a DIE boundary",
                    section.name()
                )
                .into());
            };
            let allowed = match attr {
                g::DW_AT_type | g::DW_AT_containing_type => is_type(tag),
                g::DW_AT_call_parameter => tag == g::DW_TAG_formal_parameter,
                g::DW_AT_call_origin => tag == g::DW_TAG_subprogram,
                g::DW_AT_sibling => true, // A sibling may point to the end of a child list.
                _ => tag != g::DW_TAG_null,
            };
            if !allowed {
                return Err(
                    format!("{attr} refers to {tag} at {}+0x{offset:x}", section.name()).into(),
                );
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
    location_lists: &mut ListSection,
    cleared_scope: &ClearedScope,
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
            g::DW_AT_GNU_locviews => {
                let encoding = unit.encoding();
                let offset_form = match (encoding.version, encoding.format) {
                    (2 | 3, g::Format::Dwarf32) => g::DW_FORM_data4,
                    (2 | 3, g::Format::Dwarf64) => g::DW_FORM_data8,
                    _ => g::DW_FORM_sec_offset,
                };
                if attr.form() != offset_form {
                    return Err("DW_AT_GNU_locviews requires a location-section offset".into());
                }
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
                Some(Target::Die((
                    unit.header.section(),
                    offset.to_unit_section_offset(&unit.header).0,
                )))
            }
            Value::DebugInfoRef(offset) => Some(Target::Die((g::SectionId::DebugInfo, offset.0))),
            Value::DebugTypesRef(signature) => Some(Target::Signature(signature)),
            Value::DebugStrRef(_) | Value::DebugStrOffsetsIndex(_) | Value::DebugLineStrRef(_) => {
                dwarf.attr_string(unit, value)?;
                None
            }
            Value::Exprloc(expr) => {
                expression(expr, unit.encoding(), counts)?;
                None
            }
            Value::LocationListsRef(_) | Value::DebugLocListsIndex(_) => {
                location_lists.check(unit.encoding(), unit.loclists_base.0, &value)?;
                let mut locations = dwarf
                    .attr_locations(unit, value)?
                    .ok_or("invalid location list")?;
                while let Some(location) = locations.next()? {
                    let range = location.range;
                    // DW_LLE_default_location covers all addresses by definition.
                    let cleared = covers(cleared_scope, range.begin, u128::from(range.end));
                    if !cleared
                        && !(range.begin == 0 && range.end == u64::MAX)
                        && !code.contains(range.begin, u128::from(range.end))
                    {
                        return Err(format!(
                            "location 0x{:x}..0x{:x} outside a valid .text range",
                            range.begin, range.end
                        )
                        .into());
                    }
                    if !cleared {
                        counts.locations += 1;
                    }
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

// Linker-discarded ranges are meaningful only within their original compilation unit.
#[derive(Default)]
struct DiscardedFunctions {
    allowed: bool,
    required_end: u128,
    function_end: u128,
}

type ClearedScope = Option<Rc<[(u64, u128)]>>;

fn covers(scope: &ClearedScope, begin: u64, end: u128) -> bool {
    scope.as_ref().is_some_and(|spans| {
        let at = spans.partition_point(|&(low, _)| low <= begin);
        at > 0 && u128::from(begin) <= end && end <= spans[at - 1].1
    })
}

fn ranges(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    entry: &g::DebuggingInformationEntry<Reader<'_>>,
    code: &ExecutableRanges,
    counts: &mut Counts,
    range_lists: &mut ListSection,
    inherited: &ClearedScope,
    discarded: &mut DiscardedFunctions,
) -> Result<ClearedScope> {
    let mut cleared_spans = Vec::new();
    let mut check = |begin, end| -> Result<()> {
        let inside = if entry.tag() == g::DW_TAG_compile_unit {
            code.contains_envelope(begin, end)
        } else {
            code.contains(begin, end)
        };
        let zero = discarded.allowed
            && begin == 0
            && end > 0
            && matches!(entry.tag(), g::DW_TAG_subprogram | g::DW_TAG_compile_unit);
        let cleared = zero || covers(inherited, begin, end);
        if end < u128::from(begin)
            || end > 1u128 << (8 * unit.encoding().address_size)
            || (u128::from(begin) < end && !inside && !cleared)
        {
            return Err(format!(
                "{} range 0x{begin:x}..0x{end:x} outside a valid .text range",
                entry.tag()
            )
            .into());
        }
        if cleared {
            discarded.required_end = discarded.required_end.max(end);
            if zero && entry.tag() == g::DW_TAG_subprogram {
                discarded.function_end = discarded.function_end.max(end);
            }
            if entry.tag() != g::DW_TAG_compile_unit && u128::from(begin) < end {
                cleared_spans.push((begin, end));
            }
        } else {
            counts.ranges += 1;
        }
        Ok(())
    };
    if let Some(attr) = entry.attr_value(g::DW_AT_ranges) {
        range_lists.check(unit.encoding(), unit.rnglists_base.0, &attr)?;
        let mut list = dwarf
            .attr_ranges(unit, attr)?
            .ok_or("invalid DW_AT_ranges form")?;
        while let Some(range) = list.next()? {
            check(range.begin, u128::from(range.end))?;
        }
    } else if let Some(high) = entry.attr_value(g::DW_AT_high_pc) {
        let low = entry
            .attr_value(g::DW_AT_low_pc)
            .ok_or("DW_AT_high_pc without DW_AT_low_pc")?;
        let begin = dwarf
            .attr_address(unit, low)?
            .ok_or("invalid DW_AT_low_pc form")?;
        let end = match high {
            Value::Udata(size) => u128::from(begin) + u128::from(size),
            value => u128::from(
                dwarf
                    .attr_address(unit, value)?
                    .ok_or("invalid DW_AT_high_pc form")?,
            ),
        };
        check(begin, end)?;
    } else {
        return Ok(if entry.tag() == g::DW_TAG_subprogram {
            None
        } else {
            inherited.clone()
        });
    }
    if cleared_spans.is_empty() {
        return Ok(None);
    }
    cleared_spans.sort_unstable();
    let mut merged: Vec<(u64, u128)> = Vec::new();
    for (begin, end) in cleared_spans {
        if let Some(last) = merged.last_mut()
            && u128::from(begin) <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((begin, end));
        }
    }
    Ok(Some(merged.into()))
}

fn address_table(
    dwarf: &Dwarf<Reader<'_>>,
    compilation_units: &HashMap<usize, (u8, u128)>,
    code: &ExecutableRanges,
    original: bool,
) -> Result<()> {
    use gimli::{Reader as _, Section as _};

    let table = &dwarf.debug_aranges;
    for header in table.headers() {
        let header = header?;
        let encoding = header.encoding();
        let width = encoding.address_size;
        let unit = header.debug_info_offset().0;
        let discarded_end = compilation_units
            .get(&unit)
            .filter(|(cu_width, _)| *cu_width == width)
            .map(|(_, end)| *end);
        let Some(discarded_end) = discarded_end else {
            return Err(format!(
                ".debug_aranges refers to an absent or incompatible CU at 0x{unit:x}"
            )
            .into());
        };
        // Read the whole contribution. The general-purpose iterator tolerates
        // missing terminators and short trailing tuples in compiler output.
        let prefix = usize::from(encoding.format.initial_length_size());
        let size = prefix + header.length();
        let tuple = 2 * usize::from(width);
        let header_size = prefix + 4 + usize::from(encoding.format.word_size());
        let start = header_size.next_multiple_of(tuple);
        if size < start + tuple || !(size - start).is_multiple_of(tuple) {
            return Err("truncated .debug_aranges tuple or terminator".into());
        }
        let mut section = table.reader().clone();
        section.skip(header.offset().0 + start)?;
        let mut tuples = section.split(size - start)?;
        while !tuples.is_empty() {
            let begin = tuples.read_address(width)?;
            let length = tuples.read_address(width)?;
            if begin == 0 && length == 0 {
                // Linkers may zero a discarded range before the final terminator.
                continue;
            }
            if tuples.is_empty() {
                return Err("missing .debug_aranges terminator".into());
            }
            let end = u128::from(begin) + u128::from(length);
            if end > 1u128 << (8 * width)
                || (!code.contains(begin, end)
                    && !(original && code.contains_allocation(begin, end))
                    && !(begin == 0 && end <= discarded_end))
            {
                return Err(format!(
                    ".debug_aranges tuple 0x{begin:x}..0x{end:x} outside a valid address range"
                )
                .into());
            }
        }
    }
    Ok(())
}

pub fn verify(
    dwarf: &Dwarf<Reader<'_>>,
    code: &ExecutableRanges,
    original: bool,
    location_lists: &mut ListSection,
    range_lists: &mut ListSection,
) -> Result<Counts> {
    let mut counts = Counts::default();
    let mut refs = References::default();
    let mut compilation_units = HashMap::new();
    let mut verified_lines = HashMap::new();
    for header in dwarf.units().chain(dwarf.type_units()) {
        let header = header?;
        let section = header.section();
        match header.type_() {
            g::UnitType::Type {
                type_signature,
                type_offset,
            }
            | g::UnitType::SplitType {
                type_signature,
                type_offset,
            } => {
                if !type_offset.is_in_bounds(&header) {
                    return Err("type-unit signature offset outside its unit".into());
                }
                let target = (section, type_offset.to_unit_section_offset(&header).0);
                refs.signatures.insert(type_signature, target);
                refs.pending.push((Target::Die(target), g::DW_AT_type));
            }
            _ => {
                compilation_units.insert(header.offset().0, (header.address_size(), 0));
            }
        }
        let unit = dwarf.unit(header)?;
        let mut entries = unit.entries();
        let mut parents: Vec<(DwTag, ClearedScope)> = Vec::new();
        let mut discarded = DiscardedFunctions {
            allowed: original && !code.contains_allocation(0, 1),
            ..Default::default()
        };
        let mut root = false;
        while entries.next_entry()? {
            let offset = (
                section,
                entries.offset().to_unit_section_offset(&unit.header).0,
            );
            let Some(entry) = entries.current() else {
                refs.entries.insert(offset, g::DW_TAG_null);
                parents.pop().ok_or("unexpected null DIE")?;
                continue;
            };
            refs.entries.insert(offset, entry.tag());
            if parents.is_empty() {
                let matches_unit = match unit.header.type_() {
                    g::UnitType::Compilation => {
                        entry.tag() == g::DW_TAG_compile_unit
                            || (unit.encoding().version < 5
                                && entry.tag() == g::DW_TAG_partial_unit)
                    }
                    g::UnitType::Partial => entry.tag() == g::DW_TAG_partial_unit,
                    g::UnitType::Skeleton(_) => entry.tag() == g::DW_TAG_skeleton_unit,
                    g::UnitType::SplitCompilation(_) => entry.tag() == g::DW_TAG_compile_unit,
                    g::UnitType::Type { .. } | g::UnitType::SplitType { .. } => {
                        entry.tag() == g::DW_TAG_type_unit
                    }
                };
                if root || !matches_unit {
                    return Err("invalid root DIE".into());
                }
                root = true;
            }
            if entry.tag() == g::DW_TAG_call_site_parameter
                && parents.last().map(|(tag, _)| *tag) != Some(g::DW_TAG_call_site)
            {
                return Err("call-site parameter outside call site".into());
            }
            let inherited = parents.last().and_then(|(_, scope)| scope.clone());
            let scope = ranges(
                dwarf,
                &unit,
                entry,
                code,
                &mut counts,
                range_lists,
                &inherited,
                &mut discarded,
            )?;
            attributes(
                dwarf,
                &unit,
                entry,
                &mut refs,
                &mut counts,
                code,
                location_lists,
                &scope,
            )?;
            if entry.has_children() {
                parents.push((entry.tag(), scope));
            }
            counts.entries += 1;
        }
        if !root || !parents.is_empty() {
            return Err("incomplete DIE tree".into());
        }
        if let Some(program) = &unit.line_program {
            let header = program.header();
            // DWARF 2–4 line tables inherit their address size from the unit.
            // Row validation uses only this header and the ELF code ranges.
            let key = (header.offset().0, header.encoding());
            let end = match verified_lines.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    *entry.insert(lines(&unit, code, discarded.allowed, &mut counts)?)
                }
            };
            discarded.required_end = discarded.required_end.max(end);
        }
        if discarded.required_end > discarded.function_end {
            return Err("unmapped original range exceeds discarded function evidence".into());
        }
        if section == g::SectionId::DebugInfo
            && let Some((_, end)) = compilation_units.get_mut(&unit.header.offset().0)
        {
            *end = discarded.function_end;
        }
        counts.units += 1;
    }
    if counts.units == 0 && !original {
        return Err("missing DWARF compilation unit".into());
    }
    refs.verify()?;
    address_table(dwarf, &compilation_units, code, original)?;
    Ok(counts)
}
