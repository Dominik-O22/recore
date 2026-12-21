//! Which registers hold pointers to structs, instruction by instruction, as the DWARF locations
//! of the variables and parameters in scope there say.

use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;

use anyhow::Result;
use object::{Object, ObjectSection, ObjectSymbol};
use recore::image::Machine;

use super::{Slice, with_reader};
use crate::types::{Type, TypeId, Types};

/// Code in which a register gives a variable or parameter that points to a struct or union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub code: Range<u64>,
    /// The register's DWARF number.
    pub register: u16,
    /// What to add to the register to get the variable: 0 where it holds the variable itself, -8
    /// where it holds the address of a member 8 bytes in.
    pub offset: i64,
    /// The struct or union, a [`Type::Composite`].
    pub to: TypeId,
    /// The variable's name.
    pub name: String,
}

/// What the debug information of a program says of pointers to structs in registers.
pub struct Holding {
    pub types: Types,
    /// Sorted by where the code starts.
    pub held: Vec<Held>,
    /// The code of every function, sorted. A function in several pieces has a range for each.
    pub functions: Vec<Range<u64>>,
    /// The names the source gives structs and unions. [`Types`] tells two of one name apart by a
    /// number after the second's.
    pub names: HashSet<String>,
    /// The sections that hold code: where each starts, and its bytes.
    pub code: Vec<(u64, Vec<u8>)>,
    /// The names of the functions, by address.
    pub symbols: std::collections::BTreeMap<u64, String>,
}

/// Code in which a variable is the register of this DWARF number plus an offset.
type InRegister = (Range<u64>, u16, i64);

/// What one unit says before its types are read: the variables that are in a register somewhere,
/// each with the code and the register, and the code of its functions.
#[derive(Default)]
struct Places {
    variables: Vec<(gimli::UnitOffset, Vec<InRegister>)>,
    functions: Vec<Range<u64>>,
}

impl Places {
    fn walk<'a>(&mut self, dwarf: &gimli::Dwarf<Slice<'a>>, unit: &gimli::Unit<Slice<'a>>) -> gimli::Result<()> {
        // The functions, inlined calls and blocks around the current entry that have code.
        let mut open: Vec<(isize, Vec<Range<u64>>)> = Vec::new();
        let mut attrs = Vec::new();
        let mut entries = unit.entries_raw(None)?;
        while !entries.is_empty() {
            let (offset, depth) = (entries.next_offset(), entries.next_depth());
            let Some(abbreviation) = entries.read_abbreviation()? else { continue };
            while open.last().is_some_and(|scope| depth <= scope.0) {
                open.pop();
            }
            let tag = abbreviation.tag();
            let scope = matches!(tag, gimli::DW_TAG_subprogram | gimli::DW_TAG_inlined_subroutine | gimli::DW_TAG_lexical_block);
            let variable = matches!(tag, gimli::DW_TAG_variable | gimli::DW_TAG_formal_parameter) && !open.is_empty();
            if !scope && !variable {
                entries.skip_attributes(abbreviation.attributes())?;
                continue;
            }
            entries.read_attributes(abbreviation.attributes(), &mut attrs)?;
            let value = |name| attrs.iter().find(|attr| attr.name() == name).map(|attr| attr.value());
            if scope {
                let ranges = match (value(gimli::DW_AT_low_pc), value(gimli::DW_AT_high_pc), value(gimli::DW_AT_ranges)) {
                    (_, _, Some(ranges)) => {
                        let mut found = Vec::new();
                        if let Some(mut ranges) = dwarf.attr_ranges(unit, ranges)? {
                            while let Some(range) = ranges.next()? {
                                found.push(range.begin..range.end);
                            }
                        }
                        found
                    }
                    (Some(low), Some(high), None) => {
                        let low = dwarf.attr_address(unit, low)?;
                        // The end is an address, or a length from the start.
                        let high = match high.udata_value() {
                            Some(length) => low.map(|low| low + length),
                            None => dwarf.attr_address(unit, high)?,
                        };
                        low.zip(high).map(|(low, high)| low..high).into_iter().collect()
                    }
                    _ => Vec::new(),
                };
                if tag == gimli::DW_TAG_subprogram {
                    self.functions.extend(ranges.iter().filter(|range| range.start != 0).cloned());
                }
                // A block that says nothing of its code is wherever the scope around it is.
                let ranges = if ranges.is_empty() && tag == gimli::DW_TAG_lexical_block { open.last().map_or_else(Vec::new, |scope| scope.1.clone()) } else { ranges };
                open.push((depth, ranges));
                continue;
            }
            let scope = &open.last().expect("checked above").1;
            let places = match value(gimli::DW_AT_location) {
                Some(gimli::AttributeValue::Exprloc(location)) => register(location, unit.encoding()).map(|(register, offset)| scope.iter().map(|code| (code.clone(), register, offset)).collect()).unwrap_or_default(),
                Some(list) => {
                    let mut places = Vec::new();
                    if let Some(mut list) = dwarf.attr_locations(unit, list)? {
                        while let Some(entry) = list.next()? {
                            let Some((register, offset)) = register(entry.data, unit.encoding()) else { continue };
                            let within = scope.iter().map(|code| (code.start.max(entry.range.begin)..code.end.min(entry.range.end), register, offset));
                            places.extend(within.filter(|(code, ..)| !code.is_empty()));
                        }
                    }
                    places
                }
                None => Vec::new(),
            };
            if !places.is_empty() {
                self.variables.push((offset, places));
            }
        }
        Ok(())
    }
}

/// The register a location says a variable is in, and what to add to it: `DW_OP_regN`, or
/// `DW_OP_bregN` with an offset as the value. Not what a register held on entry, nor a variable
/// in the memory a register points to.
fn register(location: gimli::Expression<Slice>, encoding: gimli::Encoding) -> Option<(u16, i64)> {
    let mut operations = location.operations(encoding);
    match (operations.next(), operations.next(), operations.next()) {
        (Ok(Some(gimli::Operation::Register { register })), Ok(None), _) => Some((register.0, 0)),
        (Ok(Some(gimli::Operation::RegisterOffset { register, offset, .. })), Ok(Some(gimli::Operation::StackValue)), Ok(None)) => Some((register.0, offset)),
        _ => None,
    }
}

/// The struct or union that a value of type `id` points to, if its size is known.
fn pointee(types: &Types, id: TypeId) -> Option<TypeId> {
    match types.get(types.untypedef(id)) {
        Type::Pointer(to) => Some(types.untypedef(*to)).filter(|&to| matches!(types.get(to), Type::Composite { size: 1.., .. })),
        _ => None,
    }
}

/// Reads from the DWARF of the file at `path`, of a program for `machine`, which registers hold
/// pointers to structs where.
pub fn held(path: &Path, machine: Machine) -> Result<Holding> {
    let survey = |dwarf: &gimli::Dwarf<Slice>, unit: &gimli::Unit<Slice>| {
        let mut places = Places::default();
        // A unit that cannot be read to its end still gave what came before.
        let _ = places.walk(dwarf, unit);
        places
    };
    with_reader(path, machine, true, &[], survey, |mut reader, surveys, file| {
        let (mut found, mut functions) = (Vec::new(), Vec::new());
        for (index, (_, places)) in surveys.into_iter().enumerate() {
            functions.extend(places.functions);
            found.extend(places.variables.into_iter().map(|(offset, places)| {
                let die = (index, offset);
                (reader.type_of(die), die, places)
            }));
        }
        reader.pending_members();
        let mut held = Vec::new();
        for (kind, die, places) in found {
            let Some(to) = pointee(&reader.types, kind) else { continue };
            let name = reader.qualified(die);
            held.extend(places.into_iter().map(|(code, register, offset)| Held { code, register, offset, to, name: name.clone() }));
        }
        held.sort_by_key(|held| (held.code.start, held.code.end, held.register));
        functions.sort_by_key(|code| (code.start, code.end));
        functions.dedup();
        let named: Vec<_> = reader.seen.iter().filter(|(_, id)| matches!(reader.types.get(**id), Type::Composite { .. } | Type::Typedef { .. })).map(|(&die, _)| die).collect();
        let names = named.into_iter().map(|die| reader.qualified(die)).filter(|name| !name.is_empty()).collect();
        let code = file.sections().filter(|section| section.kind() == object::SectionKind::Text).filter_map(|section| Some((section.address(), section.data().ok()?.to_vec()))).collect();
        let symbols = file.symbols().filter(|symbol| symbol.kind() == object::SymbolKind::Text).filter_map(|symbol| Some((symbol.address(), symbol.name().ok()?.to_string()))).collect();
        Ok(Holding { types: reader.types, held, functions, names, code, symbols })
    })
}
