//! Where the types and strings of a module's BTF begin.
//!
//! A module's BTF goes on from its kernel's: its first type has the id after the kernel's last,
//! its first string the offset after the kernel's strings, and neither number is in the module.
//! The section itself settles both. Its writer keeps only strings that something refers to, so
//! the highest offset any type names is that of the last string. And a type's kind says what may
//! refer to it: a function refers to a prototype, no member is a function, and every prototype
//! is there for something. Every first id that would let a type refer to one of the module's is
//! held against all of that, and one that is not the only one to pass settles nothing.

use std::collections::BTreeMap;

use super::*;

/// The id of a module's first type and the offset of its first string. A kernel's own are 1
/// and 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Split {
    pub types: u32,
    pub strings: u32,
}

/// The most references looked at to tell where the types begin. The largest module of a phone
/// takes a few hundred thousand; a crafted file that would take more is refused.
const LOOKED_AT: usize = 1 << 26;

/// What refers to a type, which says what kind it may be.
#[derive(Default)]
struct References {
    /// By a function, to its prototype.
    functions: Vec<u32>,
    /// By a pointer, a typedef or a qualifier, to anything but a function or a variable.
    chains: Vec<u32>,
    /// By a member, a parameter and what else holds a value, to a type of a value.
    values: Vec<u32>,
    /// First ids that would have a pointer, a typedef, a qualifier or an array refer to itself.
    circular: Vec<u32>,
}

impl Split {
    pub const WHOLE: Split = Split { types: 1, strings: 0 };

    pub fn of(blob: &Blob) -> Result<Split, Refused> {
        Ok(Split { types: first_type(blob).ok_or(Refused::Base)?, strings: first_string(blob).ok_or(Refused::Base)? })
    }
}

fn first_string(blob: &Blob) -> Option<u32> {
    let (&0, strings) = blob.strings.split_last()? else { return None };
    let starts: Vec<u32> = std::iter::once(0).chain(strings.iter().enumerate().filter(|(_, byte)| **byte == 0).map(|(at, _)| at as u32 + 1)).collect();
    let mut named = Vec::new();
    for entry in &blob.entries {
        named.push(entry.name);
        let stride = match entry.kind {
            STRUCT | UNION | ENUM64 => 3,
            ENUM | FUNC_PROTO => 2,
            _ => continue,
        };
        named.extend((0..entry.vlen).map(|index| blob.trailer(entry, stride * index)));
    }
    named.sort_unstable();
    named.dedup();
    let first = named.last()?.checked_sub(*starts.last()?)?;
    let own = &named[named.partition_point(|&offset| offset < first)..];
    // GCC's modules have up to a few strings nothing refers to. Three in four that fall on the
    // start of a string, and none that does not, is no accident.
    let all = own.iter().all(|offset| starts.binary_search(&(offset - first)).is_ok());
    (all && 4 * own.len() >= 3 * starts.len()).then_some(first)
}

fn first_type(blob: &Blob) -> Option<u32> {
    let mut references = References::default();
    for (index, entry) in blob.entries.iter().enumerate() {
        let mut chain = |to: u32| references.circular.extend(to.checked_sub(index as u32));
        match entry.kind {
            FUNC => references.functions.push(entry.size_or_type),
            PTR | TYPEDEF | VOLATILE | CONST | RESTRICT | TYPE_TAG => {
                chain(entry.size_or_type);
                references.chains.push(entry.size_or_type);
            }
            ARRAY => {
                chain(blob.trailer(entry, 0));
                references.values.extend([blob.trailer(entry, 0), blob.trailer(entry, 1)]);
            }
            VAR => references.values.push(entry.size_or_type),
            STRUCT | UNION => references.values.extend((0..entry.vlen).map(|index| blob.trailer(entry, 3 * index + 1))),
            FUNC_PROTO => {
                references.values.push(entry.size_or_type);
                references.values.extend((0..entry.vlen).map(|index| blob.trailer(entry, 2 * index + 1)));
            }
            _ => {}
        }
    }
    let References { functions, chains, values, circular } = &mut references;
    for ids in [&mut *functions, chains, values, circular] {
        // The highest first: those are the module's own.
        ids.sort_unstable_by(|a, b| b.cmp(a));
        ids.dedup();
    }
    let prototypes: Vec<u32> = blob.entries.iter().enumerate().filter(|(_, entry)| entry.kind == FUNC_PROTO).map(|(index, _)| index as u32).collect();
    // Without a prototype there is no function to describe, and nothing that tells a module none
    // of whose types is referred to from one of a smaller kernel.
    if prototypes.is_empty() {
        return None;
    }
    let highest = [&*functions, chains, values].into_iter().filter_map(|ids| ids.first().copied()).max()?;
    // Every id of the module's own is a number too, whichever is the first.
    let types = u32::try_from(blob.entries.len()).ok().filter(|&types| highest.checked_add(types).is_some())?;
    let has = |ids: &[u32], id: u32| ids.binary_search_by(|probe| id.cmp(probe)).is_ok();
    let mut looked_at = 0;
    let mut found = None;
    for first in (highest + 1).saturating_sub(types).max(1)..=highest {
        // Whether every one of `ids` that is the module's own is of a kind `may` takes.
        let mut all = |ids: &[u32], may: fn(u8) -> bool| {
            ids.iter().take_while(|&&id| id >= first).inspect(|_| looked_at += 1).all(|&id| blob.entries.get((id - first) as usize).is_some_and(|entry| may(entry.kind)))
        };
        let fits = all(functions, |kind| kind == FUNC_PROTO)
            && all(chains, |kind| !matches!(kind, FUNC | VAR | DATASEC | DECL_TAG))
            && all(values, |kind| !matches!(kind, FUNC | FUNC_PROTO | VAR | DATASEC | DECL_TAG))
            && !has(circular, first)
            && prototypes.iter().inspect(|_| looked_at += 1).all(|&index| has(functions, first + index) || has(chains, first + index));
        if looked_at > LOOKED_AT || fits && found.replace(first).is_some() {
            return None;
        }
    }
    found
}

/// Every type of the kernel the module refers to, with the most bytes it can have, by what the
/// module says around each of its uses: a member ends where the next one starts or its struct
/// does. `None` for one that is no member.
pub(super) fn base_types(blob: &Blob) -> BTreeMap<u32, Option<u64>> {
    let mut found: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut refer = |id: u32| {
        if blob.is_base(id) {
            found.entry(id).or_default();
        }
    };
    for entry in &blob.entries {
        match entry.kind {
            PTR | TYPEDEF | VOLATILE | CONST | RESTRICT | TYPE_TAG | FUNC | VAR => refer(entry.size_or_type),
            ARRAY => refer(blob.trailer(entry, 0)),
            STRUCT | UNION => (0..entry.vlen).for_each(|index| refer(blob.trailer(entry, 3 * index + 1))),
            FUNC_PROTO => {
                refer(entry.size_or_type);
                (0..entry.vlen).for_each(|index| refer(blob.trailer(entry, 2 * index + 1)));
            }
            _ => {}
        }
    }
    for entry in blob.entries.iter().filter(|entry| matches!(entry.kind, STRUCT | UNION)) {
        // The first bit of each member and its width if it is a bitfield.
        let place = |index: usize| {
            let offset = blob.trailer(entry, 3 * index + 2);
            if entry.kind_flag { (u64::from(offset & 0xff_ffff), offset >> 24) } else { (u64::from(offset), 0) }
        };
        let size = 8 * u64::from(entry.size_or_type);
        let mut starts: Vec<u64> = (0..entry.vlen).map(|index| place(index).0).chain([size]).collect();
        starts.sort_unstable();
        for index in 0..entry.vlen {
            let (first, 0) = place(index) else { continue };
            let next = if entry.kind == UNION { size } else { starts.get(starts.partition_point(|&start| start <= first)).copied().unwrap_or(first) };
            let mut most = next.saturating_sub(first) / 8;
            let mut id = blob.trailer(entry, 3 * index + 1);
            for _ in 0..CHAIN {
                id = blob.stripped(id);
                let Some(array) = blob.entry(id).filter(|array| array.kind == ARRAY) else { break };
                // An array of no size at the end of a struct says nothing of what it holds.
                most = most.checked_div(u64::from(blob.trailer(array, 2))).unwrap_or(0);
                id = blob.trailer(array, 0);
            }
            if let Some(known) = found.get_mut(&id).filter(|_| most > 0) {
                *known = Some(known.map_or(most, |known| known.min(most)));
            }
        }
    }
    found
}
