//! Data types from debug information, in the one form the DWARF and the PDB reader both fill
//! and the engine takes.
//!
//! A reader builds a [`Types`]: a table of types that refer to each other by index, the
//! prototypes of functions by address, and the types of globals. [`Writer`] turns the parts of
//! it a session needs into the engine's own XML, which says where every field lies. The C
//! parser behind [`crate::Session::declare`] would lay structs out again by its own rules and
//! cannot spell a C++ name.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::path::{Path, PathBuf};

use object::{Object, ObjectSection};
use recore::Image;
use recore::image::Format;
use recore::report::Analysis;

use crate::compiled::{Compiled, Compiler};

/// An index into [`Types::types`].
pub type TypeId = u32;

/// What a number is, which with its size picks the engine's name for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    Int,
    Uint,
    Float,
    Bool,
    /// A character: `char`, `wchar2` or `wchar4` by size.
    Char,
    /// Bytes the code shows the size of and nothing more: `undefinedN`.
    Unknown,
}

/// One member of a struct or union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// In bytes from the start; for a bitfield, of the byte its lowest bit is in.
    pub offset: u64,
    pub kind: TypeId,
    /// For a bitfield: its lowest bit within the byte at `offset`, and its width in bits.
    pub bits: Option<(u32, u32)>,
}

/// A function's return type and parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prototype {
    pub returns: TypeId,
    pub params: Vec<(String, TypeId)>,
    pub variadic: bool,
    /// The engine's name for the calling convention, such as `__cdecl`, where the debug
    /// information states one that the target does not imply.
    pub convention: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Void,
    Base { base: Base, size: u64 },
    Pointer(TypeId),
    Array { element: TypeId, count: u64 },
    /// A struct, or with `union` a union. One of size 0 was only ever declared.
    Composite { name: String, union: bool, size: u64, fields: Vec<Field> },
    Enum { name: String, size: u64, values: Vec<(String, i64)> },
    Typedef { name: String, target: TypeId },
    Function(Prototype),
    /// The same type as another entry.
    Alias(TypeId),
}

/// The kinds of type that have a name of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Named {
    Struct,
    Union,
    Enum,
    Typedef,
}

/// The prototype of the function at an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub addr: u64,
    pub name: String,
    /// A [`Type::Function`].
    pub prototype: TypeId,
}

/// A global variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Global {
    pub addr: u64,
    pub name: String,
    pub kind: TypeId,
}

/// What a member of a struct or union holds, through the structs and unions in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    /// Not known yet: it is being looked through.
    Open,
    /// No data: it is a struct with no members, or with only such members.
    Nothing,
    /// Data, with structs in it so many levels deep.
    Data(u32),
    /// Itself, or structs more than [`NESTED`] levels deep. Only a damaged file has one, and the
    /// engine would follow it until its stack ends.
    Endless,
}

/// The most levels of structs within structs the engine is given.
const NESTED: u32 = 1000;

/// Everything a reader found in one binary's debug information.
#[derive(Debug)]
pub struct Types {
    pub types: Vec<Type>,
    /// At most one per address.
    pub functions: Vec<Function>,
    /// The calling conventions of functions of which no more is known, by address.
    pub conventions: HashMap<u64, &'static str>,
    /// Where Go's linker put the text of its strings, and nothing else.
    pub go_strings: Option<Range<u64>>,
    pub globals: Vec<Global>,
    /// Whether code reaches each global by its own address, as an IL2CPP build's code reaches
    /// its usage slots, so that the addresses a function's code refers to name every global it
    /// needs. Code compiled from C or Rust also reaches globals through pointers the engine
    /// reads from memory.
    pub globals_by_reference: bool,
    /// Whether a function with a name has the prototype the source gives that name, as BTF lists
    /// them, which need not be what the function at the address was compiled to take.
    pub functions_by_name: bool,
    /// The functions a kernel's `TRACE_EVENT` writes, by address, with the struct of the event's
    /// record, and the struct `current` points to: see [`crate::macros`].
    pub records: HashMap<u64, TypeId>,
    pub current: Option<TypeId>,
    /// The entries that stand for a type another file holds, a kernel where this is one of its
    /// modules, and the pointers to one. Of such a type an entry says at most how large it is, until
    /// something else tells which it is: see [`Types::learn`].
    pub elsewhere: HashSet<TypeId>,
    /// The types a parameter has one byte or two of where its function reads no more, whatever size
    /// the type has here: [`crate::compiled::size_parameters`] says which.
    pub open: HashSet<TypeId>,
    /// The structs and unions the table has the members of and not the name, which the file that
    /// holds the types [`Types::elsewhere`] stands for has. They too are named by
    /// [`Types::learn`].
    pub nameless: HashSet<TypeId>,
    /// Bytes in a pointer.
    pub pointer: u64,
    /// The named types so far, by name, with their kind and size. The engine knows a type by
    /// its name alone, so each name is given out once.
    names: HashMap<String, (TypeId, Named, u64)>,
    /// The names made up for types whose own was given out, by that name, kind and size. The first
    /// of a kind is there with size 0 too, for a declaration.
    made_up: HashMap<(String, Named, u64), String>,
    /// The number the next name made up from each name ends in.
    next: HashMap<String, u32>,
}

/// The entries every table starts with: `void`, and eight bytes of which nothing is known.
pub const VOID: TypeId = 0;
pub const UNKNOWN: TypeId = 1;

/// The size recorded for a name the engine has from the start, which no type may take.
const TAKEN: u64 = u64::MAX;

impl Types {
    pub fn new(pointer: u64) -> Types {
        // The names the engine starts out with are taken: a struct called `code` gets another.
        let sized = ["int", "uint", "float", "undefined", "wchar"].iter().flat_map(|base| [1, 2, 4, 8, 10, 16].map(|size| format!("{base}{size}")));
        let taken = ["void", "bool", "char", "code", "undefined"].map(String::from).into_iter().chain(sized);
        let names = taken.map(|name| (name, (VOID, Named::Typedef, TAKEN))).collect();
        Types { types: vec![Type::Void, Type::Base { base: Base::Unknown, size: 8 }], functions: Vec::new(), conventions: HashMap::new(), go_strings: None, globals: Vec::new(), globals_by_reference: false, functions_by_name: false, records: HashMap::new(), current: None, elsewhere: HashSet::new(), open: HashSet::new(), nameless: HashSet::new(), pointer, names, made_up: HashMap::new(), next: HashMap::new() }
    }

    /// Whether the engine has a type called `name` from the start, such as `uint4`.
    pub fn is_taken(&self, name: &str) -> bool {
        self.names.get(name).is_some_and(|known| known.2 == TAKEN)
    }

    /// The struct or union that goes by `name`, if it is defined.
    pub fn composite(&self, name: &str) -> Option<TypeId> {
        self.names.get(name).filter(|(_, kind, size)| matches!(kind, Named::Struct | Named::Union) && !matches!(*size, 0 | TAKEN)).map(|known| known.0)
    }

    /// Adds a type that has no name of its own.
    pub fn add(&mut self, kind: Type) -> TypeId {
        self.types.push(kind);
        (self.types.len() - 1) as TypeId
    }

    /// The entry for the named type `name` of `size` bytes, and whether the caller is to fill
    /// it in with [`Types::set`]: it is new, or was only declared so far. Debug information
    /// repeats a type in every unit that uses it, and this is where the repeats meet. An empty
    /// `name` is an anonymous type, which is always new. A `size` of 0 is a declaration, which
    /// matches a definition of any size; two definitions of different sizes are two types, and
    /// the later one gets a name of its own.
    pub fn named(&mut self, kind: Named, name: &str, size: u64) -> (TypeId, bool) {
        let fresh = |types: &mut Types, name: String| {
            let id = types.add(match kind {
                Named::Struct | Named::Union => Type::Composite { name: name.clone(), union: kind == Named::Union, size, fields: Vec::new() },
                Named::Enum => Type::Enum { name: name.clone(), size, values: Vec::new() },
                Named::Typedef => Type::Typedef { name: name.clone(), target: VOID },
            });
            types.names.insert(name, (id, kind, size));
            id
        };
        if name.is_empty() {
            let prefix = match kind {
                Named::Struct => "anon_struct",
                Named::Union => "anon_union",
                Named::Enum => "anon_enum",
                Named::Typedef => "anon_typedef",
            };
            return (fresh(self, format!("{prefix}_{}", self.types.len())), true);
        }
        let fits = |types: &Types, name: &str| types.names.get(name).is_none_or(|&(_, found, known)| found == kind && known != TAKEN && (kind == Named::Typedef || known == size || known == 0 || size == 0));
        let mut given = name.to_string();
        if !fits(self, name) {
            let mut alike = [size, 0].into_iter().filter_map(|size| self.made_up.get(&(name.to_string(), kind, size)));
            given = alike.find(|&alike| fits(self, alike)).cloned().unwrap_or_else(|| {
                let next = self.next.entry(name.to_string()).or_insert(2);
                let untaken = (*next..).find(|number| !self.names.contains_key(&format!("{name}_{number}"))).expect("a file has fewer names");
                *next = untaken + 1;
                format!("{name}_{untaken}")
            });
            self.made_up.entry((name.to_string(), kind, 0)).or_insert_with(|| given.clone());
            self.made_up.insert((name.to_string(), kind, size), given.clone());
        }
        match self.names.get_mut(&given) {
            None => (fresh(self, given), true),
            Some((id, _, known)) if *known == 0 && size != 0 && kind != Named::Typedef => {
                *known = size;
                let id = *id;
                if let Type::Composite { size: declared, .. } | Type::Enum { size: declared, .. } = &mut self.types[id as usize] {
                    *declared = size;
                }
                (id, true)
            }
            Some((id, ..)) => (*id, false),
        }
    }

    /// Fills in the fields of a struct or union [`Types::named`] handed out.
    pub fn set_fields(&mut self, id: TypeId, members: Vec<Field>) {
        if let Type::Composite { fields, .. } = &mut self.types[id as usize] {
            *fields = members;
        }
    }

    /// Makes the struct [`Types::named`] handed out as declared one of members of `kinds`, called
    /// `r0`, `r1` and so on, each at the next place it is aligned at.
    pub fn set_members(&mut self, id: TypeId, kinds: &[TypeId]) {
        let (mut fields, mut end, mut widest) = (Vec::with_capacity(kinds.len()), 0u64, 1);
        for (index, &kind) in kinds.iter().enumerate() {
            let align = self.align(kind, 8);
            widest = widest.max(align);
            let offset = end.next_multiple_of(align);
            fields.push(Field { name: format!("r{index}"), offset, kind, bits: None });
            end = offset.saturating_add(self.size(kind)).min(u64::from(u32::MAX));
        }
        if let Type::Composite { size, fields: members, .. } = &mut self.types[id as usize] {
            (*size, *members) = (end.next_multiple_of(widest), fields);
        }
    }

    /// The alignment of a value of type `id`, no more than a pointer's, from its members to `depth`.
    fn align(&self, id: TypeId, depth: u32) -> u64 {
        let id = self.untypedef(id);
        match self.get(id) {
            Type::Array { element, .. } if depth > 0 => self.align(*element, depth - 1),
            Type::Composite { fields, .. } if depth > 0 => fields.iter().map(|field| self.align(field.kind, depth - 1)).max().unwrap_or(1),
            _ => self.size(id).clamp(1, self.pointer).next_power_of_two(),
        }
    }

    /// Fills in the values of an enum [`Types::named`] handed out.
    pub fn set_values(&mut self, id: TypeId, names: Vec<(String, i64)>) {
        if let Type::Enum { values, .. } = &mut self.types[id as usize] {
            *values = names;
        }
    }

    /// Says what a typedef [`Types::named`] handed out stands for.
    pub fn set_target(&mut self, id: TypeId, to: TypeId) {
        if let Type::Typedef { target, .. } = &mut self.types[id as usize] {
            *target = to;
        }
    }

    /// The entry a chain of aliases starting at `id` ends at. Such a chain is short, and a
    /// loop of them would be a reader's mistake.
    pub fn resolve(&self, mut id: TypeId) -> TypeId {
        for _ in 0..16 {
            match &self.types[id as usize] {
                Type::Alias(next) => id = *next,
                _ => return id,
            }
        }
        VOID
    }

    /// The type at `id`, behind any aliases.
    pub fn get(&self, id: TypeId) -> &Type {
        &self.types[self.resolve(id) as usize]
    }

    /// The function at `addr`, if the table gives it a prototype.
    pub fn function_at(&self, addr: u64) -> Option<&Function> {
        let index = self.functions.binary_search_by_key(&addr, |function| function.addr).ok()?;
        Some(&self.functions[index])
    }

    /// The entry `id` stands for behind any aliases and typedefs.
    pub fn untypedef(&self, id: TypeId) -> TypeId {
        let mut id = self.resolve(id);
        for _ in 0..32 {
            match &self.types[id as usize] {
                Type::Typedef { target, .. } => id = self.resolve(*target),
                _ => return id,
            }
        }
        VOID
    }

    /// What the array `id` holds, through arrays of arrays and typedefs, or what `id` stands for if
    /// it is no array.
    pub fn innermost(&self, id: TypeId) -> TypeId {
        let element = |&id: &TypeId| match self.get(id) {
            Type::Array { element, .. } => Some(self.untypedef(*element)),
            _ => None,
        };
        std::iter::successors(Some(self.untypedef(id)), element).take(16).last().unwrap_or(VOID)
    }

    /// The size of a type in bytes; 0 for `void`, a function, and a type only declared.
    pub fn size(&self, id: TypeId) -> u64 {
        self.size_within(id, 32)
    }

    fn size_within(&self, id: TypeId, depth: u32) -> u64 {
        match self.get(id) {
            _ if depth == 0 => 0,
            Type::Void | Type::Function(_) | Type::Alias(_) => 0,
            Type::Base { size, .. } | Type::Composite { size, .. } | Type::Enum { size, .. } => *size,
            Type::Pointer(_) => self.pointer,
            Type::Array { element, count } => count.saturating_mul(self.size_within(*element, depth - 1)),
            Type::Typedef { target, .. } => self.size_within(*target, depth - 1),
        }
    }

    /// Whether `id` is one of [`Types::elsewhere`].
    pub fn is_elsewhere(&self, id: TypeId) -> bool {
        self.elsewhere.contains(&self.untypedef(id))
    }

    /// Fills in what `id` refers to of the types and names another file holds, given that it is the
    /// type `is`, of which `certain` says what is sure. Everything else that refers to those has
    /// them from here on.
    pub fn learn(&mut self, id: TypeId, is: TypeId, certain: &impl Fn(TypeId) -> TypeId) {
        let (id, is) = (self.untypedef(id), certain(self.untypedef(is)));
        if self.elsewhere.contains(&id) {
            // A struct without a layout has no size, and one too large for where the type is used
            // is another type.
            let size = self.size(is);
            if matches!(self.get(is), Type::Function(_)) || size > 0 && size <= self.size(id) {
                self.elsewhere.remove(&id);
                self.types[id as usize] = Type::Alias(is);
            }
            return;
        }
        match (self.get(id), self.get(is)) {
            (Type::Function(known), Type::Function(is)) => {
                let pairs: Vec<(TypeId, TypeId)> = known.params.iter().zip(&is.params).map(|(known, is)| (known.1, is.1)).chain([(known.returns, is.returns)]).collect();
                pairs.into_iter().for_each(|(known, is)| self.learn(known, is, certain));
            }
            (&Type::Pointer(known), &Type::Pointer(is)) => self.learn(known, is, certain),
            (Type::Composite { union, size, .. }, Type::Composite { name, union: is_union, .. }) if union == is_union && self.nameless.contains(&id) => {
                let (kind, name, size) = (if *union { Named::Union } else { Named::Struct }, name.clone(), *size);
                self.nameless.remove(&id);
                self.name(id, kind, name, size);
            }
            _ => {}
        }
    }

    /// Names the struct or union at `id`, which has no name yet. The name is a declaration's so
    /// far, which becomes this type, or that of another: one of its size is the same type, and
    /// next to one of another size this gets a name of its own, as in [`Types::named`].
    fn name(&mut self, id: TypeId, kind: Named, name: String, size: u64) {
        let (same, fresh) = self.named(kind, &name, size);
        let known = std::mem::replace(&mut self.types[id as usize], Type::Alias(same));
        if let Type::Composite { fields, .. } = known
            && fresh
        {
            self.set_fields(same, fields);
        }
    }

    /// The name of the struct or union that a pointer `id`, or one to such pointers, leads to.
    pub fn pointed_to(&self, id: TypeId) -> Option<&str> {
        let &Type::Pointer(mut target) = self.get(self.untypedef(id)) else { return None };
        for _ in 0..16 {
            match self.get(self.untypedef(target)) {
                Type::Pointer(next) => target = *next,
                Type::Composite { name, .. } => return Some(name),
                _ => return None,
            }
        }
        None
    }

    /// Whether nothing is known of the type `id` but its size.
    pub fn is_unknown(&self, id: TypeId) -> bool {
        match self.get(self.untypedef(id)) {
            Type::Base { base: Base::Unknown, .. } => true,
            Type::Array { element, .. } => matches!(self.get(*element), Type::Base { base: Base::Unknown, .. }),
            _ => false,
        }
    }

    /// What a member of the type `id` holds. `seen` has the answer for each struct and union met
    /// so far, so that every one is looked through once.
    pub fn holds(&self, id: TypeId, seen: &mut HashMap<TypeId, Holds>) -> Holds {
        self.holds_within(id, seen, NESTED)
    }

    fn holds_within(&self, id: TypeId, seen: &mut HashMap<TypeId, Holds>, depth: u32) -> Holds {
        let mut kind = self.untypedef(id);
        let mut arrays = 0;
        while let Type::Array { element, .. } = self.types[kind as usize] {
            arrays += 1;
            if arrays > 32 {
                return Holds::Endless;
            }
            kind = self.untypedef(element);
        }
        let Type::Composite { size: 1.., fields, .. } = &self.types[kind as usize] else { return Holds::Data(0) };
        let holds = match seen.get(&kind) {
            Some(Holds::Open) => {
                seen.insert(kind, Holds::Endless);
                return Holds::Endless;
            }
            Some(&holds) => holds,
            None if depth == 0 => Holds::Endless,
            None => {
                seen.insert(kind, Holds::Open);
                let mut deepest = None;
                for field in fields {
                    if let Holds::Data(levels) = self.holds_within(field.kind, seen, depth - 1) {
                        deepest = deepest.max(Some(levels + 1));
                    }
                }
                match deepest {
                    _ if seen[&kind] == Holds::Endless => Holds::Endless,
                    Some(NESTED..) => Holds::Endless,
                    Some(levels) => Holds::Data(levels),
                    None => Holds::Nothing,
                }
            }
        };
        seen.insert(kind, holds);
        if holds == Holds::Nothing && arrays > 0 { Holds::Data(0) } else { holds }
    }

    /// Sorts the functions and globals by address and keeps one of each address: the first in
    /// the order the reader found them.
    pub fn finish(&mut self) {
        self.functions.sort_by_key(|function| function.addr);
        self.functions.dedup_by_key(|function| function.addr);
        self.globals.sort_by_key(|global| global.addr);
        self.globals.dedup_by_key(|global| global.addr);
    }
}

/// The name of the field that holds the base class `name`: `super_` and the class without its
/// namespaces and template arguments, which keeps an access through several bases readable.
pub fn base_field(name: &str) -> String {
    let plain = name.split('<').next().unwrap_or(name);
    format!("super_{}", plain.rsplit("::").next().unwrap_or(plain))
}

/// Text as the value of an XML attribute.
fn escaped(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains(['&', '<', '>', '"']) && !text.chars().any(char::is_control) {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.into()
}


/// The engine's name for a number of `size` bytes.
fn base_name(base: Base, size: u64) -> String {
    match (base, size) {
        (Base::Bool, 1) => "bool".into(),
        (Base::Char, 1) => "char".into(),
        (Base::Char, 2 | 4) => format!("wchar{size}"),
        (Base::Float, _) => format!("float{size}"),
        (Base::Int, _) => format!("int{size}"),
        (Base::Unknown, _) => format!("undefined{size}"),
        (Base::Uint | Base::Bool | Base::Char, _) => format!("uint{size}"),
    }
}

/// For each entry, whether it is a struct or union whose pointers step over an array of it: the
/// table has an array of it, or it is a union, and no struct or union has it as a member. A step
/// off a pointer to any other reaches what lies around it, as `container_of` does, or behind it.
///
/// A union that is in nothing is what a stack or a program is made of, as yacc's `YYSTYPE` and
/// Lua's `StackValue` are, and memory from an allocator is no array the table shows. A struct that
/// holds an array of no size is left out: what follows it is most often what that array holds.
///
/// This reads the whole table, and not what a session has been given of it, so that the C of a
/// function does not depend on the functions decompiled before it.
fn elements(types: &Types) -> Vec<bool> {
    let mut in_array: Vec<bool> = types.types.iter().map(|kind| matches!(kind, Type::Composite { union: true, .. })).collect();
    let mut member = vec![false; types.types.len()];
    for kind in &types.types {
        match kind {
            Type::Array { element, .. } => in_array[types.innermost(*element) as usize] = true,
            Type::Composite { fields, .. } => {
                for field in fields.iter().filter(|field| !matches!(types.get(types.untypedef(field.kind)), Type::Array { .. })) {
                    member[types.untypedef(field.kind) as usize] = true;
                }
            }
            _ => {}
        }
    }
    let open = open_ended(types);
    (0..types.types.len()).map(|id| in_array[id] && !member[id] && !open[id]).collect()
}

/// For each entry, whether it is a struct or union that holds an array of no size, itself or in a
/// struct or union within it. Each pass goes at least one level further out, and the passes are
/// few, so that no table makes this slow.
fn open_ended(types: &Types) -> Vec<bool> {
    let mut open = vec![false; types.types.len()];
    for _ in 0..8 {
        let mut more = false;
        for (id, kind) in types.types.iter().enumerate() {
            let Type::Composite { fields, .. } = kind else { continue };
            if !open[id] && fields.iter().map(|field| types.untypedef(field.kind)).any(|kind| open[kind as usize] || matches!(types.get(kind), Type::Array { count: 0, .. })) {
                open[id] = true;
                more = true;
            }
        }
        if !more {
            break;
        }
    }
    open
}

/// Writes what a session is to know as the XML [`crate::Session::add_types`] takes. Every type
/// is written once, the first time something refers to it, so a writer can be asked again and
/// again for what the next functions need.
pub struct Writer<'a> {
    types: &'a Types,
    /// Per type: see [`elements`].
    elements: Vec<bool>,
    /// Per type: its definition has been written.
    written: Vec<bool>,
    /// Structs and unions whose fields are still to be written.
    pending: Vec<TypeId>,
    /// See [`Types::holds`].
    holds: HashMap<TypeId, Holds>,
    /// The function types written, by name, each with the entry it was written for. Two that
    /// read the same are one type.
    function_types: HashMap<String, TypeId>,
    /// The number the engine knows the first entry by: see [`Writer::ident`].
    first_id: u64,
    /// Types the engine holds already, by the number it knows them by: see [`Writer::known`].
    known: HashMap<TypeId, u64>,
    /// What structs print as, where not their names: see [`Writer::label`].
    labels: HashMap<TypeId, String>,
    out: String,
}

impl<'a> Writer<'a> {
    pub fn new(types: &'a Types) -> Writer<'a> {
        Writer::numbered_from(types, 1)
    }

    /// A writer whose types the engine knows by numbers from `first_id` on, to keep them apart
    /// from those of another table given to the same session.
    pub fn numbered_from(types: &'a Types, first_id: u64) -> Writer<'a> {
        Writer { types, elements: elements(types), written: vec![false; types.types.len()], pending: Vec::new(), holds: HashMap::new(), function_types: HashMap::new(), first_id, known: HashMap::new(), labels: HashMap::new(), out: String::new() }
    }

    /// Says that the struct at `id` prints as `label`. The engine still knows it by its name,
    /// so two structs can print alike.
    pub fn label(&mut self, id: TypeId, label: &str) {
        self.labels.insert(id, label.to_string());
    }

    /// The `label` attribute of the type at `id`, with a space before it, or nothing.
    fn label_attribute(&self, id: TypeId) -> String {
        self.labels.get(&id).map(|label| format!(r#" label="{}""#, escaped(label))).unwrap_or_default()
    }

    /// Says that the engine holds the named type at `id` already, by the number `engine_id`:
    /// it is referred to and never written.
    pub fn known(&mut self, id: TypeId, engine_id: u64) {
        self.written[id as usize] = true;
        self.known.insert(id, engine_id);
    }

    /// The number the engine knows the named type at `id` by, next to its name. Left to itself
    /// the engine makes one up from the name, and its hash gives two of the long, similar names
    /// of C++ templates the same number often enough to confuse its bookkeeping for unions.
    pub fn ident(&self, id: TypeId) -> u64 {
        self.known.get(&id).copied().unwrap_or(self.first_id + u64::from(id))
    }

    /// An array's elements if nothing says how many there are, since the engine has no array
    /// without a size; any other type as it is.
    fn sized(&self, id: TypeId) -> TypeId {
        let id = self.types.resolve(id);
        match &self.types.types[id as usize] {
            Type::Array { element, .. } if self.types.size(id) == 0 => self.sized(*element),
            _ => id,
        }
    }

    /// Writes the definitions of the named types that `id` is built from and that are not
    /// written yet. Structs and unions are only announced here, with their size, and get their
    /// fields in [`Writer::drain`]: that is what lets types refer to each other in a circle.
    fn define(&mut self, id: TypeId) {
        let id = self.sized(id);
        let types = self.types;
        match &types.types[id as usize] {
            Type::Void | Type::Alias(_) => {}
            Type::Base { base, size } => {
                // The engine starts out with numbers of 1, 2, 4 and 8 bytes, and the floats.
                let core = matches!((base, size), (Base::Float, 4 | 8 | 10 | 16) | (Base::Int | Base::Uint | Base::Bool | Base::Char | Base::Unknown, 1 | 2 | 4 | 8));
                if !core && !std::mem::replace(&mut self.written[id as usize], true) {
                    let meta = match base {
                        Base::Int => "int",
                        Base::Float => "float",
                        Base::Unknown => "unknown",
                        _ => "uint",
                    };
                    let _ = writeln!(self.out, r#"<type name="{}" metatype="{meta}" size="{size}"/>"#, base_name(*base, *size));
                }
            }
            Type::Pointer(target) => self.define(*target),
            Type::Array { element, .. } => self.define(*element),
            Type::Composite { name, union, size, .. } => {
                if !std::mem::replace(&mut self.written[id as usize], true) {
                    let meta = if *union { "union" } else { "struct" };
                    // One only declared keeps size 0 in the engine too, as `void` has. At size 1
                    // the engine would print `p + 0xd8` for bytes past a pointer to it, which C
                    // reads as steps over elements.
                    let element = if self.elements[id as usize] { r#" element="true""# } else { "" };
                    let _ = writeln!(self.out, r#"<type name="{}"{} id="{}" metatype="{meta}" size="{size}" incomplete="true"{element}/>"#, escaped(name), self.label_attribute(id), self.ident(id));
                    self.pending.push(id);
                }
            }
            Type::Enum { name, size, values } => {
                if !std::mem::replace(&mut self.written[id as usize], true) {
                    let _ = writeln!(self.out, r#"<type name="{}" id="{}" metatype="enum_uint" size="{}">"#, escaped(name), self.ident(id), (*size).clamp(1, 8));
                    for (value_name, value) in values {
                        let _ = writeln!(self.out, r#"<val name="{}" value="{value}"/>"#, escaped(value_name));
                    }
                    self.out.push_str("</type>\n");
                }
            }
            Type::Typedef { name, target } => {
                if !std::mem::replace(&mut self.written[id as usize], true) {
                    // The engine drops a typedef of a function type, and with it every type that
                    // names one, as a kernel's `proc_handler` is named: such a typedef is written
                    // as a function type of its own name.
                    if let Some(prototype) = self.function_behind(*target) {
                        self.define_prototype(prototype);
                        let _ = write!(self.out, r#"<functype name="{}" id="{}""#, escaped(name), self.ident(id));
                        self.prototype(prototype);
                        self.out.push_str("</functype>\n");
                        return;
                    }
                    self.define(*target);
                    let _ = write!(self.out, r#"<def name="{}" id="{}">"#, escaped(name), self.ident(id));
                    self.reference(*target);
                    self.out.push_str("</def>\n");
                }
            }
            Type::Function(prototype) => {
                if !std::mem::replace(&mut self.written[id as usize], true) {
                    self.define_prototype(prototype);
                    // The engine finds the registers of a function type's structs as it reads the type.
                    if prototype.convention == Some("golang") {
                        self.complete(prototype.returns);
                        prototype.params.iter().for_each(|param| self.complete(param.1));
                    }
                    let name = self.function_type(prototype);
                    if !self.function_types.contains_key(&name) {
                        let _ = write!(self.out, r#"<functype name="{name}" id="{}""#, self.ident(id));
                        self.function_types.insert(name, id);
                        self.prototype(prototype);
                        self.out.push_str("</functype>\n");
                    }
                }
            }
        }
    }

    /// The prototype a function type behind typedefs of it gives, if `id` is one.
    fn function_behind(&self, mut id: TypeId) -> Option<&'a Prototype> {
        let types = self.types;
        for _ in 0..16 {
            match types.get(id) {
                Type::Typedef { target, .. } => id = *target,
                Type::Function(prototype) => return Some(prototype),
                _ => return None,
            }
        }
        None
    }

    /// A word for the type `id` in the name of a function type.
    fn word(&self, id: TypeId, depth: u32) -> String {
        let id = self.sized(id);
        match &self.types.types[id as usize] {
            _ if depth == 0 => "type".into(),
            Type::Void | Type::Alias(_) => "void".into(),
            Type::Base { base, size } => base_name(*base, *size),
            Type::Pointer(target) => format!("{}_ptr", self.word(*target, depth - 1)),
            Type::Array { element, .. } => format!("{}_array", self.word(*element, depth - 1)),
            Type::Composite { name, .. } | Type::Enum { name, .. } | Type::Typedef { name, .. } => name.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect(),
            Type::Function(_) => "func".into(),
        }
    }

    /// The name a function type goes by, which spells out what it returns and takes, as
    /// Ghidra's do: `_func_int4_shape_ptr_int4`.
    fn function_type(&self, prototype: &Prototype) -> String {
        let mut name = format!("_func_{}", self.word(prototype.returns, 4));
        for (_, kind) in &prototype.params {
            name.extend(["_", &self.word(*kind, 4)]);
        }
        if prototype.variadic {
            name.push_str("_varargs");
        }
        name
    }

    fn define_prototype(&mut self, prototype: &Prototype) {
        self.define(prototype.returns);
        for (_, kind) in &prototype.params {
            self.define(*kind);
        }
    }

    /// Writes a use of the type `id`, which [`Writer::define`] has been called for.
    fn reference(&mut self, id: TypeId) {
        let id = self.sized(id);
        let types = self.types;
        match &types.types[id as usize] {
            Type::Void | Type::Alias(_) => self.out.push_str("<void/>"),
            Type::Base { base, size } => {
                let _ = write!(self.out, r#"<typeref name="{}"/>"#, base_name(*base, *size));
            }
            Type::Pointer(target) => {
                let _ = write!(self.out, r#"<type metatype="ptr" size="{}" wordsize="1">"#, types.pointer);
                self.reference(*target);
                self.out.push_str("</type>");
            }
            Type::Array { element, count } => {
                let _ = write!(self.out, r#"<type metatype="array" size="{}" arraysize="{count}">"#, types.size(id));
                self.reference(*element);
                self.out.push_str("</type>");
            }
            Type::Composite { name, .. } | Type::Enum { name, .. } | Type::Typedef { name, .. } => {
                let _ = write!(self.out, r#"<typeref name="{}" id="{}"/>"#, escaped(name), self.ident(id));
            }
            Type::Function(prototype) => {
                let name = self.function_type(prototype);
                let first = self.function_types.get(&name).copied().unwrap_or(id);
                let _ = write!(self.out, r#"<typeref name="{name}" id="{}"/>"#, self.ident(first));
            }
        }
    }

    /// Whether `id` is only so many bytes, as a struct has room for. Passed or returned, a value of
    /// it is a number or a pointer all the same.
    fn is_bytes(&self, id: TypeId) -> bool {
        matches!(self.types.get(self.types.untypedef(id)), Type::Array { .. }) && self.types.is_unknown(id)
    }

    /// Writes the rest of a prototype's opening tag and its `<p>` children.
    fn prototype(&mut self, prototype: &Prototype) {
        if prototype.variadic {
            self.out.push_str(r#" dotdotdot="true""#);
        }
        if let Some(convention) = prototype.convention {
            let _ = write!(self.out, r#" model="{convention}""#);
        }
        self.out.push_str("><p>");
        self.reference(if self.is_bytes(prototype.returns) { UNKNOWN } else { prototype.returns });
        self.out.push_str("</p>");
        // A parameter of no size, as Rust's zero-sized types are, is not passed.
        for (index, (name, kind)) in prototype.params.iter().enumerate().filter(|(_, param)| self.types.size(param.1) > 0) {
            // Two parameters of one name would be one variable to the engine.
            let unique = !name.is_empty() && !prototype.params[..index].iter().any(|earlier| earlier.0 == *name);
            let name = if unique { escaped(name) } else { format!("param_{}", index + 1).into() };
            let _ = write!(self.out, r#"<p name="{name}""#);
            let resolved = self.types.untypedef(*kind);
            if self.types.open.contains(&resolved) {
                let _ = write!(self.out, r#" open="{resolved}""#);
            }
            self.out.push('>');
            self.reference(if self.is_bytes(*kind) { UNKNOWN } else { *kind });
            self.out.push_str("</p>");
        }
    }

    /// Writes the fields of the struct or union a value of type `id` is or is made of, and those of
    /// its members, where they are only announced.
    fn complete(&mut self, id: TypeId) {
        let id = self.sized(id);
        let types = self.types;
        match &types.types[id as usize] {
            Type::Array { element, .. } => self.complete(*element),
            Type::Typedef { target, .. } => self.complete(*target),
            Type::Composite { fields, .. } => {
                let Some(at) = self.pending.iter().rposition(|&pending| pending == id) else { return };
                self.pending.remove(at);
                for field in fields {
                    self.define(field.kind);
                    self.complete(field.kind);
                }
                self.fill(id);
            }
            _ => {}
        }
    }

    /// Writes the fields of every struct and union announced so far, and of the ones those
    /// announce in turn.
    fn drain(&mut self) {
        while let Some(id) = self.pending.pop() {
            self.fill(id);
        }
    }

    /// Writes the fields of the struct or union at `id`.
    fn fill(&mut self, id: TypeId) {
        let types = self.types;
        let Type::Composite { name, union, size, fields } = &types.types[id as usize] else { return };
        // Declared and never defined: the announcement is all there is to say.
        if *size == 0 {
            return;
        }
        // The engine wants fields in order and rejects a struct with one that does not fit;
        // a field that overlaps the one before it, as an empty base class does, is left out.
        // A member with nothing in it, as an empty base class is, holds no data, and the
        // engine faults on a struct that is all one such member. A union of the engine holds
        // no bitfield. The struct itself is looked through first, which finds whether it is in
        // one of its members.
        types.holds(id, &mut self.holds);
        let mut kept: Vec<&Field> = fields.iter().filter(|field| !field.name.is_empty() && matches!(types.holds(field.kind, &mut self.holds), Holds::Data(_)) && !(*union && field.bits.is_some())).collect();
        if !*union {
            kept.sort_by_key(|field| (field.offset, field.bits.map_or(0, |bits| bits.0)));
        }
        // Where the last whole field ends, and the last bit of a bitfield.
        let (mut end, mut bit_end) = (0, 0);
        kept.retain(|field| {
            let bytes = match field.bits {
                Some((first, count)) => u64::from(first + count).div_ceil(8),
                None => types.size(field.kind),
            };
            let start = if *union { 0 } else { field.offset };
            let first_bit = 8 * start + u64::from(field.bits.map_or(0, |bits| bits.0));
            let fits = bytes > 0 && start + bytes <= *size && (*union || (start >= end && first_bit >= bit_end));
            let numeric = field.bits.is_none() || matches!(types.get(self.sized(field.kind)), Type::Base { base: Base::Int | Base::Uint | Base::Bool, .. } | Type::Enum { .. });
            if !(fits && numeric) {
                return false;
            }
            match field.bits {
                Some((_, count)) => bit_end = first_bit + u64::from(count),
                None if !*union => (end, bit_end) = (start + bytes, 8 * (start + bytes)),
                None => {}
            }
            true
        });
        for field in &kept {
            self.define(field.kind);
        }
        let meta = if *union { "union" } else { "struct" };
        let _ = writeln!(self.out, r#"<type name="{}"{} id="{}" metatype="{meta}" size="{size}">"#, escaped(name), self.label_attribute(id), self.ident(id));
        for (index, field) in kept.iter().enumerate() {
            let offset = if *union { 0 } else { field.offset };
            match field.bits {
                Some((first, count)) => {
                    let _ = write!(self.out, r#"<bitfield name="{}" id="{index}" offset="{offset}" size="{count}" first="{first}">"#, escaped(&field.name));
                    self.reference(field.kind);
                    self.out.push_str("</bitfield>\n");
                }
                None => {
                    let _ = write!(self.out, r#"<field name="{}" offset="{offset}">"#, escaped(&field.name));
                    self.reference(field.kind);
                    self.out.push_str("</field>\n");
                }
            }
        }
        self.out.push_str("</type>\n");
    }

    /// Writes the named type at `id` and the types it is built from.
    pub fn named(&mut self, id: TypeId) {
        self.define(id);
        self.drain();
    }

    /// Writes that the function at `addr` has `prototype`, and the types it is built from.
    pub fn function(&mut self, addr: u64, prototype: &Prototype) {
        self.define_prototype(prototype);
        self.drain();
        let _ = write!(self.out, r#"<function addr="{addr:x}""#);
        // A module's own BTF may say that a value of a type of the kernel's is returned and not how
        // large it is: what the code does says more.
        if self.types.is_elsewhere(prototype.returns) && (self.types.size(prototype.returns) >= self.types.pointer || self.is_bytes(prototype.returns)) {
            self.out.push_str(r#" returns="unknown""#);
        }
        self.prototype(prototype);
        self.out.push_str("</function>\n");
    }

    /// Writes that the function at `addr`, whose prototype is not known, is called as `convention`
    /// says.
    pub fn convention(&mut self, addr: u64, convention: &str) {
        let _ = writeln!(self.out, r#"<function addr="{addr:x}" model="{convention}"/>"#);
    }

    /// Writes where the text of Go's strings is.
    fn go_strings(&mut self, strings: &Range<u64>) {
        let _ = writeln!(self.out, r#"<gostrings addr="{:x}" end="{:x}"/>"#, strings.start, strings.end);
    }

    /// Writes the global variable `global` and the types it is built from.
    pub fn global(&mut self, global: &Global) {
        if self.types.size(global.kind) == 0 {
            return;
        }
        self.define(global.kind);
        self.drain();
        let _ = write!(self.out, r#"<global addr="{:x}" name="{}">"#, global.addr, escaped(&global.name));
        self.reference(global.kind);
        self.out.push_str("</global>\n");
    }

    /// What was written since the last call, as one document; `None` if that is nothing.
    pub fn take(&mut self) -> Option<String> {
        if self.out.is_empty() {
            return None;
        }
        let body = std::mem::take(&mut self.out);
        Some(format!("<debug>\n{body}</debug>\n"))
    }
}

/// Hands a session the types of one binary's debug information as they come to be needed: a
/// function's prototype when it or a caller of it is decompiled, a type when something names
/// it. A large program's debug information describes tens of thousands of types, and giving
/// the engine all of them would make every session wait for what most never look at.
pub struct Importer<'a> {
    types: &'a Types,
    writer: Writer<'a>,
    /// What says which prototypes hold for the code, for a kernel's.
    compiler: Option<Compiler<'a>>,
    /// Functions that only jump to another one, as an incremental linker's stubs do, each with
    /// the function it jumps to, whose prototype is its own.
    stubs: HashMap<u64, u64>,
    /// The functions whose prototype has been handed over.
    given: HashSet<u64>,
    /// The globals handed over, by index into [`Types::globals`].
    given_globals: HashSet<usize>,
    /// Whether the session knows what `current` points to.
    given_current: bool,
}

impl<'a> Importer<'a> {
    pub fn new(types: &'a Types, stubs: HashMap<u64, u64>) -> Importer<'a> {
        let mut writer = Writer::new(types);
        if let Some(strings) = &types.go_strings {
            writer.go_strings(strings);
        }
        Importer { types, writer, compiler: None, stubs, given: HashSet::new(), given_globals: HashSet::new(), given_current: false }
    }

    /// Has each prototype that is a function's by its name alone checked against the function's
    /// code: see [`crate::compiled`].
    pub fn check_against(&mut self, image: &'a Image, analysis: &'a Analysis) {
        self.compiler = self.types.functions_by_name.then(|| Compiler::new(image, analysis, self.types)).flatten();
    }

    /// What the debug information says about the function at `addr`, or about the function it
    /// only jumps to.
    pub fn describes(&self, addr: u64) -> Option<&'a Function> {
        let described = self.stubs.get(&addr).copied().unwrap_or(addr);
        self.types.function_at(described)
    }

    /// Hands over what was written, reporting what the engine rejects on stderr.
    fn flush(&mut self, session: &mut crate::Session) {
        let Some(xml) = self.writer.take() else { return };
        match session.add_types(&xml) {
            Ok(rejected) => rejected.iter().for_each(|entry| eprintln!("debug information: {entry}")),
            Err(error) => eprintln!("debug information: {error}"),
        }
    }

    /// Keeps the prototypes of the functions at `addrs` from `session`: an edit declares them,
    /// and an edit has the last word.
    pub fn declared(&mut self, addrs: impl IntoIterator<Item = u64>) {
        self.given.extend(addrs);
    }

    /// Gives `session` every global variable with its type.
    pub fn globals(&mut self, session: &mut crate::Session) {
        for (index, global) in self.types.globals.iter().enumerate() {
            if self.given_globals.insert(index) {
                self.writer.global(global);
            }
        }
        self.flush(session);
    }

    /// Gives `session` each global that holds one of `addrs` and was not given before, and says
    /// where those lie. Call it with the addresses a function's code refers to before
    /// decompiling it, where [`Types::globals_by_reference`] holds: an IL2CPP build has a global
    /// for every type, method and string its code looks up, and giving all of them would make
    /// every session wait for them. Its globals do not overlap, so the one before an address is
    /// the only one that can hold it.
    pub fn globals_at(&mut self, session: &mut crate::Session, addrs: impl IntoIterator<Item = u64>) -> Vec<std::ops::Range<u64>> {
        let globals = &self.types.globals;
        let mut given = Vec::new();
        for addr in addrs {
            let Some(index) = globals.partition_point(|global| global.addr <= addr).checked_sub(1) else { continue };
            let global = &globals[index];
            let extent = global.addr..global.addr + self.types.size(global.kind).max(1);
            if extent.contains(&addr) && self.given_globals.insert(index) {
                self.writer.global(global);
                given.push(extent);
            }
        }
        self.flush(session);
        given
    }

    /// The name of the struct `id`, handed over with the types it is built from.
    fn composite(&mut self, session: &mut crate::Session, id: TypeId) -> Option<&'a str> {
        let Type::Composite { name, .. } = self.types.get(id) else { return None };
        self.writer.named(id);
        self.flush(session);
        Some(name)
    }

    /// Gives `session` the prototypes of the functions at `addrs` that have one and were not
    /// given before, and what [`crate::macros`] says of values in them, and says whether there were any.
    /// Call it with a function and the functions it calls before decompiling it.
    pub fn functions(&mut self, session: &mut crate::Session, addrs: impl IntoIterator<Item = u64>) -> bool {
        let before = self.given.len();
        let refused = |result: anyhow::Result<()>| result.unwrap_or_else(|error| eprintln!("debug information: {error}"));
        let mut records = Vec::new();
        for addr in addrs {
            if let Some(function) = self.describes(addr)
                && self.given.insert(addr)
            {
                records.extend(self.types.records.get(&addr).map(|&record| (addr, record)));
                let compiled = self.compiler.as_mut().map_or(Compiled::AsDeclared, |compiler| compiler.prototype(self.types, function));
                match (compiled, self.types.get(function.prototype)) {
                    (Compiled::AsDeclared, Type::Function(prototype)) => {
                        // The engine refuses a prototype with a result on the stack. The function
                        // still has Go's convention.
                        if prototype.convention == Some("golang") {
                            self.writer.convention(addr, "golang");
                        }
                        self.writer.function(addr, prototype);
                    }
                    (Compiled::As(prototype), _) => self.writer.function(addr, &prototype),
                    _ => {}
                }
            } else if let Some(convention) = self.types.conventions.get(&addr)
                && self.given.insert(addr)
            {
                self.writer.convention(addr, convention);
            }
        }
        self.flush(session);
        for (addr, record) in records {
            if let Some(name) = self.composite(session, record) {
                refused(session.set_record(addr, name));
            }
        }
        if let Some(task) = self.types.current.filter(|_| !std::mem::replace(&mut self.given_current, true))
            && let Some(name) = self.composite(session, task)
        {
            refused(session.set_current(name));
        }
        self.given.len() > before
    }

    /// Gives `session` the types that `text` names: a type name as a whole, or the words of a
    /// C declaration. Call it before the engine parses `text`.
    pub fn mentioned(&mut self, session: &mut crate::Session, text: &str) {
        let words = text.split(|c: char| !(c.is_alphanumeric() || c == '_'));
        for name in std::iter::once(text.trim()).chain(words) {
            if let Some(&(id, _, _)) = self.types.names.get(name).filter(|known| known.2 != TAKEN) {
                self.writer.named(id);
            }
        }
        self.flush(session);
    }
}

/// Set to `off`, keeps debug information from being read at all; otherwise names directories
/// to look for debug files in, separated by colons, besides the binary's own.
pub const DEBUG_VAR: &str = "RECORE_DEBUG";

/// The file that holds the debug information of the image at `path`: the image itself if it
/// carries DWARF, or else a `.debug` or `.pdb` file of its name, or of the name the image
/// records for it, next to it, in a `.debug` directory there, or in a directory [`DEBUG_VAR`]
/// names. `None` if there is none, which costs a few failed lookups and reads nothing.
pub fn debug_file(path: &Path, image: &Image) -> Option<PathBuf> {
    let setting = std::env::var(DEBUG_VAR).unwrap_or_default();
    if setting == "off" {
        return None;
    }
    // The sections that hold debug information are not loaded, so the image does not have them.
    let data = std::fs::read(path).ok()?;
    let file = object::File::parse(&*data).ok()?;
    let section = |name: &str| file.section_by_name(name).and_then(|section| section.uncompressed_data().ok()).filter(|data| !data.is_empty());
    if section(".debug_info").or_else(|| section("__debug_info")).is_some() {
        return Some(path.to_path_buf());
    }
    let file_name = path.file_name()?.to_string_lossy().into_owned();
    let extension = if image.format == Format::Pe { "pdb" } else { "debug" };
    let mut names = vec![format!("{file_name}.{extension}")];
    if let Some(stem) = path.file_stem().filter(|_| image.format == Format::Pe) {
        names.push(format!("{}.pdb", stem.to_string_lossy()));
    }
    if let Some(link) = section(".gnu_debuglink") {
        let end = link.iter().position(|&byte| byte == 0).unwrap_or(link.len());
        names.push(String::from_utf8_lossy(&link[..end]).into_owned());
    }
    let beside = path.parent().unwrap_or(Path::new("."));
    let mut dirs = vec![beside.to_path_buf(), beside.join(".debug")];
    dirs.extend(setting.split(':').filter(|dir| !dir.is_empty()).map(PathBuf::from));
    dirs.iter().flat_map(|dir| names.iter().map(move |name| dir.join(name))).find(|candidate| candidate.is_file() && candidate != path)
}

/// The types in the debug information of the image at `path`, if it has any that can be read,
/// or else those of the managed program of an IL2CPP build, or else those of a Linux kernel:
/// see [`kernel`]. Why debug information could not be read goes to stderr: the decompiler works
/// without. [`DEBUG_VAR`] set to `off` keeps them all out.
pub fn load(path: &Path, image: &Image) -> Option<Types> {
    if std::env::var(DEBUG_VAR).is_ok_and(|setting| setting == "off") {
        return None;
    }
    let Some(file) = debug_file(path, image) else {
        return image.il2cpp.as_deref().map(crate::il2cpp::types).or_else(|| kernel(path, image));
    };
    let loaded = if file.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("pdb")) {
        crate::pdb::types(&file, image)
    } else {
        crate::dwarf::types(&file, image.machine)
    };
    loaded.map_err(|error| eprintln!("debug information in {file:?}: {error:#}")).ok()
}

/// The types a kernel's own BTF describes, with the prototypes of the functions its symbols name,
/// and for the functions BTF has none for, the prototypes their kCFI hashes name; or for an arm64
/// kernel or module without BTF, the latter alone. BTF wins where both give one: it is this
/// build's, and names the parameters, where a hash names only a shape every kernel shares.
fn kernel(path: &Path, image: &Image) -> Option<Types> {
    let btf = if image.kernel_module { crate::btf::module_types(path, image) } else { crate::btf::types(image) };
    let Some(mut types) = btf else { return crate::kcfi::types(image).map(|(_, types)| types) };
    crate::kcfi::add(image, &mut types);
    crate::macros::add(image, &mut types);
    // A module's function of a type that only its kernel has, and no hash told.
    let mut functions = std::mem::take(&mut types.functions);
    functions.retain(|function| matches!(types.get(function.prototype), Type::Function(_)));
    types.functions = functions;
    Some(types)
}
