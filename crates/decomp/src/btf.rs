//! Types from the BTF a Linux kernel carries: the layout of every struct and union, with its
//! members' names, and the prototype of every function, with its parameters' names.
//!
//! The kernel's build makes BTF from its DWARF and keeps it in the image, in the section `.BTF`
//! of a `vmlinux` and between the symbols `__start_BTF` and `__stop_BTF` of a raw `Image`, which
//! recore's loader makes a section of the same name. Functions are listed by name, not address,
//! so a function takes the prototype of the name the image's own symbols give it. The format is
//! the kernel's `Documentation/bpf/btf.rst`, and `data/kernel_protos.py` reads it in Python.
//!
//! The file is not trusted: every offset, count and length is checked against the bytes, a type
//! of a kind this reader does not know stops it, and chains of pointers, arrays and qualifiers
//! are followed a bounded number of steps, so that a loop of them in a crafted file ends.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use recore::Image;

use crate::types::{Base, Field, Function, Named, Prototype, Type, TypeId, Types, VOID};

mod split;

use split::Split;

const MAGIC: u16 = 0xEB9F;
const HEADER: usize = 24;

/// The kinds of BTF type, by their number.
const INT: u8 = 1;
const PTR: u8 = 2;
const ARRAY: u8 = 3;
const STRUCT: u8 = 4;
const UNION: u8 = 5;
const ENUM: u8 = 6;
const FWD: u8 = 7;
const TYPEDEF: u8 = 8;
const VOLATILE: u8 = 9;
const CONST: u8 = 10;
const RESTRICT: u8 = 11;
const FUNC: u8 = 12;
const FUNC_PROTO: u8 = 13;
const VAR: u8 = 14;
const DATASEC: u8 = 15;
const FLOAT: u8 = 16;
const DECL_TAG: u8 = 17;
const TYPE_TAG: u8 = 18;
const ENUM64: u8 = 19;

/// The kernel's `KSYM_NAME_LEN`, which its BTF reader holds names to.
const LONGEST_NAME: usize = 512;

/// How far a chain of pointers, arrays and qualifiers is followed. C's own are a few steps long.
const CHAIN: usize = 32;

/// One type of the blob as it lies there: its kind, the rest of its info word, the word that
/// holds its size or the type it refers to, its name, and where the bytes after its header lie.
struct Entry {
    kind: u8,
    vlen: usize,
    kind_flag: bool,
    size_or_type: u32,
    name: u32,
    trailer: Range<usize>,
}

/// A little-endian BTF blob, read into its entries. Id 0 is `void` and has no entry; the first
/// entry has the id `split.types`, and the ids between are types of the kernel a module was built
/// for, which its blob does not hold.
struct Blob<'a> {
    strings: &'a [u8],
    data: &'a [u8],
    entries: Vec<Entry>,
    split: Split,
}

/// Why a blob cannot be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    NotBtf,
    Truncated,
    /// A kind newer than this reader, whose bytes it cannot step over.
    Kind(u8),
    /// The types run past where the header says they end.
    Misaligned,
    /// A module's, which does not say for certain where its own types and strings begin.
    Base,
}

fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

impl<'a> Blob<'a> {
    fn parse(blob: &'a [u8]) -> Result<Blob<'a>, Refused> {
        let magic = blob.get(..2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
        if magic != Some(MAGIC) || blob.get(2) != Some(&1) {
            return Err(Refused::NotBtf);
        }
        let header = word(blob, 4).ok_or(Refused::Truncated)? as usize;
        let field = |index: usize| word(blob, 8 + 4 * index).map(|value| value as usize).ok_or(Refused::Truncated);
        let (type_off, type_len, str_off, str_len) = (field(0)?, field(1)?, field(2)?, field(3)?);
        if header < HEADER {
            return Err(Refused::NotBtf);
        }
        let section = |off: usize, len: usize| -> Result<&'a [u8], Refused> {
            let start = header.checked_add(off).ok_or(Refused::Truncated)?;
            blob.get(start..start.checked_add(len).ok_or(Refused::Truncated)?).ok_or(Refused::Truncated)
        };
        let (data, strings) = (section(type_off, type_len)?, section(str_off, str_len)?);
        let mut entries = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let read = |offset: usize| word(data, at + offset).ok_or(Refused::Truncated);
            let (name, info, size_or_type) = (read(0)?, read(4)?, read(8)?);
            let kind = ((info >> 24) & 0x1f) as u8;
            let vlen = (info & 0xffff) as usize;
            let (fixed, member) = match kind {
                INT | VAR | DECL_TAG => (4, 0),
                ARRAY => (12, 0),
                STRUCT | UNION | DATASEC | ENUM64 => (0, 12),
                ENUM | FUNC_PROTO => (0, 8),
                PTR | FWD | TYPEDEF | VOLATILE | CONST | RESTRICT | FUNC | FLOAT | TYPE_TAG => (0, 0),
                _ => return Err(Refused::Kind(kind)),
            };
            let start = at + 12;
            let end = start + fixed + member * vlen;
            if end > data.len() {
                return Err(Refused::Misaligned);
            }
            entries.push(Entry { kind, vlen, kind_flag: info >> 31 != 0, size_or_type, name, trailer: start..end });
            at = end;
        }
        Ok(Blob { strings, data, entries, split: Split::WHOLE })
    }

    /// The string at `offset`, empty where the offset lies outside the strings, and where it is
    /// longer than a kernel's names can be: a damaged file can give every type one of megabytes.
    fn string(&self, offset: u32) -> &'a str {
        let Some(rest) = offset.checked_sub(self.split.strings).and_then(|at| self.strings.get(at as usize..)) else { return "" };
        let end = rest.iter().take(LONGEST_NAME + 1).position(|&byte| byte == 0);
        end.and_then(|end| std::str::from_utf8(&rest[..end]).ok()).unwrap_or("")
    }

    fn entry(&self, id: u32) -> Option<&Entry> {
        self.entries.get(id.checked_sub(self.split.types)? as usize)
    }

    /// Whether `id` is a type of the kernel that the blob, a module's, does not hold.
    fn is_base(&self, id: u32) -> bool {
        id != 0 && id < self.split.types
    }

    /// Whether the name at `offset` is one the kernel of the blob, a module's, has too, so that the
    /// blob does not hold it.
    fn is_base_name(&self, offset: u32) -> bool {
        offset != 0 && offset < self.split.strings
    }

    /// The `index`th word after the header of `entry`.
    fn trailer(&self, entry: &Entry, index: usize) -> u32 {
        word(self.data, entry.trailer.start + 4 * index).filter(|_| entry.trailer.start + 4 * index < entry.trailer.end).unwrap_or(0)
    }

    /// Whether the chain of pointers, arrays, typedefs and qualifiers from `id` reaches another
    /// kind of type, or `void`, within [`CHAIN`] steps.
    fn ends(&self, mut id: u32) -> bool {
        for _ in 0..CHAIN {
            match self.entry(id) {
                Some(entry) if matches!(entry.kind, PTR | TYPEDEF | VOLATILE | CONST | RESTRICT | TYPE_TAG) => id = entry.size_or_type,
                Some(entry) if entry.kind == ARRAY => id = self.trailer(entry, 0),
                _ => return true,
            }
        }
        false
    }

    /// `id` behind any typedefs and qualifiers, followed a bounded number of steps.
    fn stripped(&self, mut id: u32) -> u32 {
        for _ in 0..CHAIN {
            match self.entry(id) {
                Some(entry) if matches!(entry.kind, TYPEDEF | VOLATILE | CONST | RESTRICT | TYPE_TAG) => id = entry.size_or_type,
                _ => break,
            }
        }
        id
    }
}

/// Reads the BTF `blob` into a table of types. With `functions`, the address and name of each
/// function, each takes the prototype of the function BTF lists by that name.
pub fn read(blob: &[u8], pointer: u64, functions: impl IntoIterator<Item = (u64, String)>) -> Result<Types, Refused> {
    Ok(describe(&Blob::parse(blob)?, pointer, functions))
}

/// Reads the BTF `blob` of a module, which holds the types its kernel lacks and refers to the
/// kernel's by numbers that say nothing without the kernel. Of a type of the kernel the table has
/// only what the module says: that something is there, and in a struct of the module's own the
/// most bytes it can have. A name that lies in the kernel's strings is empty.
pub fn read_module(blob: &[u8], pointer: u64, functions: impl IntoIterator<Item = (u64, String)>) -> Result<Types, Refused> {
    let mut blob = Blob::parse(blob)?;
    blob.split = Split::of(&blob)?;
    Ok(describe(&blob, pointer, functions))
}

/// Of a type nothing is known of but that it has at most `most` bytes: so many of no type.
fn unknown(types: &mut Types, most: u64) -> TypeId {
    match most {
        0 => VOID,
        1 | 2 | 4 | 8 => types.add(Type::Base { base: Base::Unknown, size: most }),
        _ => {
            let element = types.add(Type::Base { base: Base::Unknown, size: 1 });
            types.add(Type::Array { element, count: most })
        }
    }
}

fn describe(blob: &Blob, pointer: u64, functions: impl IntoIterator<Item = (u64, String)>) -> Types {
    let mut types = Types::new(pointer);
    let most = split::base_types(blob);
    let base: HashMap<u32, TypeId> = most.iter().map(|(&id, most)| (id, unknown(&mut types, most.unwrap_or(pointer)))).collect();
    types.elsewhere.extend(base.values());
    // Every id gets its entry in the table first, so that types can refer to ones that follow.
    let mut ids: Vec<TypeId> = Vec::with_capacity(blob.entries.len());
    for entry in &blob.entries {
        let name = blob.string(entry.name);
        let id = match entry.kind {
            INT => {
                let encoding = blob.trailer(entry, 0) >> 24 & 0xf;
                let size = u64::from(entry.size_or_type);
                // pahole marks no `char` as one, so its name says so.
                let base = match encoding {
                    _ if encoding & 4 != 0 => Base::Bool,
                    _ if (encoding & 2 != 0 || name == "char") && size == 1 => Base::Char,
                    _ if encoding & 1 != 0 => Base::Int,
                    _ => Base::Uint,
                };
                types.add(Type::Base { base, size })
            }
            FLOAT => types.add(Type::Base { base: Base::Float, size: u64::from(entry.size_or_type) }),
            STRUCT | UNION | FWD => {
                let is_union = entry.kind == UNION || entry.kind == FWD && entry.kind_flag;
                let size = if entry.kind == FWD { 0 } else { u64::from(entry.size_or_type) };
                let id = types.named(if is_union { Named::Union } else { Named::Struct }, name, size).0;
                if blob.is_base_name(entry.name) {
                    types.nameless.insert(id);
                }
                id
            }
            ENUM | ENUM64 => {
                let (id, fresh) = types.named(Named::Enum, name, u64::from(entry.size_or_type));
                if fresh {
                    let values = (0..entry.vlen).map(|index| {
                        let value = if entry.kind == ENUM {
                            let value = blob.trailer(entry, 2 * index + 1);
                            if entry.kind_flag { i64::from(value as i32) } else { i64::from(value) }
                        } else {
                            (u64::from(blob.trailer(entry, 3 * index + 2)) << 32 | u64::from(blob.trailer(entry, 3 * index + 1))) as i64
                        };
                        let stride = if entry.kind == ENUM { 2 } else { 3 };
                        (blob.string(blob.trailer(entry, stride * index)).to_string(), value)
                    });
                    // The engine prints one name for a value, and a warning where it was given two.
                    let mut seen = HashSet::new();
                    types.set_values(id, values.filter(|value| !value.0.is_empty() && seen.insert(value.1)).collect());
                }
                id
            }
            // The engine has a `bool` of its own, which a kernel's typedef of `_Bool` is. One whose
            // name only the kernel has is what it stands for.
            TYPEDEF if types.is_taken(name) || name.is_empty() => types.add(Type::Alias(VOID)),
            TYPEDEF => types.named(Named::Typedef, name, 0).0,
            PTR => types.add(Type::Pointer(VOID)),
            ARRAY => types.add(Type::Array { element: VOID, count: u64::from(blob.trailer(entry, 2)) }),
            VOLATILE | CONST | RESTRICT | TYPE_TAG => types.add(Type::Alias(VOID)),
            FUNC_PROTO => types.add(Type::Function(Prototype { returns: VOID, params: Vec::new(), variadic: false, convention: None })),
            _ => VOID,
        };
        ids.push(id);
    }
    let id = |btf: u32| match btf.checked_sub(blob.split.types) {
        Some(index) => ids.get(index as usize).copied().unwrap_or(VOID),
        None => base.get(&btf).copied().unwrap_or(VOID),
    };
    // A pointer to a type of the kernel's points to bytes, since how far a step over it goes is
    // not known.
    let byte = unknown(&mut types, 1);
    let pointee = |btf: u32| if blob.is_base(blob.stripped(btf)) { byte } else { id(btf) };
    // Then what each refers to. A chain that never ends is `void`.
    let mut functions_by_name: HashMap<&str, TypeId> = HashMap::new();
    for (index, entry) in blob.entries.iter().enumerate() {
        let own = ids[index];
        let is_endless = |id: usize| !blob.ends(id as u32 + blob.split.types);
        match entry.kind {
            TYPEDEF if is_endless(index) && matches!(types.types[own as usize], Type::Typedef { .. }) => types.set_target(own, VOID),
            PTR | TYPEDEF | VOLATILE | CONST | RESTRICT | TYPE_TAG | ARRAY if is_endless(index) => types.types[own as usize] = Type::Alias(VOID),
            PTR => {
                types.types[own as usize] = Type::Pointer(pointee(entry.size_or_type));
                if blob.is_base(blob.stripped(entry.size_or_type)) {
                    types.elsewhere.insert(own);
                }
            }
            VOLATILE | CONST | RESTRICT | TYPE_TAG => types.types[own as usize] = Type::Alias(id(entry.size_or_type)),
            TYPEDEF if matches!(types.types[own as usize], Type::Alias(_)) => {
                let target = id(entry.size_or_type);
                types.types[own as usize] = Type::Alias(target);
                // A struct without a name of its own goes by its typedef's.
                if blob.is_base_name(entry.name) && blob.entry(entry.size_or_type).is_some_and(|held| matches!(held.kind, STRUCT | UNION) && held.name == 0) {
                    types.nameless.insert(target);
                }
            }
            TYPEDEF => types.set_target(own, id(entry.size_or_type)),
            ARRAY => {
                let holds = blob.trailer(entry, 0);
                if let Type::Array { element, count } = &mut types.types[own as usize] {
                    *element = pointee(holds);
                    if let Some(most) = most.get(&blob.stripped(holds)) {
                        *count = count.saturating_mul(most.unwrap_or(0));
                    }
                }
            }
            STRUCT | UNION => {
                // A struct defined twice by one name and size is read once.
                if !matches!(&types.types[own as usize], Type::Composite { fields, .. } if fields.is_empty()) {
                    continue;
                }
                let fields = (0..entry.vlen).map(|index| member(blob, entry, index, &id)).collect();
                types.set_fields(own, fields);
            }
            FUNC_PROTO => {
                let mut prototype = Prototype { returns: id(entry.size_or_type), params: Vec::with_capacity(entry.vlen), variadic: false, convention: None };
                for index in 0..entry.vlen {
                    let (name, kind) = (blob.trailer(entry, 2 * index), blob.trailer(entry, 2 * index + 1));
                    // `...` is a last parameter of no type.
                    if kind == 0 && index + 1 == entry.vlen {
                        prototype.variadic = true;
                    } else {
                        prototype.params.push((blob.string(name).to_string(), id(kind)));
                    }
                }
                types.types[own as usize] = Type::Function(prototype);
            }
            FUNC if blob.is_base(entry.size_or_type) || blob.entry(entry.size_or_type).is_some_and(|proto| proto.kind == FUNC_PROTO) => {
                functions_by_name.insert(blob.string(entry.name), id(entry.size_or_type));
            }
            _ => {}
        }
    }
    for (addr, name) in functions {
        // Clang's CFI before kCFI keeps the body of a function whose address is taken as
        // `<name>.cfi`, and gives its entry in a jump table, which only jumps to the body and is
        // what pointers to the function hold, `<name>.cfi_jt` or the name itself.
        let plain = name.strip_suffix(".cfi").or_else(|| name.strip_suffix(".cfi_jt"));
        let found = functions_by_name.get(name.as_str()).or_else(|| functions_by_name.get(plain?));
        if let Some(&prototype) = found {
            types.functions.push(Function { addr, name, prototype });
        }
    }
    types.functions_by_name = true;
    types.finish();
    types
}

/// What a struct or union without a name inside another is called, by its offset there.
pub(crate) fn unnamed_member(offset: u64) -> String {
    format!("anon_{offset:x}")
}

/// The `index`th member of the struct or union `entry`, its type mapped by `id`.
fn member(blob: &Blob, entry: &Entry, index: usize, id: &impl Fn(u32) -> TypeId) -> Field {
    let (name, kind, offset) = (blob.trailer(entry, 3 * index), blob.trailer(entry, 3 * index + 1), blob.trailer(entry, 3 * index + 2));
    // With the kind flag, the offset word holds a bitfield's width above its first bit. Without
    // it, a bitfield is an integer type whose own encoding gives its width and first bit.
    let (mut first, mut width) = if entry.kind_flag { (u64::from(offset & 0xff_ffff), offset >> 24) } else { (u64::from(offset), 0) };
    let underlying = blob.stripped(kind);
    if !entry.kind_flag
        && let Some(int) = blob.entry(underlying).filter(|int| int.kind == INT)
    {
        let encoding = blob.trailer(int, 0);
        let bits = encoding & 0xff;
        if u64::from(bits) != 8 * u64::from(int.size_or_type) || encoding >> 16 & 0xff != 0 {
            (first, width) = (first + u64::from(encoding >> 16 & 0xff), bits);
        }
    }
    let name = match blob.string(name) {
        // Its name is one the kernel has too.
        "" if blob.is_base_name(name) => format!("field_0x{:x}", first / 8),
        "" => unnamed_member(first / 8),
        name => name.to_string(),
    };
    let bitfield = width != 0 || first % 8 != 0;
    // A bitfield of a typedef, as `u8 flag : 1` is, takes the integer the typedef stands for,
    // which is what the engine takes a bitfield of.
    let kind = if bitfield { id(underlying) } else { id(kind) };
    let bits = bitfield.then(|| ((first % 8) as u32, width.max(1)));
    Field { name, offset: first / 8, kind, bits }
}

/// The types the BTF of the kernel `image` describes, with the prototype of each function its
/// symbols name. `None` for an image that is not a kernel's or has no BTF, and with
/// [`crate::types::DEBUG_VAR`] set to `off`. Why its BTF could not be read goes to stderr.
pub fn types(image: &Image) -> Option<Types> {
    if !image.kernel_image || std::env::var(crate::types::DEBUG_VAR).is_ok_and(|setting| setting == "off") {
        return None;
    }
    let section = image.sections.iter().find(|section| section.name == ".BTF")?;
    let functions = image.symbol_names.iter().filter(|(addr, _)| image.is_code(**addr)).map(|(addr, name)| (*addr, name.clone()));
    read(&section.data, image.machine.pointer_size(), functions).map_err(|refused| eprintln!("BTF at {:#x}: {refused:?}", section.addr)).ok()
}

/// The types the BTF in the module `file` describes, whose image is `image`, with the prototype of
/// each function its symbols name. The section is not loaded with a module, so the image does not
/// have it. `None` for a module without BTF, or whose BTF does not say where its own part of the
/// kernel's types begins. Why any other could not be read goes to stderr.
pub fn module_types(file: &std::path::Path, image: &Image) -> Option<Types> {
    use object::{Object, ObjectSection};
    let data = std::fs::read(file).ok()?;
    let file = object::File::parse(&*data).ok()?;
    let section = file.section_by_name(".BTF")?.uncompressed_data().ok()?;
    let functions = image.symbol_names.iter().filter(|(addr, _)| image.is_code(**addr)).map(|(addr, name)| (*addr, name.clone()));
    match read_module(&section, image.machine.pointer_size(), functions) {
        Err(Refused::Base) => None,
        read => read.map_err(|refused| eprintln!("BTF of {}: {refused:?}", image.name)).ok(),
    }
}

/// A struct whose members point to functions, as [`objects`] gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub name: String,
    pub size: u64,
    /// Each member that is a pointer, through members that are structs, by offset: its path,
    /// such as `driver.pm`, and whether it points to a function.
    pub pointers: Vec<(u64, String, bool)>,
}

/// The objects of a kernel image that hold functions and the struct each is, sorted by address:
/// see [`objects`].
#[derive(Debug, Default)]
pub struct Objects {
    pub layouts: Vec<Layout>,
    /// The address of each object, its name and its index in `layouts`.
    pub objects: Vec<(u64, String, usize)>,
}

impl Objects {
    /// The object that holds `addr`, with its layout.
    pub fn at(&self, addr: u64) -> Option<(u64, &str, &Layout)> {
        let index = self.objects.partition_point(|object| object.0 <= addr).checked_sub(1)?;
        let (start, name, layout) = &self.objects[index];
        let layout = &self.layouts[*layout];
        (addr < start + layout.size).then_some((*start, name.as_str(), layout))
    }
}

/// How far into an object [`objects`] reads.
const OBJECT: u64 = 4096;
/// How deep [`objects`] follows members that are structs, and how many pointers of one struct
/// it takes, which keeps a crafted file's structs of thousands of structs from costing more.
const NESTED: u32 = 4;
const POINTERS: usize = 4096;
/// The most members [`objects`] looks at over all the structs of one BTF.
const MEMBERS: u64 = 1 << 26;

/// A prototype as the types it takes and returns, without parameter names: two that are alike
/// are one function type.
type Signature = Vec<TypeId>;

fn signature(types: &Types, id: TypeId) -> Option<Signature> {
    let Type::Function(prototype) = types.get(id) else { return None };
    let mut out = vec![types.resolve(prototype.returns), TypeId::from(prototype.variadic)];
    out.extend(prototype.params.iter().map(|param| types.resolve(param.1)));
    Some(out)
}

/// The type `id` stands for behind typedefs and qualifiers.
fn underlying(types: &Types, mut id: TypeId) -> TypeId {
    for _ in 0..CHAIN {
        match types.get(id) {
            Type::Typedef { target, .. } => id = *target,
            _ => break,
        }
    }
    types.resolve(id)
}

/// Each member of the struct `id` that is a pointer, at `base` and below `path`, with the
/// signature of the function it points to if it points to one.
fn pointers(types: &Types, id: TypeId, base: u64, path: &str, depth: u32, visits: &mut u64, out: &mut Vec<(u64, String, Option<Signature>)>) {
    let Type::Composite { union: false, fields, .. } = types.get(id) else { return };
    for field in fields.iter().filter(|field| field.bits.is_none()) {
        // Nested structs of many members and no pointer would be walked without end otherwise.
        if out.len() >= POINTERS || *visits == 0 {
            return;
        }
        *visits -= 1;
        let kind = underlying(types, field.kind);
        // C names what an unnamed struct holds as members of the struct around it.
        let unnamed = matches!(types.get(kind), Type::Composite { name, .. } if name.starts_with("anon_")) && field.name == unnamed_member(field.offset);
        let path = match (path, field.name.as_str()) {
            (path, _) if unnamed => path.to_string(),
            ("", name) => name.to_string(),
            (path, name) => format!("{path}.{name}"),
        };
        let offset = base.saturating_add(field.offset);
        match types.get(kind) {
            Type::Pointer(target) => out.push((offset, path, signature(types, underlying(types, *target)))),
            Type::Composite { union: false, .. } if depth > 0 => pointers(types, kind, offset, &path, depth - 1, visits, out),
            _ => {}
        }
    }
}

/// The objects the symbols of the kernel `image` name that hold functions, each with the struct
/// it is. An object is that struct where the struct is the only one in `types` whose members
/// point to functions of exactly the prototypes, but for parameter names, of the functions the
/// object holds at those offsets, and that has a member that points to a function wherever the
/// object holds one. An object that more than one struct fits, or that holds no function whose
/// prototype `types` has, is left out: a kernel's BTF types none of its variables but its
/// per-CPU ones, so the functions in an object are what says what it is.
pub fn objects(image: &Image, types: &Types) -> Objects {
    let prototypes: HashMap<u64, Signature> = types.functions.iter().filter_map(|function| Some((function.addr, signature(types, function.prototype)?))).collect();
    // Each struct with members that point to functions, and by the offset and signature of
    // each such member, the structs that have it.
    let mut members: HashMap<TypeId, Vec<(u64, String, Option<Signature>)>> = HashMap::new();
    let mut by_member: HashMap<(u64, &Signature), Vec<TypeId>> = HashMap::new();
    // The members all the structs of a kernel's BTF may show between them: a real kernel shows
    // a few million, and a crafted file stops here.
    let mut visits = MEMBERS;
    for id in 0..types.types.len() as TypeId {
        // A struct of one pointer is any word that holds the address of such a function.
        if !matches!(&types.types[id as usize], Type::Composite { union: false, size, .. } if *size > types.pointer) {
            continue;
        }
        let mut found = Vec::new();
        pointers(types, id, 0, "", NESTED, &mut visits, &mut found);
        if found.iter().any(|member| member.2.is_some()) {
            members.insert(id, found);
        }
    }
    for (id, found) in &members {
        for (offset, _, signature) in found {
            if let Some(signature) = signature {
                by_member.entry((*offset, signature)).or_default().push(*id);
            }
        }
    }
    let mut symbols: Vec<u64> = image.symbol_names.keys().copied().collect();
    symbols.sort_unstable();
    let mut objects = Objects::default();
    let mut layouts: HashMap<TypeId, usize> = HashMap::new();
    let size = image.machine.pointer_size();
    for (index, &addr) in symbols.iter().enumerate() {
        let Some(section) = image.section_at(addr).filter(|section| !section.executable) else { continue };
        let end = symbols.get(index + 1).map_or(u64::MAX, |&next| next).min(section.addr.saturating_add(section.data.len() as u64)).min(addr.saturating_add(OBJECT));
        // Each slot that holds the address of code, with the signature of the function there.
        let held: Vec<(u64, Option<&Signature>)> = (0..)
            .map_while(|slot| addr.checked_add(slot * size).filter(|&at| at.checked_add(size).is_some_and(|stop| stop <= end)))
            .filter_map(|at| {
                let bytes = image.bytes_from(at)?.get(..size as usize)?;
                let value = bytes.iter().rev().fold(0u64, |value, &byte| value << 8 | u64::from(byte));
                image.is_code(value).then(|| (at - addr, prototypes.get(&value)))
            })
            .collect();
        let Some(&(offset, Some(first))) = held.iter().find(|slot| slot.1.is_some()) else { continue };
        // Every struct the object could be: one whose members take each function it holds, and
        // that it has room for. A struct that holds another at its start fits where that one
        // does, and two that fit say nothing.
        let fits = |id: &&TypeId| {
            let found = &members[*id];
            types.size(**id) <= end - addr && held.iter().all(|&(offset, signature)| found.iter().any(|member| member.0 == offset && member.2.is_some() && signature.is_none_or(|signature| member.2.as_ref() == Some(signature))))
        };
        let mut fitting = by_member.get(&(offset, first)).into_iter().flatten().filter(fits);
        let (Some(&kind), None) = (fitting.next(), fitting.next()) else { continue };
        // Nor does one that leaves room for more than padding, as a word or a struct of
        // another type that holds the function in a `void *` would.
        if end - addr - types.size(kind) >= size {
            continue;
        }
        let layout = *layouts.entry(kind).or_insert_with(|| {
            let Type::Composite { name, size, .. } = types.get(kind) else { unreachable!("only structs have members") };
            let pointers = members[&kind].iter().map(|(offset, path, signature)| (*offset, path.clone(), signature.is_some())).collect();
            objects.layouts.push(Layout { name: name.clone(), size: *size, pointers });
            objects.layouts.len() - 1
        });
        objects.objects.push((addr, image.symbol_names[&addr].clone(), layout));
    }
    objects
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes a BTF blob of `types`, each its 12-byte header words and the words after, and of
    /// `strings`, which start with the empty string.
    fn blob(types: &[&[u32]], strings: &str) -> Vec<u8> {
        let words: Vec<u8> = types.iter().flat_map(|words| words.iter()).flat_map(|word| word.to_le_bytes()).collect();
        let strings = format!("\0{strings}");
        let mut out = Vec::new();
        out.extend(MAGIC.to_le_bytes());
        out.extend([1, 0]);
        for value in [HEADER, 0, words.len(), words.len(), strings.len()] {
            out.extend((value as u32).to_le_bytes());
        }
        out.extend(words);
        out.extend(strings.as_bytes());
        out
    }

    fn info(kind: u8, vlen: u32) -> u32 {
        u32::from(kind) << 24 | vlen
    }

    /// `int`, `struct file { int f_flags; unsigned int f_mode : 3; struct file *next; }`, and
    /// `int file_open(struct file *f, ...)`.
    fn file() -> Vec<u8> {
        // Names: 1 int, 5 file, 10 f_flags, 18 f_mode, 25 next, 30 file_open, 40 f.
        let strings = "int\0file\0f_flags\0f_mode\0next\0file_open\0f\0";
        blob(
            &[
                &[1, info(INT, 0), 4, 1 << 24 | 32],
                &[5, info(STRUCT, 3) | 1 << 31, 16, 10, 1, 0, 18, 1, 3 << 24 | 32, 25, 3, 64],
                &[0, info(PTR, 0), 2],
                &[0, info(FUNC_PROTO, 2), 1, 40, 3, 0, 0],
                &[30, info(FUNC, 1), 4],
            ],
            strings,
        )
    }

    #[test]
    fn a_function_takes_the_prototype_of_its_name_with_its_structs_members() {
        let types = read(&file(), 8, [(0x1000, "file_open".to_string()), (0x2000, "other".to_string())]).unwrap();
        assert_eq!(types.functions.len(), 1);
        let Type::Function(prototype) = types.get(types.functions[0].prototype) else { panic!("no prototype") };
        assert!(prototype.variadic);
        assert_eq!(prototype.params.len(), 1);
        assert_eq!(prototype.params[0].0, "f");
        let Type::Pointer(file) = types.get(prototype.params[0].1) else { panic!("not a pointer") };
        let Type::Composite { name, size, fields, .. } = types.get(*file) else { panic!("not a struct") };
        assert_eq!((name.as_str(), *size), ("file", 16));
        let members: Vec<_> = fields.iter().map(|field| (field.name.as_str(), field.offset, field.bits)).collect();
        assert_eq!(members, [("f_flags", 0, None), ("f_mode", 4, Some((0, 3))), ("next", 8, None)]);
    }

    #[test]
    fn a_loop_of_pointers_ends_in_void() {
        // Two pointers to each other, and a const of the first.
        let looped = blob(&[&[0, info(PTR, 0), 2], &[0, info(PTR, 0), 1], &[0, info(CONST, 0), 1]], "");
        let types = read(&looped, 8, []).unwrap();
        assert!(types.types.iter().all(|kind| !matches!(kind, Type::Pointer(_))));
    }

    #[test]
    fn a_blob_that_does_not_hold_together_is_refused() {
        let whole = file();
        assert_eq!(read(&whole[..whole.len() - 50], 8, []).err(), Some(Refused::Truncated));
        let mut newer = file();
        newer[HEADER + 4 + 3] = 20;
        assert_eq!(read(&newer, 8, []).err(), Some(Refused::Kind(20)));
        // A struct whose members run past the end of the types.
        let mut long = file();
        long[HEADER + 16 + 4] = 9;
        assert_eq!(read(&long, 8, []).err(), Some(Refused::Misaligned));
        let mut huge = file();
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(read(&huge, 8, []).err(), Some(Refused::Truncated));
    }

    /// `struct ops { void (*open)(struct ops *o); void (*close)(struct ops *o); long count; }`,
    /// the functions `ops_open` and `ops_close` of that prototype, and with `twice` a second
    /// struct `ops2` of the same members.
    fn ops(twice: bool) -> Vec<u8> {
        let strings = "long\0ops\0open\0close\0count\0o\0ops_open\0ops_close\0ops2\0";
        let members = [10, 4, 0, 15, 4, 64, 21, 1, 128];
        let mut types: Vec<Vec<u32>> = vec![
            vec![1, info(INT, 0), 8, 1 << 24 | 64],
            [&[6, info(STRUCT, 3), 24][..], &members].concat(),
            vec![0, info(PTR, 0), 2],
            vec![0, info(PTR, 0), 5],
            vec![0, info(FUNC_PROTO, 1), 0, 27, 3],
            vec![29, info(FUNC, 1), 5],
            vec![38, info(FUNC, 1), 5],
        ];
        if twice {
            types.push([&[48, info(STRUCT, 3), 24][..], &members].concat());
        }
        blob(&types.iter().map(Vec::as_slice).collect::<Vec<_>>(), strings)
    }

    /// An image whose code holds `ops_open` and `ops_close`, and whose data holds `table`, an
    /// `ops` of the two, and after it `word`, which holds `ops_open` alone.
    fn image() -> Image {
        use recore::image::{Format, Machine, Section};
        let data: Vec<u8> = [0x1000u64, 0x1008, 3, 0x1000].iter().flat_map(|word| word.to_le_bytes()).collect();
        let sections = vec![
            Section { name: ".text".into(), addr: 0x1000, data: vec![0; 16], file_offset: None, executable: true, writable: false },
            Section { name: ".rodata".into(), addr: 0x2000, data, file_offset: None, executable: false, writable: false },
        ];
        let mut image = Image::bare("ops".into(), Format::Raw, Machine::Aarch64, 0x1000, sections);
        for (addr, name) in [(0x1000, "ops_open"), (0x1008, "ops_close"), (0x2000, "table"), (0x2018, "word")] {
            image.symbol_names.insert(addr, name.into());
        }
        image
    }

    fn functions() -> [(u64, String); 2] {
        [(0x1000, "ops_open".into()), (0x1008, "ops_close".into())]
    }

    #[test]
    fn an_object_is_the_one_struct_whose_members_take_its_functions() {
        let objects = objects(&image(), &read(&ops(false), 8, functions()).unwrap());
        assert_eq!(objects.objects.iter().map(|object| (object.0, object.1.as_str())).collect::<Vec<_>>(), [(0x2000, "table")]);
        let (start, name, layout) = objects.at(0x2008).unwrap();
        assert_eq!((start, name, layout.name.as_str(), layout.size), (0x2000, "table", "ops", 24));
        assert_eq!(layout.pointers, [(0, "open".to_string(), true), (8, "close".to_string(), true)]);
        // `word` holds a function too, and has no room for an `ops`.
        assert!(objects.at(0x2018).is_none());
    }

    #[test]
    fn an_object_two_structs_fit_is_left_out() {
        assert!(objects(&image(), &read(&ops(true), 8, functions()).unwrap()).objects.is_empty());
    }

    /// The module of a kernel of 99 types and 1000 bytes of names. It has `struct own { T a; T b;
    /// U c; }` of the kernel's types 7 and 8, and `own_set(struct own *o, T t)`, whose second name is
    /// one of the kernel's. `prototype` is the id `own_set` has as that of its prototype.
    fn module(prototype: u32) -> Vec<u8> {
        // Names: 1000 own, 1004 a, 1006 b, 1008 c, 1010 own_set, 1018 o.
        let mut module = blob(
            &[
                &[1000, info(STRUCT, 3), 16, 1004, 7, 0, 1006, 7, 32, 1008, 8, 64],
                &[0, info(PTR, 0), 100],
                &[0, info(FUNC_PROTO, 2), 7, 1018, 101, 40, 7],
                &[1010, info(FUNC, 1), prototype],
            ],
            "own\0a\0b\0c\0own_set\0o\0",
        );
        // A module's strings do not start with the empty one, which its kernel has.
        let start = HEADER + word(&module, 12).unwrap() as usize;
        module.remove(start);
        let strings = word(&module, 20).unwrap() - 1;
        module[20..24].copy_from_slice(&strings.to_le_bytes());
        module
    }

    #[test]
    fn a_module_says_what_it_can_of_its_kernels_types() {
        let types = read_module(&module(102), 8, [(0x1000, "own_set".to_string())]).unwrap();
        let Type::Function(prototype) = types.get(types.functions[0].prototype) else { panic!("no prototype") };
        assert_eq!(prototype.params.iter().map(|param| param.0.as_str()).collect::<Vec<_>>(), ["o", ""]);
        let Type::Pointer(own) = types.get(prototype.params[0].1) else { panic!("not a pointer") };
        let Type::Composite { name, size, fields, .. } = types.get(*own) else { panic!("not a struct") };
        assert_eq!((name.as_str(), *size), ("own", 16));
        // `a` ends where `b` starts, so no value of its type is larger, `own_set`'s neither.
        let members: Vec<_> = fields.iter().map(|field| (field.name.as_str(), field.offset, types.get(field.kind).clone())).collect();
        let unknown = |size| Type::Base { base: Base::Unknown, size };
        assert_eq!(members, [("a", 0, unknown(4)), ("b", 4, unknown(4)), ("c", 8, unknown(8))]);
        assert_eq!(*types.get(prototype.params[1].1), unknown(4));
    }

    #[test]
    fn a_module_that_does_not_say_where_its_types_begin_is_refused() {
        // The function's prototype is the kernel's, so nothing refers to the module's own.
        assert_eq!(read_module(&module(50), 8, []).err(), Some(Refused::Base));
        // It has no prototype at all.
        assert_eq!(read_module(&blob(&[&[1, info(FUNC, 1), 40]], "f\0"), 8, []).err(), Some(Refused::Base));
    }

    #[test]
    fn a_name_past_the_strings_or_of_megabytes_is_empty() {
        for (offset, strings) in [(1 << 30, String::new()), (1, "a".repeat(1 << 20) + "\0")] {
            let types = read(&blob(&[&[offset, info(STRUCT, 0), 4]], &strings), 8, []).unwrap();
            assert!(types.types.iter().any(|kind| matches!(kind, Type::Composite { name, .. } if name.starts_with("anon_struct"))));
        }
    }
}
