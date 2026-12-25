//! What DWARF debug information says about a program: the parameter counts that signature
//! comparisons are scored against, and the data types the decompiler is given.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use object::{Object, ObjectSection, ObjectSymbol};
use recore::image::Machine;

use crate::types::{Base, Field, Global, Holds, Named, Prototype, Type, TypeId, Types, VOID};

mod held;

pub use held::{Held, Holding, held};

/// What the debug info says about one function.
#[derive(Debug, Clone)]
pub struct Function {
    /// Source-level parameters: `DW_TAG_formal_parameter` children of the `DW_TAG_subprogram`.
    pub params: usize,
    pub variadic: bool,
    /// Whether the source says the function returns a value. `None` where the entry that says
    /// so is in a supplementary file, which this does not read, and for a constructor or
    /// destructor on 32-bit ARM, which returns `this` though its source returns nothing.
    pub returns_value: Option<bool>,
    /// Whether the function's unit is C. Rust's compiler builtins list no parameters for the
    /// functions that only call one inlined into them.
    pub c: bool,
    /// Whether its code is in several pieces, as where the compiler moved the cold part away.
    pub split: bool,
}

/// The parts of a debug file that signature comparisons need.
#[derive(Debug, Default)]
pub struct DebugInfo {
    /// Every `DW_TAG_subprogram` that has code, by its entry.
    pub functions: BTreeMap<u64, Function>,
    /// Where each piece of their code starts: the entries, and the other pieces of split ones.
    pub pieces: BTreeSet<u64>,
    /// Names of all code symbols, including pieces like `foo.cold` that have no subprogram entry.
    pub symbols: BTreeMap<u64, String>,
}

/// The entry of a function whose pieces start at `starts`: the first with a symbol that is no cold
/// part's. gcc lists the entry first, and clang may list a cold part there. Without symbols it is
/// the first.
fn entry_of<S: AsRef<str>>(starts: &[u64], symbol: impl Fn(u64) -> Option<S>) -> Option<u64> {
    // A Thumb function's symbol has the low bit set.
    let entry = |&at: &u64| [at, at | 1].into_iter().filter_map(&symbol).any(|name| !name.as_ref().contains(".cold"));
    starts.iter().copied().find(entry).or(starts.first().copied())
}

impl DebugInfo {
    pub fn load(path: &Path) -> Result<DebugInfo> {
        use gimli::{EndianArcSlice, LittleEndian};
        let data = recore::relocatable::link(std::fs::read(path).with_context(|| format!("reading {path:?}"))?);
        let debug = object::File::parse(&*data)?;
        let symbols: BTreeMap<u64, String> = debug
            .symbols()
            .filter(|s| s.kind() == object::SymbolKind::Text)
            .filter_map(|s| Some((s.address(), s.name().ok()?.to_string())))
            .collect();
        let dwarf = gimli::Dwarf::load(|id| -> Result<_> {
            let data = match debug.section_by_name(id.name()) {
                Some(section) => section.uncompressed_data()?.into_owned(),
                None => Vec::new(),
            };
            Ok(EndianArcSlice::new(data.into(), LittleEndian))
        })?;

        let (mut functions, mut pieces) = (BTreeMap::new(), BTreeSet::new());
        // All of them first: a function's abstract instance may be in another unit.
        let mut headers = dwarf.units();
        let mut units = Vec::new();
        while let Some(header) = headers.next()? {
            units.push(dwarf.unit(header)?);
        }
        for (index, unit) in units.iter().enumerate() {
            let c = {
                let mut entries = unit.entries();
                let root = entries.next_dfs()?;
                let language = root.and_then(|root| root.attr_value(gimli::DW_AT_language));
                matches!(language, Some(gimli::AttributeValue::Language(gimli::DW_LANG_C89 | gimli::DW_LANG_C99 | gimli::DW_LANG_C11 | gimli::DW_LANG_C17 | gimli::DW_LANG_C)))
            };
            // Subprograms enclosing the current entry, as (depth, address); the address is `None`
            // for declarations and abstract instances, whose parameters do not count.
            let mut open: Vec<(isize, Option<u64>)> = Vec::new();
            let mut entries = unit.entries();
            while let Some(entry) = entries.next_dfs()? {
                while open.last().is_some_and(|&(depth, _)| entry.depth() <= depth) {
                    open.pop();
                }
                match entry.tag() {
                    gimli::DW_TAG_subprogram => {
                        // A function in several pieces lists them.
                        let starts: Vec<u64> = match (entry.attr_value(gimli::DW_AT_low_pc), entry.attr_value(gimli::DW_AT_ranges)) {
                            (Some(low), _) => dwarf.attr_address(unit, low).ok().flatten().into_iter().collect(),
                            (None, Some(ranges)) => match dwarf.attr_ranges(unit, ranges) {
                                Ok(Some(mut ranges)) => std::iter::from_fn(|| ranges.next().ok().flatten()).map(|range| range.begin).collect(),
                                _ => Vec::new(),
                            },
                            (None, None) => Vec::new(),
                        };
                        let addr = entry_of(&starts, |at| symbols.get(&at)).filter(|&addr| addr != 0);
                        if let Some(addr) = addr {
                            pieces.extend(&starts);
                            functions.insert(addr, Function { params: 0, variadic: false, returns_value: returns_value(&units, index, entry), c, split: starts.len() > 1 });
                        }
                        open.push((entry.depth(), addr));
                    }
                    // Only direct children: deeper ones belong to inlined callees.
                    tag @ (gimli::DW_TAG_formal_parameter | gimli::DW_TAG_unspecified_parameters) => {
                        if let Some(&(_, Some(addr))) = open.last().filter(|&&(depth, _)| entry.depth() == depth + 1) {
                            let function = functions.get_mut(&addr).expect("inserted when opened");
                            if tag == gimli::DW_TAG_formal_parameter {
                                function.params += 1;
                            } else {
                                function.variadic = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // ARM's C++ ABI has constructors and destructors return `this`, which their debug
        // information does not say. A Thumb function's symbol has the low bit set.
        if debug.architecture() == object::Architecture::Arm {
            let symbols: &BTreeMap<u64, String> = &symbols;
            for (addr, function) in &mut functions {
                if [*addr, addr | 1].iter().any(|at| symbols.get(at).is_some_and(|name| crate::mangled::is_structor(name))) {
                    function.returns_value = None;
                }
            }
        }
        Ok(DebugInfo { functions, pieces, symbols })
    }
}

/// Whether the subprogram `entry` of `units[unit]` returns a value: whether it, or the
/// declaration or abstract instance it completes, has a type. `None` where that entry is in a
/// supplementary file, which this does not read.
fn returns_value<R: gimli::Reader>(units: &[gimli::Unit<R>], mut unit: usize, entry: &gimli::DebuggingInformationEntry<R>) -> Option<bool> {
    let mut entry = entry.clone();
    // A concrete instance points at its abstract one, which may complete a declaration. After
    // link-time optimization the abstract one is often in another unit.
    for _ in 0..4 {
        if entry.attr_value(gimli::DW_AT_type).is_some() {
            return Some(true);
        }
        let offset = match entry.attr_value(gimli::DW_AT_abstract_origin).or_else(|| entry.attr_value(gimli::DW_AT_specification)) {
            Some(gimli::AttributeValue::UnitRef(offset)) => offset,
            Some(gimli::AttributeValue::DebugInfoRef(offset)) => {
                unit = units.partition_point(|candidate| candidate.header.offset().0 <= offset.0).checked_sub(1)?;
                offset.to_unit_offset(&units[unit].header)?
            }
            Some(_) => return None,
            None => return Some(false),
        };
        entry = units[unit].entry(offset).ok()?;
    }
    None
}

type Slice<'a> = gimli::EndianSlice<'a, gimli::LittleEndian>;

/// One entry of the debug information: the index of its unit and its offset in that unit.
type Die = (usize, gimli::UnitOffset);

/// A namespace or class: the offsets of its entry and of the first entry after its last child,
/// its qualified name with a trailing `::`, and the scope it is in.
struct Scope {
    start: usize,
    end: usize,
    prefix: String,
    parent: Option<usize>,
}

/// Reads the types that the functions and globals of a debug file are declared with. Only
/// those: a program's debug information describes every type of every header it includes, in
/// every unit again, and most are never used by anything that has an address.
struct Reader<'a> {
    dwarf: gimli::Dwarf<Slice<'a>>,
    /// The supplementary file's, whose units are those from `sup_from` on.
    sup: Option<gimli::Dwarf<Slice<'a>>>,
    sup_from: usize,
    /// Whether a struct takes the members of the variants of its variant part too, which
    /// overlap, as [`located`] has them. The engine takes no overlapping members.
    variants: bool,
    /// Classes with a virtual base, which their members leave out.
    virtual_bases: HashSet<TypeId>,
    units: Vec<gimli::Unit<Slice<'a>>>,
    calls: Vec<Calls>,
    /// Per unit, where it starts in the `.debug_info` of its file, for references from one
    /// unit into another.
    starts: Vec<usize>,
    /// Per unit, its namespaces and classes in the order they start.
    scopes: Vec<Vec<Scope>>,
    /// The type each entry read so far became.
    seen: HashMap<Die, TypeId>,
    /// Structs and unions whose members are still to be read. Reading them later, not where
    /// the struct is first met, keeps the recursion as shallow as a chain of pointers.
    pending: Vec<(TypeId, Die)>,
    /// The typedefs whose targets are being read, the outermost first.
    filling: Vec<TypeId>,
    /// Classes that C++ passes and returns through a pointer even where the source says by
    /// value, because copying one runs code: the ones the compiler marks, and the ones with a
    /// destructor.
    by_reference: HashSet<TypeId>,
    /// The structs made of the results of Go functions that have several, each with the types of
    /// those, which are laid out once all types are read.
    results: Vec<(TypeId, Vec<TypeId>)>,
    types: Types,
}

/// How the functions of a unit are called.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Calls {
    /// The way the target's C compilers do.
    AsC,
    /// The way Go does where it passes arguments in registers: the engine's prototype `golang`.
    AsGo,
    /// The way Go did before that, all on the stack. No prototype says so.
    AsOldGo,
}

/// Where a parameter is as its function is entered, as its DWARF location says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// In the register of this DWARF number.
    Register(u16),
    /// In memory, this many bytes above the canonical frame address.
    Frame(i64),
    /// In memory at the address the register of this DWARF number holds: a value the source
    /// passes by value and the caller by pointer.
    Address(u16),
}

/// One parameter of a function's definition: its name, the type the source gives it, and where
/// the function finds it when it is entered, if the location says.
#[derive(Debug, Clone)]
pub struct Parameter {
    pub name: String,
    pub kind: TypeId,
    pub entry: Option<Entry>,
}

/// What the definition of a function says it returns and takes, in the source's order.
#[derive(Debug, Clone)]
pub struct Defined {
    pub returns: TypeId,
    pub params: Vec<Parameter>,
}

/// The types of a debug file, and the definition of every function it has, by address.
/// Compiler clones (`.isra`, `.constprop`) are among them: the locations say what they take.
pub struct Located {
    pub types: Types,
    pub functions: BTreeMap<u64, Defined>,
    /// The classes with a virtual base, whose bytes the members do not all account for.
    pub virtual_bases: HashSet<TypeId>,
}

/// The types, function prototypes and globals in the DWARF of the file at `path`, which is a
/// binary or a separate debug file, for code of `machine`.
pub fn types(path: &Path, machine: Machine) -> Result<Types> {
    read(path, machine, false, &[]).map(|located| located.types)
}

/// [`types`], and where each parameter of each function is as it is entered. Reads the
/// location lists, which loading types for a session leaves packed, and gives a Rust enum the
/// members of all its variants. A supplementary file that
/// is not where the debug file says is looked for under each of `roots`, as a package unpacked
/// there would have it.
pub fn located(path: &Path, machine: Machine, roots: &[PathBuf]) -> Result<Located> {
    read(path, machine, true, roots)
}

/// The supplementary file that `dwz` moved the entries several debug files share to, as the
/// `.gnu_debugaltlink` section of `file` names it: at that path, or under one of `roots`.
fn supplementary(file: &object::File, roots: &[PathBuf]) -> Option<PathBuf> {
    let link = file.section_by_name(".gnu_debugaltlink")?.data().ok()?;
    let path = PathBuf::from(String::from_utf8_lossy(&link[..link.iter().position(|&byte| byte == 0)?]).into_owned());
    let relative = path.strip_prefix("/").unwrap_or(&path).to_path_buf();
    std::iter::once(path).chain(roots.iter().map(|root| root.join(&relative))).find(|candidate| candidate.is_file())
}

/// The DWARF sections of `file` among `needed`, unpacked, each on a thread of its own.
fn unpack_sections<'d>(file: &object::File<'d>, needed: &[gimli::SectionId]) -> Result<gimli::DwarfSections<std::borrow::Cow<'d, [u8]>>> {
    let unpack = |id: gimli::SectionId| {
        // Mach-O spells `.debug_info` as `__debug_info`.
        let section = file.section_by_name(id.name()).or_else(|| file.section_by_name(&id.name().replacen('.', "__", 1)));
        section.and_then(|section| section.uncompressed_data().ok()).unwrap_or_default()
    };
    let mut unpacked: Vec<std::borrow::Cow<[u8]>> = std::thread::scope(|scope| {
        let threads: Vec<_> = needed.iter().map(|&id| scope.spawn(move || unpack(id))).collect();
        threads.into_iter().map(|thread| thread.join().expect("unpacking does not panic")).collect()
    });
    gimli::DwarfSections::load(|id| -> Result<std::borrow::Cow<[u8]>> {
        Ok(needed.iter().position(|&needed| needed == id).map(|index| std::mem::take(&mut unpacked[index])).unwrap_or_default())
    })
}

fn read(path: &Path, machine: Machine, locations: bool, roots: &[PathBuf]) -> Result<Located> {
    with_reader(path, machine, locations, roots, |_, _| (), |mut reader, surveys, file| {
        // The compiler's copies of a function that take other parameters than the source says.
        // And the wrappers Go's linker calls `.abi0`, which find their arguments on the stack, whatever
        // else its compiler does. `morestack` takes none.
        let other = |name: &str| [".isra.", ".constprop.", ".part."].iter().any(|mark| name.contains(mark)) || name.ends_with(".abi0") && !name.starts_with("runtime.morestack");
        let (mut unlike_source, mut strings) = (HashSet::new(), None);
        for symbol in file.symbols() {
            match symbol.name() {
                Ok("go:string.*" | "go.string.*") => strings = Some(symbol.address()),
                Ok(name) if other(name) => _ = unlike_source.insert(symbol.address()),
                _ => {}
            }
        }
        // They end where the next symbol stands.
        reader.types.go_strings = strings.and_then(|start| Some(start..file.symbols().map(|symbol| symbol.address()).filter(|&addr| addr > start).min()?));
        let (mut functions, mut globals) = (Vec::new(), Vec::new());
        for (index, (survey, ())) in surveys.into_iter().enumerate() {
            let prototypes = reader.calls[index] != Calls::AsOldGo;
            functions.extend(survey.functions.into_iter().map(|(offset, addr)| ((index, offset), addr, prototypes)));
            globals.extend(survey.globals.into_iter().map(|(offset, addr)| ((index, offset), addr)));
        }
        let mut parameters = BTreeMap::new();
        for (die, addr, prototype) in functions {
            if locations && !parameters.contains_key(&addr) {
                let found = reader.parameters(die, addr);
                parameters.insert(addr, found);
            }
            if prototype && !unlike_source.contains(&addr) {
                reader.function(die, addr);
            }
        }
        for (die, addr) in globals {
            reader.global(die, addr);
        }
        reader.pending_members();
        for (id, kinds) in std::mem::take(&mut reader.results) {
            reader.types.set_members(id, &kinds);
        }
        reader.as_passed(machine);
        reader.types.finish();
        Ok(Located { types: reader.types, functions: parameters, virtual_bases: reader.virtual_bases })
    })
}

/// Opens the debug information of the file at `path` and walks each of its units once, with
/// `survey` beside the walk every reader needs. Then hands `finish` a reader of its types, what
/// was found in each unit of the file, and the file. The units of a supplementary file, which
/// describe nothing that has an address, are left out of what was found. `locations` says
/// whether variable locations are wanted.
fn with_reader<S: Send, R>(
    path: &Path,
    machine: Machine,
    locations: bool,
    roots: &[PathBuf],
    survey: impl for<'a> Fn(&gimli::Dwarf<Slice<'a>>, &gimli::Unit<Slice<'a>>) -> S + Sync,
    finish: impl FnOnce(Reader, Vec<(Survey, S)>, &object::File) -> Result<R>,
) -> Result<R> {
    let pointer = machine.pointer_size();
    let data = recore::relocatable::link(std::fs::read(path).with_context(|| format!("reading {path:?}"))?);
    let file = object::File::parse(&*data)?;
    // Debian compresses these sections, and unpacking them is then most of the work: only the
    // ones that describe types are unpacked, not variable locations or macros, and each on a
    // thread of its own. The line table is among them because a unit cannot be opened without.
    let mut needed = vec![
        gimli::SectionId::DebugLine,
        gimli::SectionId::DebugInfo,
        gimli::SectionId::DebugAbbrev,
        gimli::SectionId::DebugStr,
        gimli::SectionId::DebugLineStr,
        gimli::SectionId::DebugStrOffsets,
        gimli::SectionId::DebugAddr,
        gimli::SectionId::DebugRanges,
        gimli::SectionId::DebugRngLists,
    ];
    if locations {
        needed.extend([gimli::SectionId::DebugLoc, gimli::SectionId::DebugLocLists]);
    }
    let sections = unpack_sections(&file, &needed)?;
    let mut dwarf = sections.borrow(|section| gimli::EndianSlice::new(section, gimli::LittleEndian));
    // Debian's packages share what several debug files describe alike in a file of its own,
    // which their entries refer to.
    let sup_data = match supplementary(&file, roots) {
        Some(sup) => std::fs::read(&sup).with_context(|| format!("reading {sup:?}"))?,
        None => Vec::new(),
    };
    let sup_file = (!sup_data.is_empty()).then(|| object::File::parse(&*sup_data)).transpose()?;
    let sup_sections = sup_file.as_ref().map(|sup| unpack_sections(sup, &needed)).transpose()?;
    let sup = sup_sections.as_ref().map(|sections| sections.borrow(|section| gimli::EndianSlice::new(section, gimli::LittleEndian)));
    if let Some(sections) = &sup_sections {
        dwarf.set_sup(sections.borrow(|section| gimli::EndianSlice::new(section, gimli::LittleEndian)));
    }

    // Walking every entry is most of the work, and each unit can be walked on its own.
    // The units of the supplementary file come after the file's own, flagged.
    let mut headers = Vec::new();
    for (from_sup, dwarf) in [(false, Some(&dwarf)), (true, sup.as_ref())] {
        let Some(dwarf) = dwarf else { continue };
        let mut walk = dwarf.units();
        while let Some(header) = walk.next()? {
            headers.push((from_sup, header));
        }
    }
    // Read only for a function in several pieces, which most files have none of.
    let symbols = std::sync::LazyLock::new(|| file.symbols().filter(|s| s.kind() == object::SymbolKind::Text).filter_map(|s| Some((s.address(), s.name().ok()?))).collect::<HashMap<u64, &str>>());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(1, usize::from).min(8);
    #[allow(clippy::type_complexity)]
    let mut surveyed: Vec<(bool, usize, gimli::Unit<Slice>, (Survey, S))> = std::thread::scope(|scope| {
        let work = || {
            let mut done = Vec::new();
            while let Some(&(from_sup, header)) = headers.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                let Some(start) = header.debug_info_offset() else { continue };
                let dwarf = if from_sup { sup.as_ref().expect("a header of the supplementary file") } else { &dwarf };
                let Ok(unit) = dwarf.unit(header) else { continue };
                let mut found = Survey::default();
                // A unit that cannot be read to its end still gave what came before.
                let _ = found.walk(dwarf, &unit, |at| symbols.get(&at).copied());
                let more = survey(dwarf, &unit);
                done.push((from_sup, start.0, unit, (found, more)));
            }
            done
        };
        let threads: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        threads.into_iter().flat_map(|thread| thread.join().expect("the survey does not panic")).collect()
    });
    surveyed.sort_by_key(|unit| (unit.0, unit.1));

    let sup_from = surveyed.iter().position(|unit| unit.0).unwrap_or(surveyed.len());
    let mut reader = Reader { dwarf, sup, sup_from, variants: locations, virtual_bases: HashSet::new(), units: Vec::new(), calls: Vec::new(), starts: Vec::new(), scopes: Vec::new(), seen: HashMap::new(), pending: Vec::new(), filling: Vec::new(), by_reference: HashSet::new(), results: Vec::new(), types: Types::new(pointer) };
    let mut found = Vec::new();
    for (from_sup, start, unit, (mut survey, more)) in surveyed {
        reader.starts.push(start);
        reader.units.push(unit);
        reader.calls.push(reader.calls_of(reader.units.len() - 1));
        reader.scopes.push(std::mem::take(&mut survey.scopes));
        // The supplementary file holds what units share, which has no address of its own.
        if !from_sup {
            found.push((survey, more));
        }
    }
    finish(reader, found, &file)
}

/// What one unit holds that the reader starts from: its scopes in the order they start, and
/// the functions and variables that have an address, each by offset in the unit.
#[derive(Default)]
struct Survey {
    scopes: Vec<Scope>,
    functions: Vec<(gimli::UnitOffset, u64)>,
    globals: Vec<(gimli::UnitOffset, u64)>,
}

impl Survey {
    /// Walks every entry of `unit` once. Only scopes, functions and variables have their
    /// attributes read; everything else, which is nearly everything, is skipped over.
    fn walk<'a, 's>(&mut self, dwarf: &gimli::Dwarf<Slice<'a>>, unit: &gimli::Unit<Slice<'a>>, symbol: impl Fn(u64) -> Option<&'s str>) -> gimli::Result<()> {
        // The scopes around the current entry, as (depth, index into `scopes`).
        let mut open: Vec<(isize, usize)> = Vec::new();
        let mut attrs = Vec::new();
        let mut entries = unit.entries_raw(None)?;
        while !entries.is_empty() {
            let (offset, depth) = (entries.next_offset(), entries.next_depth());
            // An entry of code 0 only ends a list of children.
            let Some(abbreviation) = entries.read_abbreviation()? else { continue };
            while let Some(&(_, scope)) = open.last().filter(|scope| depth <= scope.0) {
                self.scopes[scope].end = offset.0;
                open.pop();
            }
            let tag = abbreviation.tag();
            let scope = matches!(tag, gimli::DW_TAG_namespace | gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type) && abbreviation.has_children();
            if !scope && !matches!(tag, gimli::DW_TAG_subprogram | gimli::DW_TAG_variable) {
                entries.skip_attributes(abbreviation.attributes())?;
                continue;
            }
            entries.read_attributes(abbreviation.attributes(), &mut attrs)?;
            let value = |name| attrs.iter().find(|attr| attr.name() == name).map(|attr| attr.value());
            match tag {
                gimli::DW_TAG_subprogram => {
                    let addr = match (value(gimli::DW_AT_low_pc), value(gimli::DW_AT_ranges)) {
                        (Some(low), _) => dwarf.attr_address(unit, low).ok().flatten(),
                        // A function in several pieces lists them.
                        (None, Some(ranges)) => dwarf.attr_ranges(unit, ranges).ok().flatten().and_then(|mut ranges| {
                            let starts: Vec<u64> = std::iter::from_fn(|| ranges.next().ok().flatten()).map(|range| range.begin).collect();
                            entry_of(&starts, &symbol)
                        }),
                        (None, None) => None,
                    };
                    if let Some(addr) = addr.filter(|&addr| addr != 0) {
                        self.functions.push((offset, addr));
                    }
                }
                gimli::DW_TAG_variable => {
                    // Only a variable at one fixed address: `DW_OP_addr` and nothing else.
                    if let Some(gimli::AttributeValue::Exprloc(location)) = value(gimli::DW_AT_location) {
                        let mut operations = location.operations(unit.encoding());
                        let addr = match operations.next() {
                            Ok(Some(gimli::Operation::Address { address })) => Some(address),
                            Ok(Some(gimli::Operation::AddressIndex { index })) => dwarf.address(unit, index).ok(),
                            _ => None,
                        };
                        if let (Some(addr), Ok(None)) = (addr.filter(|&addr| addr != 0), operations.next()) {
                            self.globals.push((offset, addr));
                        }
                    }
                }
                _ => {
                    let parent = open.last().map(|scope| scope.1);
                    let name = value(gimli::DW_AT_name).and_then(|name| dwarf.attr_string(unit, name).ok());
                    let mut prefix = parent.map_or_else(String::new, |parent| self.scopes[parent].prefix.clone());
                    match name {
                        Some(name) => prefix.extend([&*name.to_string_lossy(), "::"]),
                        None if tag == gimli::DW_TAG_namespace => prefix.push_str("(anonymous namespace)::"),
                        // What an unnamed struct holds is named as if it were outside it.
                        None => {}
                    }
                    open.push((depth, self.scopes.len()));
                    self.scopes.push(Scope { start: offset.0, end: usize::MAX, prefix, parent });
                }
            }
        }
        Ok(())
    }
}

impl<'a> Reader<'a> {
    fn entry(&self, die: Die) -> Option<gimli::DebuggingInformationEntry<Slice<'a>>> {
        self.units[die.0].entry(die.1).ok()
    }

    /// How the functions of the unit at `unit` are called. Go's compiler says in its name for
    /// itself that it uses registers: `Go cmd/compile go1.27.4; regabi`.
    fn calls_of(&self, unit: usize) -> Calls {
        let mut entries = self.units[unit].entries();
        let Ok(Some(root)) = entries.next_dfs() else { return Calls::AsC };
        if root.attr_value(gimli::DW_AT_language) != Some(gimli::AttributeValue::Language(gimli::DW_LANG_Go)) {
            return Calls::AsC;
        }
        let producer = root.attr_value(gimli::DW_AT_producer).and_then(|producer| self.dwarf_of(unit).attr_string(&self.units[unit], producer).ok());
        if producer.is_some_and(|producer| producer.to_string_lossy().contains("regabi")) { Calls::AsGo } else { Calls::AsOldGo }
    }

    /// The debug information the unit at `unit` is part of: the file's, or the supplementary
    /// file's.
    fn dwarf_of(&self, unit: usize) -> &gimli::Dwarf<Slice<'a>> {
        match &self.sup {
            Some(sup) if unit >= self.sup_from => sup,
            _ => &self.dwarf,
        }
    }

    /// The entry an attribute of an entry in unit `unit` refers to.
    fn reference(&self, unit: usize, value: gimli::AttributeValue<Slice<'a>>) -> Option<Die> {
        // A reference into `.debug_info` of the file the unit is in, or of the other one.
        let (offset, sup) = match value {
            gimli::AttributeValue::UnitRef(offset) => return Some((unit, offset)),
            gimli::AttributeValue::DebugInfoRef(offset) => (offset, unit >= self.sup_from),
            gimli::AttributeValue::DebugInfoRefSup(offset) => (offset, true),
            _ => return None,
        };
        let (first, starts) = if sup { (self.sup_from, &self.starts[self.sup_from..]) } else { (0, &self.starts[..self.sup_from]) };
        let unit = first + starts.partition_point(|&start| start <= offset.0).checked_sub(1)?;
        Some((unit, offset.to_unit_offset(&self.units[unit].header)?))
    }

    /// An attribute of the entry at `die`, or failing that of the entry it is an instance or
    /// the definition of, with the unit it was found in.
    fn attr(&self, mut die: Die, name: gimli::DwAt) -> Option<(usize, gimli::AttributeValue<Slice<'a>>)> {
        for _ in 0..4 {
            let entry = self.entry(die)?;
            if let Some(value) = entry.attr_value(name) {
                return Some((die.0, value));
            }
            let origin = entry.attr_value(gimli::DW_AT_abstract_origin).or_else(|| entry.attr_value(gimli::DW_AT_specification))?;
            die = self.reference(die.0, origin)?;
        }
        None
    }

    /// The entry that declares what the entry at `die` is an instance or the definition of:
    /// the one that has the name and is in the scope the name belongs to.
    fn declaration(&self, mut die: Die) -> Die {
        for _ in 0..4 {
            let Some(entry) = self.entry(die) else { break };
            let Some(origin) = entry.attr_value(gimli::DW_AT_abstract_origin).or_else(|| entry.attr_value(gimli::DW_AT_specification)) else { break };
            let Some(origin) = self.reference(die.0, origin) else { break };
            die = origin;
        }
        die
    }

    /// The name of the entry at `die` with the namespaces and classes it is declared in, or
    /// the empty string if it has no name.
    fn qualified(&self, die: Die) -> String {
        let die = self.declaration(die);
        let Some(name) = self.entry(die).and_then(|entry| entry.attr_value(gimli::DW_AT_name)).and_then(|name| self.dwarf_of(die.0).attr_string(&self.units[die.0], name).ok()) else {
            return String::new();
        };
        let scopes = &self.scopes[die.0];
        // The last scope that starts before the entry holds it, or one of the scopes around
        // that one does.
        let mut scope = scopes.partition_point(|scope| scope.start < die.1.0).checked_sub(1);
        while let Some(index) = scope.filter(|&index| scopes[index].end <= die.1.0) {
            scope = scopes[index].parent;
        }
        format!("{}{}", scope.map_or("", |index| &scopes[index].prefix), name.to_string_lossy())
    }

    /// The type the entry at `die` says it has, or `void`.
    fn type_of(&mut self, die: Die) -> TypeId {
        match self.attr(die, gimli::DW_AT_type).and_then(|(unit, value)| self.reference(unit, value)) {
            Some(target) => self.resolve(target),
            None => VOID,
        }
    }

    /// The type the entry at `die` describes.
    fn resolve(&mut self, die: Die) -> TypeId {
        if let Some(&id) = self.seen.get(&die) {
            return id;
        }
        let Some(entry) = self.entry(die) else { return VOID };
        // What an entry that is part of itself, which only a malformed file has, holds there.
        self.seen.insert(die, VOID);
        let number = |name| entry.attr(name).and_then(|attr| attr.udata_value());
        let id = match entry.tag() {
            // Go passes the two floats each in a register.
            gimli::DW_TAG_base_type if self.calls[die.0] != Calls::AsC && entry.attr_value(gimli::DW_AT_encoding) == Some(gimli::AttributeValue::Encoding(gimli::DW_ATE_complex_float)) => {
                let size = number(gimli::DW_AT_byte_size).unwrap_or(16);
                let (id, fill) = self.types.named(Named::Struct, &self.qualified(die), size);
                if fill {
                    let kind = self.types.add(Type::Base { base: Base::Float, size: size / 2 });
                    self.types.set_fields(id, ["real", "imag"].into_iter().zip([0, size / 2]).map(|(name, offset)| Field { name: name.into(), offset, kind, bits: None }).collect());
                }
                id
            }
            gimli::DW_TAG_base_type => {
                let base = match entry.attr_value(gimli::DW_AT_encoding) {
                    Some(gimli::AttributeValue::Encoding(gimli::DW_ATE_float)) => Base::Float,
                    Some(gimli::AttributeValue::Encoding(gimli::DW_ATE_boolean)) => Base::Bool,
                    Some(gimli::AttributeValue::Encoding(gimli::DW_ATE_signed_char | gimli::DW_ATE_UTF | gimli::DW_ATE_ASCII)) => Base::Char,
                    Some(gimli::AttributeValue::Encoding(gimli::DW_ATE_signed)) => Base::Int,
                    // Two floats side by side, which neither a float nor an integer of the
                    // size is.
                    Some(gimli::AttributeValue::Encoding(gimli::DW_ATE_complex_float)) => Base::Unknown,
                    _ => Base::Uint,
                };
                // A number of no size, as Rust's `()` is, holds nothing.
                match number(gimli::DW_AT_byte_size) {
                    Some(size) if size > 0 => self.types.add(Type::Base { base, size }),
                    _ => VOID,
                }
            }
            gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
                // Entered before its target is read, which may be a function type that takes
                // this very pointer.
                let id = self.types.add(Type::Pointer(VOID));
                self.seen.insert(die, id);
                let target = self.type_of(die);
                self.types.types[id as usize] = Type::Pointer(target);
                id
            }
            // A pointer to a member is an offset, and to a member function two words.
            gimli::DW_TAG_ptr_to_member_type => {
                let word = self.types.add(Type::Base { base: Base::Uint, size: self.types.pointer });
                match number(gimli::DW_AT_byte_size) {
                    Some(size) if size > self.types.pointer => self.types.add(Type::Array { element: word, count: size / self.types.pointer }),
                    _ => word,
                }
            }
            gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type | gimli::DW_TAG_packed_type | gimli::DW_TAG_immutable_type => self.type_of(die),
            gimli::DW_TAG_typedef => self.typedef(die),
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type => {
                let name = self.qualified(die);
                self.named(die, &entry, &name)
            }
            gimli::DW_TAG_array_type => {
                let mut kind = self.type_of(die);
                // One `DW_TAG_subrange_type` per dimension, the outermost first.
                for count in self.children(die, |_, child| (child.tag() == gimli::DW_TAG_subrange_type).then(|| {
                    let number = |name| child.attr(name).and_then(|attr| attr.udata_value());
                    number(gimli::DW_AT_count).or_else(|| number(gimli::DW_AT_upper_bound).map(|bound| bound.wrapping_add(1))).unwrap_or(0)
                })).into_iter().rev() {
                    kind = self.types.add(Type::Array { element: kind, count });
                }
                kind
            }
            // A function value of Go points to a closure, whose first word points to the code.
            gimli::DW_TAG_subroutine_type if self.calls[die.0] != Calls::AsC => {
                let id = self.types.add(Type::Pointer(VOID));
                self.seen.insert(die, id);
                let prototype = self.prototype(die);
                let function = self.types.add(Type::Function(prototype));
                let code = self.types.add(Type::Pointer(function));
                self.types.types[id as usize] = Type::Pointer(code);
                id
            }
            gimli::DW_TAG_subroutine_type => {
                let prototype = self.prototype(die);
                self.types.add(Type::Function(prototype))
            }
            _ => VOID,
        };
        self.seen.insert(die, id);
        id
    }

    /// What `f` makes of each child of the entry at `die`, given the child's entry too.
    fn children<T>(&self, die: Die, mut f: impl FnMut(Die, &gimli::DebuggingInformationEntry<Slice<'a>>) -> Option<T>) -> Vec<T> {
        let mut found = Vec::new();
        let Ok(mut tree) = self.units[die.0].entries_tree(Some(die.1)) else { return found };
        let Ok(root) = tree.root() else { return found };
        let mut children = root.children();
        while let Ok(Some(child)) = children.next() {
            found.extend(f((die.0, child.entry().offset()), child.entry()));
        }
        found
    }

    /// The struct, union or enum at `die` under `name`, which is empty if it has none.
    fn named(&mut self, die: Die, entry: &gimli::DebuggingInformationEntry<Slice<'a>>, name: &str) -> TypeId {
        let size = entry.attr(gimli::DW_AT_byte_size).and_then(|attr| attr.udata_value()).unwrap_or(0);
        if entry.tag() == gimli::DW_TAG_enumeration_type {
            let (id, fill) = self.types.named(Named::Enum, name, size);
            if fill {
                let values = self.children(die, |_, child| {
                    let value = child.attr(gimli::DW_AT_const_value)?;
                    let name = self.dwarf_of(die.0).attr_string(&self.units[die.0], child.attr_value(gimli::DW_AT_name)?).ok()?;
                    Some((name.to_string_lossy().into_owned(), value.sdata_value().or_else(|| value.udata_value().map(|value| value as i64))?))
                });
                self.types.set_values(id, values);
            }
            return id;
        }
        let kind = if entry.tag() == gimli::DW_TAG_union_type { Named::Union } else { Named::Struct };
        let (id, fill) = self.types.named(kind, name, size);
        self.seen.insert(die, id);
        if entry.attr_value(gimli::DW_AT_calling_convention) == Some(gimli::AttributeValue::CallingConvention(gimli::DW_CC_pass_by_reference)) {
            self.by_reference.insert(id);
        }
        if fill && size > 0 {
            self.pending.push((id, die));
        }
        id
    }

    /// The typedef at `die`. One that only gives a struct, union or enum its name, as in
    /// `typedef struct { .. } name;` or `typedef struct name name;`, is that type itself.
    fn typedef(&mut self, die: Die) -> TypeId {
        let name = self.qualified(die);
        let mut target = self.attr(die, gimli::DW_AT_type).and_then(|(unit, value)| self.reference(unit, value));
        if let Some(target) = target.take_if(|target| !self.seen.contains_key(target))
            && let Some(entry) = self.entry(target)
            && matches!(entry.tag(), gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type)
        {
            let own = self.qualified(target);
            if own.is_empty() || own == name {
                let id = self.named(target, &entry, &name);
                self.seen.insert(target, id);
                return id;
            }
        }
        // The engine has a type of its own by some names, as a kernel's typedef of `_Bool` is
        // called `bool`: such a typedef is what it stands for.
        // Go names a parameter's type in each generic function `.param0` and so on, for another type.
        if self.types.is_taken(&name) || name.starts_with(".param") {
            return self.type_of(die);
        }
        let (id, fill) = self.types.named(Named::Typedef, &name, 0);
        self.seen.insert(die, id);
        if fill {
            self.filling.push(id);
            let target = self.type_of(die);
            self.filling.pop();
            match target {
                // A name for `void` is no type the engine can hold.
                VOID => self.types.types[id as usize] = Type::Alias(VOID),
                target => self.types.set_target(id, target),
            }
        } else if self.filling.contains(&id) {
            // What a typedef of the same name is made of, as Go describes an interface: `error` is
            // a typedef of a typedef `error` of `runtime.iface`. The name is the outer one's, which
            // would else stand for itself.
            return self.type_of(die);
        }
        id
    }

    /// Reads the members of every struct and union met so far, and of the ones those hold.
    fn pending_members(&mut self) {
        while let Some((id, die)) = self.pending.pop() {
            self.members(id, die);
        }
    }

    /// Reads the members and base classes of the struct or union at `die` into the type `id`.
    fn members(&mut self, id: TypeId, die: Die) {
        let mut members: Vec<(Die, gimli::DebuggingInformationEntry<Slice<'a>>)> =
            self.children(die, |child, entry| matches!(entry.tag(), gimli::DW_TAG_member | gimli::DW_TAG_inheritance | gimli::DW_TAG_subprogram).then(|| (child, entry.clone())));
        // A Rust enum keeps its tag and the members of each variant in a variant part, at
        // offsets from the start of the enum. The variants overlap as a union's members do.
        if self.variants {
            for part in self.children(die, |child, entry| (entry.tag() == gimli::DW_TAG_variant_part).then_some(child)) {
                members.extend(self.children(part, |child, entry| (entry.tag() == gimli::DW_TAG_member).then(|| (child, entry.clone()))));
                for variant in self.children(part, |child, entry| (entry.tag() == gimli::DW_TAG_variant).then_some(child)) {
                    members.extend(self.children(variant, |child, entry| (entry.tag() == gimli::DW_TAG_member).then(|| (child, entry.clone()))));
                }
            }
        }
        let mut fields = Vec::new();
        for (member, entry) in members {
            if entry.tag() == gimli::DW_TAG_subprogram {
                // A destructor: copying or dropping a value of this class runs code.
                let name = entry.attr_value(gimli::DW_AT_name).and_then(|name| self.dwarf_of(die.0).attr_string(&self.units[die.0], name).ok());
                if name.is_some_and(|name| name.slice().starts_with(b"~")) {
                    self.by_reference.insert(id);
                }
                continue;
            }
            // A static member is a global, not a part of the struct.
            if entry.has_attr(gimli::DW_AT_external) || entry.has_attr(gimli::DW_AT_declaration) {
                continue;
            }
            let number = |name| entry.attr(name).and_then(|attr| attr.udata_value());
            let offset = match entry.attr_value(gimli::DW_AT_data_member_location) {
                None => 0,
                // Older producers write the offset as an expression that adds it.
                Some(gimli::AttributeValue::Exprloc(location)) => match location.operations(self.units[die.0].encoding()).next() {
                    Ok(Some(gimli::Operation::PlusConstant { value })) => value,
                    Ok(Some(gimli::Operation::UnsignedConstant { value })) => value,
                    // Where a virtual base lies is only known at run time.
                    _ => {
                        self.virtual_bases.insert(id);
                        continue;
                    }
                },
                Some(_) => number(gimli::DW_AT_data_member_location).unwrap_or(0),
            };
            let kind = self.type_of(member);
            let name = entry.attr_value(gimli::DW_AT_name).and_then(|name| self.dwarf_of(die.0).attr_string(&self.units[die.0], name).ok()).map(|name| name.to_string_lossy().into_owned());
            let name = match (name, entry.tag()) {
                (Some(name), gimli::DW_TAG_inheritance) | (Some(name), _) if entry.tag() != gimli::DW_TAG_inheritance => name,
                (_, gimli::DW_TAG_inheritance) => match self.types.get(kind) {
                    Type::Composite { name, .. } => crate::types::base_field(name),
                    _ => continue,
                },
                // An unnamed struct or union inside this one.
                _ => crate::btf::unnamed_member(offset),
            };
            let (offset, bits) = match number(gimli::DW_AT_bit_size) {
                None => (offset, None),
                Some(width) => {
                    // The position of the lowest bit, counted from the start of the struct.
                    let first = match (number(gimli::DW_AT_data_bit_offset), number(gimli::DW_AT_bit_offset)) {
                        (Some(first), _) => first,
                        // The old way counts down from the top of the storage unit.
                        (None, Some(from_top)) => (8 * (offset + number(gimli::DW_AT_byte_size).unwrap_or_else(|| self.types.size(kind)))).saturating_sub(from_top + width),
                        (None, None) => 8 * offset,
                    };
                    (first / 8, Some(((first % 8) as u32, width as u32)))
                }
            };
            fields.push(Field { name, offset, kind, bits });
        }
        self.types.set_fields(id, fields);
    }

    /// The prototype the function or function type at `die` declares, as the source has it.
    /// [`Reader::as_passed`] turns it into what the machine code sees.
    fn prototype(&mut self, die: Die) -> Prototype {
        if self.calls[die.0] != Calls::AsC {
            return self.go_prototype(die);
        }
        let returns = self.type_of(die);
        let children: Vec<(Die, gimli::DwTag)> = self.children(die, |child, entry| Some((child, entry.tag())));
        let mut prototype = Prototype { returns, params: Vec::new(), variadic: false, convention: None };
        for (child, tag) in children {
            match tag {
                gimli::DW_TAG_formal_parameter => {
                    let name = self.attr(child, gimli::DW_AT_name).and_then(|(unit, name)| self.dwarf_of(unit).attr_string(&self.units[unit], name).ok());
                    let kind = self.type_of(child);
                    prototype.params.push((name.map_or_else(String::new, |name| name.to_string_lossy().into_owned()), kind));
                }
                gimli::DW_TAG_unspecified_parameters => prototype.variadic = true,
                _ => {}
            }
        }
        prototype
    }

    /// The same for a function or function type of Go, which lists its results among its
    /// parameters and marks them. Several results are a struct of them, `(int, error)`. A copy that is
    /// not inlined lists them all, where the entry it is a copy of leaves out results without a name.
    fn go_prototype(&mut self, die: Die) -> Prototype {
        let (mut params, mut results) = (Vec::new(), Vec::new());
        for child in self.children(die, |child, entry| (entry.tag() == gimli::DW_TAG_formal_parameter).then_some(child)) {
            let kind = self.type_of(child);
            if self.attr(child, gimli::DW_AT_variable_parameter).is_some_and(|(_, value)| value == gimli::AttributeValue::Flag(true)) {
                let target = |die: &Die| self.attr(*die, gimli::DW_AT_type).and_then(|(unit, value)| self.reference(unit, value));
                let mut names = std::iter::successors(target(&child), target).take(8).map(|kind| self.qualified(kind));
                results.push((names.find(|name| !name.starts_with(".param")).unwrap_or_default(), kind));
            } else {
                params.push((self.qualified(child), kind));
            }
        }
        let returns = match &results[..] {
            [] => VOID,
            [(_, kind)] => *kind,
            _ => {
                let (names, kinds): (Vec<String>, Vec<TypeId>) = results.into_iter().unzip();
                let (id, fill) = self.types.named(Named::Struct, &format!("({})", names.join(", ")), 0);
                if fill {
                    self.results.push((id, kinds));
                }
                id
            }
        };
        Prototype { returns, params, variadic: false, convention: Some("golang") }
    }

    /// Rewrites every prototype from what the source says to what the machine code does, once
    /// all structs have their members. C++ hands a class with a destructor around by pointer
    /// even where the source passes or returns it by value, and on x86-64 a class with no data
    /// in it is not passed at all.
    fn as_passed(&mut self, machine: Machine) {
        // The struct or union a value of type `id` is, if it is one.
        let class = |types: &Types, id: TypeId| Some(types.untypedef(id)).filter(|&id| matches!(types.get(id), Type::Composite { .. }));
        // A class that holds one passed by pointer is passed by pointer too.
        let held_by_value = |types: &Types, id: TypeId| class(types, types.innermost(id));
        loop {
            let before = self.by_reference.len();
            for id in 0..self.types.types.len() as TypeId {
                if let Type::Composite { fields, .. } = &self.types.types[id as usize]
                    && fields.iter().any(|field| held_by_value(&self.types, field.kind).is_some_and(|held| self.by_reference.contains(&held)))
                {
                    self.by_reference.insert(id);
                }
            }
            if self.by_reference.len() == before {
                break;
            }
        }
        for id in 0..self.types.types.len() {
            let Type::Function(prototype) = &self.types.types[id] else { continue };
            let mut prototype = prototype.clone();
            let mut params = Vec::with_capacity(prototype.params.len() + 1);
            if machine != Machine::Aarch64 && class(&self.types, prototype.returns).is_some_and(|class| self.by_reference.contains(&class)) {
                // The caller passes where the result goes, before everything else, and gets
                // that pointer back. AArch64 passes it in a register of its own instead.
                prototype.returns = self.types.add(Type::Pointer(prototype.returns));
                params.push((String::from("result"), prototype.returns));
            }
            for (name, kind) in prototype.params {
                match class(&self.types, kind) {
                    Some(class) if self.by_reference.contains(&class) => params.push((name, self.types.add(Type::Pointer(kind)))),
                    Some(class) if machine == Machine::X86_64 && self.types.size(class) <= 1 && self.types.holds(class, &mut HashMap::new()) == Holds::Nothing => {}
                    _ => params.push((name, kind)),
                }
            }
            prototype.params = params;
            self.types.types[id] = Type::Function(prototype);
        }
    }

    fn function(&mut self, die: Die, addr: u64) {
        // The compiler says so itself when a function does not take what its source declares,
        // as a copy specialised for its callers does not.
        if self.attr(die, gimli::DW_AT_calling_convention).is_some_and(|(_, value)| value == gimli::AttributeValue::CallingConvention(gimli::DW_CC_nocall)) {
            return;
        }
        let name = self.qualified(die);
        let mut prototype = self.prototype(die);
        // Of a function in assembly Go's linker says where it is and not what it takes.
        if self.calls[die.0] != Calls::AsC && self.is_assembly(die) {
            match name.strip_prefix("runtime.gcWriteBarrier") {
                Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8") => {
                    let pointer = self.types.add(Type::Pointer(VOID));
                    prototype.returns = self.types.add(Type::Pointer(pointer));
                    prototype.convention = Some("golang_write_barrier");
                }
                // Before Go 1.21 they took a value and stored it, in registers of their own.
                Some(_) => return,
                None if name.starts_with("runtime.morestack") => {}
                // C calls these.
                None if name.starts_with("_cgo_") || name == "crosscall2" => return,
                None => {
                    self.types.conventions.insert(addr, "golang");
                    return;
                }
            }
        }
        let prototype = self.types.add(Type::Function(prototype));
        self.types.functions.push(crate::types::Function { addr, name, prototype });
    }

    /// Whether the function at `die` is written in Go's assembly.
    fn is_assembly(&self, die: Die) -> bool {
        let unit = &self.units[die.0];
        let file = || {
            let gimli::AttributeValue::FileIndex(index) = self.entry(die)?.attr_value(gimli::DW_AT_decl_file)? else { return None };
            let path = unit.line_program.as_ref()?.header().file(index)?.path_name();
            self.dwarf_of(die.0).attr_string(unit, path).ok()
        };
        file().is_some_and(|path| path.slice().ends_with(b".s"))
    }

    /// The parameters of the function at `addr`, whose definition is at `die`, with where each
    /// is when the function is entered: the location that covers its first instruction, or
    /// failing that the register a later location says the value came in.
    fn parameters(&mut self, die: Die, addr: u64) -> Defined {
        let encoding = self.units[die.0].encoding();
        let frame_base = self.entry(die).and_then(|entry| entry.attr_value(gimli::DW_AT_frame_base));
        let cfa = matches!(frame_base, Some(gimli::AttributeValue::Exprloc(base)) if matches!(base.operations(encoding).next(), Ok(Some(gimli::Operation::CallFrameCFA))));
        // One operation and nothing more.
        let alone = |expression: gimli::Expression<Slice<'a>>| {
            let mut operations = expression.operations(encoding);
            match (operations.next(), operations.next()) {
                (Ok(Some(operation)), Ok(None)) => Some(operation),
                _ => None,
            }
        };
        let at_entry = |expression: gimli::Expression<Slice<'a>>| match alone(expression)? {
            gimli::Operation::Register { register } => Some(Entry::Register(register.0)),
            gimli::Operation::FrameOffset { offset } if cfa => Some(Entry::Frame(offset)),
            gimli::Operation::RegisterOffset { register, offset: 0, .. } => Some(Entry::Address(register.0)),
            _ => None,
        };
        // `DW_OP_entry_value(DW_OP_regN) DW_OP_stack_value`: what the register held on entry.
        let came_in = |expression: gimli::Expression<Slice<'a>>| {
            let mut operations = expression.operations(encoding);
            match (operations.next(), operations.next()) {
                (Ok(Some(gimli::Operation::EntryValue { expression })), Ok(Some(gimli::Operation::StackValue))) => match alone(gimli::Expression(expression))? {
                    gimli::Operation::Register { register } => Some(Entry::Register(register.0)),
                    _ => None,
                },
                _ => None,
            }
        };
        let parameter = |child: Die, entry: &gimli::DebuggingInformationEntry<Slice<'a>>| (entry.tag() == gimli::DW_TAG_formal_parameter).then_some(child);
        let mut children: Vec<(Die, Option<gimli::AttributeValue<Slice<'a>>>)> = self.children(die, |child, entry| parameter(child, entry).map(|child| (child, entry.attr_value(gimli::DW_AT_location))));
        // An out-of-line copy of an inlined function may leave out a parameter it does not
        // track, which only the inlined function lists. It is there, with no location.
        if let Some(origin) = self.entry(die).and_then(|entry| entry.attr_value(gimli::DW_AT_abstract_origin)).and_then(|origin| self.reference(die.0, origin)) {
            let instances: Vec<Option<Die>> = children.iter().map(|(child, _)| self.entry(*child).and_then(|entry| entry.attr_value(gimli::DW_AT_abstract_origin)).and_then(|origin| self.reference(child.0, origin))).collect();
            let declared = self.children(origin, parameter);
            if instances.iter().all(Option::is_some) && !declared.is_empty() {
                let mut ordered = Vec::with_capacity(declared.len());
                for declared in declared {
                    match instances.iter().position(|instance| *instance == Some(declared)) {
                        Some(at) => ordered.push(children[at]),
                        None => ordered.push((declared, None)),
                    }
                }
                children = ordered;
            }
        }
        let mut parameters = Vec::with_capacity(children.len());
        for (child, location) in children {
            let entry = match location {
                None => None,
                Some(gimli::AttributeValue::Exprloc(expression)) => at_entry(expression),
                Some(list) => {
                    let mut list = self.dwarf.attr_locations(&self.units[die.0], list).ok().flatten();
                    let (mut first, mut later) = (None, None);
                    while let Some(Ok(Some(item))) = list.as_mut().map(|list| list.next()) {
                        if (item.range.begin..item.range.end).contains(&addr) {
                            first = at_entry(item.data);
                            break;
                        }
                        later = later.or_else(|| came_in(item.data));
                    }
                    first.or(later)
                }
            };
            let name = self.attr(child, gimli::DW_AT_name).and_then(|(unit, name)| self.dwarf_of(unit).attr_string(&self.units[unit], name).ok());
            let kind = self.type_of(child);
            parameters.push(Parameter { name: name.map_or_else(String::new, |name| name.to_string_lossy().into_owned()), kind, entry });
        }
        Defined { returns: self.type_of(die), params: parameters }
    }

    fn global(&mut self, die: Die, addr: u64) {
        let name = self.qualified(die);
        let kind = self.type_of(die);
        if !name.is_empty() {
            self.types.globals.push(Global { addr, name, kind });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_is_the_piece_whose_symbol_is_no_cold_parts() {
        let entry = |symbols: &[(u64, &'static str)]| entry_of(&[0x10, 0x20], |at| symbols.iter().find(|symbol| symbol.0 == at).map(|symbol| symbol.1));
        assert_eq!(entry(&[(0x10, "f.cold"), (0x20, "f")]), Some(0x20));
        assert_eq!(entry(&[(0x10, "f"), (0x20, "f.cold.1")]), Some(0x10));
        // Thumb code, whose symbols have the low bit set.
        assert_eq!(entry(&[(0x11, "f.cold"), (0x21, "f")]), Some(0x20));
        assert_eq!(entry(&[]), Some(0x10));
    }
}
