//! Scores the struct members the C of a corpus run names against DWARF.
//!
//! The truth is what the variables in registers point to. At a load or store of
//! `[xn, #k]`, each variable whose location there is `xn + c` and whose type is a pointer to a
//! struct `S` says that the bytes are at `S + k - c`: a candidate. Several can hold at once, as for a
//! `list_head *` and the container the compiler keeps in the same register. The C is held to
//! any of them, by the struct and the offset and never by a member's name, so a union's members
//! are one to it.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use object::Object;
use recore::image::Machine;
use recore::structs::auto_function;
use recore_decomp::dwarf::{self, Held, Holding};
use recore_decomp::isolate::{FunctionRecord, Status};
use recore_decomp::members::{Access, Within};
use recore_decomp::types::{Type, TypeId, Types};

use crate::params::{LOSSES_ONLY, reports};
use crate::report::{BinaryReport, alike};

/// Bytes an instruction loads or stores at a fixed distance from a register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reach {
    base: u16,
    offset: i64,
    store: bool,
}

/// What the AArch64 instruction `word` loads and stores at an immediate offset from a register
/// other than `sp`, a pair as two. A form that writes the base back reaches where it really
/// does: before the step for a post-indexed one, after it for a pre-indexed one. Atomic and
/// exclusive forms, which take no offset, are not among them.
fn reaches(word: u32) -> impl Iterator<Item = Reach> {
    let bits = |low: u32, count: u32| (word >> low) & ((1 << count) - 1);
    let signed = |low: u32, count: u32| i64::from((bits(low, count) << (32 - count)) as i32 >> (32 - count));
    let (base, vector) = (bits(5, 5) as u16, bits(26, 1) == 1);
    let (size, opc) = (bits(30, 2), bits(22, 2));
    let single = |offset| {
        // `prfm`, and vector forms of no size.
        let none = if vector { opc >= 2 && size != 0 } else { (size == 3 && opc >= 2) || (size == 2 && opc == 3) };
        let store = if vector { opc & 1 == 0 } else { opc == 0 };
        (!none).then_some([Some(Reach { base, offset, store }), None])
    };
    let scale = if vector && opc >= 2 { 4 } else { size };
    let found = if word & 0x3b00_0000 == 0x3900_0000 {
        single(i64::from(bits(10, 12)) << scale)
    } else if word & 0x3b20_0000 == 0x3800_0000 {
        single(if bits(10, 2) == 1 { 0 } else { signed(12, 9) })
    } else if word & 0x3a00_0000 == 0x2800_0000 && size != 3 && (vector || size != 1 || bits(22, 1) == 1) {
        let bytes = if vector { 4 << size } else if size == 2 { 8 } else { 4 };
        let offset = if bits(23, 2) == 1 { 0 } else { signed(15, 7) * bytes };
        let store = bits(22, 1) == 0;
        Some([Some(Reach { base, offset, store }), Some(Reach { base, offset: offset + bytes, store })])
    } else {
        None
    };
    found.filter(|_| base != 31).into_iter().flatten().flatten()
}

/// What the C makes of an access whose place the debug information knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Class {
    /// It names a member, and the member is there.
    Right,
    /// It has the struct and the offset right, and no name for the member but `field_0xNN`.
    Nameless,
    /// It names a member of a struct that is not there.
    Wrong,
    /// It names no struct: a cast and an offset, a pointer without a type, or a struct recovery
    /// made up, which says that there is one and not which.
    Arithmetic,
    /// The function has no load or store left for the instruction, or was not decompiled.
    Unseen,
}

const CLASSES: [(Class, &str); 5] = [
    (Class::Right, "right"),
    (Class::Nameless, "right place without a name"),
    (Class::Wrong, "wrong"),
    (Class::Arithmetic, "arithmetic"),
    (Class::Unseen, "not seen"),
];

/// What `--list` prints.
pub struct List {
    pub count: usize,
    pub class: Class,
    pub skip: usize,
}

/// A struct or union that holds the bytes of an access, and where in it they are.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Level<'a> {
    name: &'a str,
    offset: i64,
    /// Whether an index can step to this struct: a pointer points to it, or it is in an array.
    element: bool,
}

/// Where in the struct `within` the bytes the C names can begin and end.
fn covers(access: &Access, within: &Within) -> std::ops::Range<i64> {
    within.offset..within.offset + within.width.max(i64::from(access.size)).max(1)
}

/// The structs the debug information describes, by the names the source gives them.
struct Source<'a> {
    types: &'a Types,
    names: &'a HashSet<String>,
    /// The structs and unions of each name: two units can each have their own.
    named: HashMap<&'a str, Vec<TypeId>>,
}

impl<'a> Source<'a> {
    fn new(types: &'a Types, names: &'a HashSet<String>) -> Source<'a> {
        let mut source = Source { types, names, named: HashMap::new() };
        for (id, kind) in types.types.iter().enumerate() {
            if let Type::Composite { name, size: 1.., .. } = kind
                && let Some(name) = source.plain(name)
            {
                source.named.entry(name).or_default().push(id as TypeId);
            }
        }
        source
    }

    /// The source's name for the struct a table of types or the C calls `name`, without the
    /// number that tells it from another of its name. `None` for one the source does not name.
    /// Rust's bindings to C repeat a C struct in a module of their own.
    fn plain<'n>(&self, name: &'n str) -> Option<&'n str> {
        if name.starts_with("anon_struct_") || name.starts_with("anon_union_") || auto_function(name).is_some() {
            return None;
        }
        let numbered = name.rsplit_once('_').filter(|(plain, number)| !self.names.contains(name) && self.names.contains(*plain) && number.bytes().all(|byte| byte.is_ascii_digit()));
        let name = numbered.map_or(name, |(plain, _)| plain);
        Some(name.strip_prefix("bindings::bindings_raw::").unwrap_or(name))
    }

    /// The named structs and unions that hold the byte `offset` of a value of type `id`, the
    /// outermost first, through every member of a union.
    fn levels(&self, id: TypeId, offset: u64) -> Vec<Level<'a>> {
        let mut found = Vec::new();
        self.descend(id, offset, true, &mut found);
        found
    }

    fn descend(&self, id: TypeId, offset: u64, element: bool, found: &mut Vec<Level<'a>>) {
        let id = self.types.untypedef(id);
        if offset >= self.types.size(id) {
            return;
        }
        match self.types.get(id) {
            Type::Composite { name, fields, .. } => {
                if let Some(name) = self.plain(name) {
                    let level = Level { name, offset: offset as i64, element };
                    if !found.contains(&level) {
                        found.push(level);
                    }
                }
                for field in fields.iter().filter(|field| field.offset <= offset) {
                    self.descend(field.kind, offset - field.offset, false, found);
                }
            }
            Type::Array { element, .. } if self.types.size(*element) > 0 => self.descend(*element, offset % self.types.size(*element), true, found),
            _ => {}
        }
    }

    /// Whether the outermost struct the C names holds the place in one of `candidates`.
    fn inside(&self, access: &Access, candidates: &[&[Level]]) -> bool {
        let Some((outer, place)) = access.structs.iter().find_map(|within| Some((self.plain(&within.name)?, within))) else { return false };
        let stepped = access.stepped && std::ptr::eq(place, &access.structs[0]);
        candidates.iter().any(|levels| levels.iter().any(|level| level.name == outer && covers(access, place).contains(&level.offset) && (level.element || !stepped)))
    }

    /// What `access` says of a place that is in the levels of each of `candidates`.
    ///
    /// The outermost struct the C names has to hold the place in some candidate, or a
    /// candidate's own struct has to lie where the C says inside one it names: either can know
    /// of a container the other does not. Where the C goes through one container and the debug
    /// information says another, that both hold a `list_head` there makes the C no less wrong.
    /// An index that steps to a struct from a pointer claims an element, so there has to be a
    /// struct of that kind that a pointer points to or an array holds, and not one that is a
    /// member of something else.
    fn judge(&self, access: &Access, candidates: &[&[Level]]) -> Class {
        let named: Vec<(&str, &Within)> = access.structs.iter().filter_map(|within| Some((self.plain(&within.name)?, within))).collect();
        if named.is_empty() {
            return Class::Arithmetic;
        }
        let around = |levels: &[Level]| {
            named.iter().any(|(name, within)| {
                (*name == levels[0].name && covers(access, within).contains(&levels[0].offset))
                    || self.named.get(name).into_iter().flatten().any(|&id| covers(access, within).filter_map(|offset| u64::try_from(offset).ok()).any(|offset| self.levels(id, offset).iter().any(|level| level.name == levels[0].name && level.offset == levels[0].offset)))
            })
        };
        match self.inside(access, candidates) || candidates.iter().any(|levels| around(levels)) {
            true if access.member.starts_with("field_0x") => Class::Nameless,
            true => Class::Right,
            false => Class::Wrong,
        }
    }
}

/// The member of `id` that holds its byte `offset`, as C spells it, the first one of a union.
fn path(types: &Types, id: TypeId, offset: u64) -> String {
    let id = types.untypedef(id);
    match types.get(id) {
        Type::Composite { fields, .. } => {
            let field = fields.iter().find(|field| (field.offset..field.offset + types.size(field.kind)).contains(&offset));
            field.map_or_else(|| "?".into(), |field| format!(".{}{}", field.name, path(types, field.kind, offset - field.offset)))
        }
        Type::Array { element, .. } if types.size(*element) > 0 => format!("[{}]{}", offset / types.size(*element), path(types, *element, offset % types.size(*element))),
        _ => String::new(),
    }
}

/// A struct that a variable in the base register points to, by its index in [`Truth::places`].
type Place = usize;

/// One load or store of the program's code.
struct Known {
    at: u64,
    /// Where the piece of the function that holds it starts.
    function: u64,
    reach: Reach,
    /// Which of the instruction's `parts` it is: a pair has two.
    part: usize,
    parts: usize,
    /// Where the debug information says it reaches. Empty where no variable in the register
    /// points to a struct that has the offset.
    candidates: Vec<Place>,
}

/// Every load and store at an immediate offset from a register, and where it reaches.
struct Truth<'a> {
    accesses: Vec<Known>,
    /// Each struct and offset some access reaches, with the levels it is in.
    places: Vec<(TypeId, u64, Vec<Level<'a>>)>,
}

fn truth<'a>(holding: &'a Holding, source: &Source<'a>) -> Truth<'a> {
    let mut truth = Truth { accesses: Vec::new(), places: Vec::new() };
    let mut known: HashMap<(TypeId, u64), Place> = HashMap::new();
    let (mut held, mut active): (_, Vec<&Held>) = (holding.held.iter().peekable(), Vec::new());
    let mut done = 0;
    for code in &holding.functions {
        let Some((base, bytes)) = holding.code.iter().find(|(addr, bytes)| (*addr..addr + bytes.len() as u64).contains(&code.start)) else { continue };
        let start = code.start.max(done);
        let words = bytes.get((start - base) as usize..).unwrap_or_default().as_chunks::<4>().0;
        for (at, &word) in (start..code.end).step_by(4).zip(words) {
            while let Some(next) = held.next_if(|held| held.code.start <= at) {
                active.push(next);
            }
            active.retain(|held| held.code.end > at);
            let reached: Vec<Reach> = reaches(u32::from_le_bytes(word)).collect();
            for (part, &reach) in reached.iter().enumerate() {
                let mut candidates = Vec::new();
                for held in active.iter().filter(|held| held.register == reach.base) {
                    let Some(offset) = u64::try_from(reach.offset - held.offset).ok().filter(|&offset| offset < holding.types.size(held.to)) else { continue };
                    let place = *known.entry((held.to, offset)).or_insert_with(|| {
                        truth.places.push((held.to, offset, source.levels(held.to, offset)));
                        truth.places.len() - 1
                    });
                    // A pointer to a struct without a name says nothing the C could repeat.
                    if !truth.places[place].2.is_empty() && !candidates.contains(&place) {
                        candidates.push(place);
                    }
                }
                truth.accesses.push(Known { at, function: code.start, reach, part, parts: reached.len(), candidates });
            }
        }
        done = done.max(code.end);
    }
    truth
}

/// The accesses of a run by the instruction they come from. Code several functions show, as one
/// that jumps into another does, counts as the nearest function at or before it shows it, whose
/// own it most likely is.
fn by_instruction(report: &BinaryReport) -> HashMap<u64, Vec<&Access>> {
    let mut found: HashMap<u64, (u64, Vec<&Access>)> = HashMap::new();
    for function in &report.functions {
        for access in &function.members {
            let (owner, accesses) = found.entry(access.at).or_insert((function.addr, Vec::new()));
            // The functions are in order, so this one is nearer.
            if *owner < function.addr && function.addr <= access.at {
                *owner = function.addr;
                accesses.clear();
            }
            if *owner == function.addr {
                accesses.push(access);
            }
        }
    }
    found.into_iter().map(|(at, (_, accesses))| (at, accesses)).collect()
}

/// Those of `accesses`, all of one instruction, that are `known`. The two of a pair are in
/// order, and where only one is left it says which it is.
fn matching<'a>(known: &Known, accesses: &[&'a Access]) -> Vec<&'a Access> {
    let mut same: Vec<&Access> = accesses.iter().copied().filter(|access| access.store == known.reach.store).collect();
    if known.parts > 1 {
        if same.len() == known.parts {
            return vec![same[known.part]];
        }
        same.retain(|access| access.part == Some(known.part));
    }
    same
}

/// The class of `known` in a run, and the access it goes by. An instruction can leave several
/// where the decompiler copies code or splits a value: the best one counts, since the pieces of
/// a split value lie past the offset.
fn classify<'a>(known: &Known, truth: &Truth, accesses: &HashMap<u64, Vec<&'a Access>>, source: &Source) -> (Class, Option<&'a Access>) {
    let candidates: Vec<&[Level]> = known.candidates.iter().map(|&place| truth.places[place].2.as_slice()).collect();
    let found = matching(known, accesses.get(&known.at).map_or(&[], Vec::as_slice));
    let judged = found.into_iter().map(|access| (source.judge(access, &candidates), Some(access)));
    judged.min_by_key(|(class, _)| *class as usize).unwrap_or((Class::Unseen, None))
}

/// What a run made of the function that holds `known`, `None` where the run has no such function.
fn record<'a>(report: &'a BinaryReport, known: &Known) -> Option<&'a FunctionRecord> {
    let index = report.functions.partition_point(|function| function.addr <= known.at).checked_sub(1)?;
    Some(&report.functions[index]).filter(|function| function.addr >= known.function)
}

/// Counts over the binaries of a run.
#[derive(Default)]
struct Tally {
    /// Loads and stores at an immediate offset from a register other than `sp`, and of them
    /// those with a candidate.
    accesses: usize,
    known: usize,
    /// By class, of those with a candidate.
    classes: [usize; 5],
    /// Of the right ones, those whose outermost struct is in no candidate: the C goes through a
    /// container of the candidate that nothing confirms.
    unconfirmed: usize,
    /// Of the wrong ones, those an index steps to, and those that name another container of a
    /// struct the candidate has there too.
    stepped: usize,
    shared: usize,
    /// Of those not seen, the ones in functions the run has no result for.
    failed: usize,
    /// Of those without a candidate, the ones where the C names a struct, and where it has a
    /// load or store and names none.
    unknown_named: usize,
    /// Of `unknown_named`, those an index steps to.
    unknown_stepped: usize,
    unknown_arithmetic: usize,
}

/// A binary's debug information and how a run's accesses compare.
struct Scored {
    report: BinaryReport,
    holding: Holding,
}

impl Scored {
    fn truth(&self) -> (Source<'_>, Truth<'_>) {
        let source = Source::new(&self.holding.types, &self.holding.names);
        let truth = truth(&self.holding, &source);
        (source, truth)
    }
}

fn read(report: &Path) -> Result<BinaryReport> {
    let report: BinaryReport = serde_json::from_slice(&std::fs::read(report).with_context(|| format!("reading {report:?}"))?).with_context(|| format!("parsing {report:?}"))?;
    anyhow::ensure!(report.functions.iter().any(|function| !function.members.is_empty()), "{}: the run has no members: make it with `corpus --members`", report.name);
    Ok(report)
}

/// The binaries of the run in `out_dir` that are arm64 and have debug information.
fn load(out_dir: &Path, debug_dir: &Path) -> Result<Vec<Scored>> {
    let mut found = Vec::new();
    for path in reports(out_dir)? {
        let debug = debug_dir.join(path.with_extension("debug").file_name().context("no file name")?);
        if !debug.exists() || object::File::parse(&*std::fs::read(&debug)?)?.architecture() != object::Architecture::Aarch64 {
            continue;
        }
        let (report, holding) = std::thread::scope(|scope| {
            let holding = scope.spawn(|| dwarf::held(&debug, Machine::Aarch64));
            (read(&path), holding.join().expect("reading DWARF does not panic"))
        });
        found.push(Scored { report: report?, holding: holding? });
    }
    anyhow::ensure!(!found.is_empty(), "no arm64 binary of {} has debug information in {}", out_dir.display(), debug_dir.display());
    Ok(found)
}

/// One access with a candidate as `--list` prints it: where it is, what the C names, and what
/// each candidate is.
fn described(scored: &Scored, truth: &Truth, known: &Known, access: Option<&Access>) -> String {
    let Scored { holding, report } = scored;
    let (entry, name) = holding.symbols.range(..=known.at).next_back().map_or((0, "?"), |(&entry, name)| (entry, name.as_str()));
    let named = match access {
        None => "not seen".to_string(),
        Some(access) if access.structs.is_empty() => "arithmetic".to_string(),
        Some(access) => {
            let structs: Vec<String> = access.structs.iter().map(|within| format!("{}+{:#x}{}", within.name, within.offset, if within.width > 0 { "[]" } else { "" })).collect();
            format!("{}{} ({})", if access.stepped { "[index] " } else { "" }, access.member, structs.join(" > "))
        }
    };
    let candidates: Vec<String> = known
        .candidates
        .iter()
        .map(|&place| {
            let (id, offset, levels) = &truth.places[place];
            let variables: Vec<&str> = holding.held.iter().filter(|held| held.to == *id && held.register == known.reach.base && held.code.contains(&known.at)).map(|held| held.name.as_str()).collect();
            format!("{} {}+{offset:#x}{}", variables.join("/"), levels[0].name, path(&holding.types, *id, *offset))
        })
        .collect();
    let reach = known.reach;
    format!("{} {:#x} {name}+{:#x} {} [x{}, #{:#x}]: C has {named}; DWARF has {}", report.name, known.at, known.at - entry, if reach.store { "store" } else { "load" }, reach.base, reach.offset, candidates.join(", "))
}

fn share(count: usize, of: usize) -> f64 {
    100.0 * count as f64 / of.max(1) as f64
}

/// Prints how many of the accesses of the run in `out_dir` fall in each [`Class`], and `list`.
/// With `base`, another run, prints instead how many moved from each class to each other.
pub fn score(out_dir: &Path, debug_dir: &Path, base: Option<&Path>, list: &List) -> Result<()> {
    let binaries = load(out_dir, debug_dir)?;
    if let Some(base) = base {
        return against(base, out_dir, debug_dir, &binaries);
    }
    let mut tally = Tally::default();
    let mut listed = Vec::new();
    let truths: Vec<(Source, Truth)> = binaries.iter().map(|scored| scored.truth()).collect();
    for (scored, (source, truth)) in binaries.iter().zip(&truths) {
        let accesses = by_instruction(&scored.report);
        for known in &truth.accesses {
            tally.accesses += 1;
            let (class, access) = classify(known, truth, &accesses, source);
            if known.candidates.is_empty() {
                tally.unknown_named += usize::from(class == Class::Wrong);
                tally.unknown_stepped += usize::from(access.is_some_and(|access| access.stepped));
                tally.unknown_arithmetic += usize::from(class == Class::Arithmetic);
                continue;
            }
            tally.known += 1;
            tally.classes[class as usize] += 1;
            if class == Class::Wrong && let Some(access) = access {
                let shared = |within: &Within| known.candidates.iter().any(|&place| truth.places[place].2.iter().any(|level| source.plain(&within.name) == Some(level.name) && within.offset == level.offset));
                tally.stepped += usize::from(access.stepped);
                tally.shared += usize::from(!access.stepped && access.structs.iter().any(shared));
            }
            if class == Class::Right && let Some(access) = access {
                let candidates: Vec<&[Level]> = known.candidates.iter().map(|&place| truth.places[place].2.as_slice()).collect();
                tally.unconfirmed += usize::from(!source.inside(access, &candidates));
            }
            tally.failed += usize::from(class == Class::Unseen && record(&scored.report, known).is_none_or(|function| function.status != Status::Ok));
            if class == list.class {
                listed.push((scored, truth, known, access));
            }
        }
    }
    println!("{} loads and stores at an immediate offset from a register other than sp, {} of them with a candidate in the debug information ({:.1}%)", tally.accesses, tally.known, share(tally.known, tally.accesses));
    for (class, name) in CLASSES {
        let count = tally.classes[class as usize];
        let more = match class {
            Class::Right => format!(", {} of them through a container the debug information does not give", tally.unconfirmed),
            Class::Wrong => format!(", {} of them by an index off the struct, {} by another container of the same inner struct", tally.stepped, tally.shared),
            Class::Unseen => format!(", {} of them in functions without a result", tally.failed),
            _ => String::new(),
        };
        println!("  {name:<27} {count:>7} ({:.1}%){more}", share(count, tally.known));
    }
    let unknown = tally.accesses - tally.known;
    println!("without a candidate, which nothing here judges: {unknown}. The C names a struct at {}, {} of them by an index off it, and none at {}", tally.unknown_named, tally.unknown_stepped, tally.unknown_arithmetic);
    for &(scored, truth, known, access) in listed.iter().skip(list.skip).step_by((listed.len() / list.count.max(1)).max(1)).take(list.count) {
        println!("  {}", described(scored, truth, known, access));
    }
    Ok(())
}

/// Prints how many accesses moved from each class in the run in `base_dir` to each other in the
/// one in `head_dir`, whose binaries are `head`. Leaves out functions that in either run reached the
/// time limit or came after a lost worker, which depends on the load. Fails when more functions
/// failed, and otherwise with exit status [`LOSSES_ONLY`] when fewer accesses are right or more are
/// wrong, each a `Worse:` line as [`crate::params::against`] prints them.
fn against(base_dir: &Path, head_dir: &Path, debug_dir: &Path, head: &[Scored]) -> Result<()> {
    let mut moved = [[0usize; 5]; 5];
    let (mut left_out, mut failed) = (0, [0; 2]);
    for scored in head {
        let base = base_dir.join(format!("{}.json", scored.report.name));
        let base = read(&base)?;
        let (source, truth) = scored.truth();
        let runs = [&base, &scored.report];
        for (failed, run) in failed.iter_mut().zip(runs) {
            *failed += run.failed().len();
        }
        let accesses = runs.map(by_instruction);
        for known in truth.accesses.iter().filter(|known| !known.candidates.is_empty()) {
            let records = runs.map(|run| record(run, known));
            let lost = records.iter().flatten().any(|function| function.status == Status::Timeout || function.after_failure);
            if lost || matches!(records, [Some(base), Some(head)] if !alike(base, head)) {
                left_out += 1;
                continue;
            }
            let [from, to] = accesses.each_ref().map(|accesses| classify(known, &truth, accesses, &source).0);
            moved[from as usize][to as usize] += 1;
        }
    }
    let total = |class: Class| -> (usize, usize) { (moved[class as usize].iter().sum(), moved.iter().map(|to| to[class as usize]).sum()) };
    println!("{} accesses with a candidate compared, {left_out} left out in functions that timed out or came after a lost worker", moved.iter().flatten().sum::<usize>());
    for (class, name) in CLASSES {
        let (from, to) = total(class);
        println!("  {name:<27} {from:>7} -> {to:>7} ({:+})", to as i64 - from as i64);
    }
    let mut moves: Vec<(usize, &str, &str)> = CLASSES.iter().flat_map(|&(from, before)| CLASSES.iter().filter(move |(to, _)| *to != from).map(move |&(to, after)| (from, to, before, after))).map(|(from, to, before, after)| (moved[from as usize][to as usize], before, after)).collect();
    moves.sort_by_key(|&(count, ..)| std::cmp::Reverse(count));
    moves.retain(|&(count, ..)| count > 0);
    // The words check.sh knows a comparison by in which nothing moved.
    println!("{}", if moves.is_empty() { "  no count changed" } else { "moved:" });
    for (count, before, after) in moves {
        println!("  {count:>7} {before} -> {after}");
    }
    let name = |path: &Path| path.file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let run = format!("{}/{}", debug_dir.parent().map(name).unwrap_or_default(), name(head_dir));
    let mut worse = false;
    for (class, measure, more_is_better) in [(Class::Right, "members right", true), (Class::Wrong, "members wrong", false)] {
        let (from, to) = total(class);
        if from != to && (to > from) != more_is_better {
            println!("Worse: {run} {measure} {from} -> {to} ({:+})", to as i64 - from as i64);
            worse = true;
        }
    }
    anyhow::ensure!(failed[1] <= failed[0], "{} functions failed or crashed in {}, {} in {}", failed[1], head_dir.display(), failed[0], base_dir.display());
    if worse {
        std::process::exit(LOSSES_ONLY);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use recore_decomp::types::{Base, Field, Named};

    /// The kernel's shapes in small: `list_head { next, prev }`, `inode { mode; list_head io;
    /// list_head lru; dirtied }`, `page { flags; union { list_head lru; u64 private } }`,
    /// `folio { union { page page; u64 raw } }` and `table { list_head heads[4] }`.
    fn types() -> (Types, HashSet<String>) {
        let mut types = Types::new(8);
        let number = types.add(Type::Base { base: Base::Uint, size: 8 });
        let mut define = |union: bool, name: &str, size, members: &[(&str, u64, TypeId)]| {
            let id = types.named(if union { Named::Union } else { Named::Struct }, name, size).0;
            types.set_fields(id, members.iter().map(|&(name, offset, kind)| Field { name: name.into(), offset, kind, bits: None }).collect());
            id
        };
        let list = define(false, "list_head", 16, &[("next", 0, number), ("prev", 8, number)]);
        define(false, "inode", 48, &[("mode", 0, number), ("io", 8, list), ("lru", 24, list), ("dirtied", 40, number)]);
        let either = define(true, "", 16, &[("lru", 0, list), ("private", 0, number)]);
        let page = define(false, "page", 24, &[("flags", 0, number), ("anon_8", 8, either)]);
        let whole = define(true, "", 24, &[("page", 0, page), ("raw", 0, number)]);
        define(false, "folio", 24, &[("anon_0", 0, whole)]);
        // Another unit's struct of the same name.
        define(false, "page", 8, &[("order", 0, number)]);
        let heads = types.add(Type::Array { element: list, count: 4 });
        let table = types.named(Named::Struct, "table", 64).0;
        types.set_fields(table, vec![Field { name: "heads".into(), offset: 0, kind: heads, bits: None }]);
        (types, ["list_head", "inode", "page", "folio", "table"].map(String::from).into())
    }

    /// What the C says of an 8-byte load, `structs` from the outermost.
    fn access(member: &str, structs: &[(&str, i64)]) -> Access {
        let structs = structs.iter().map(|&(name, offset)| Within { name: name.into(), offset, width: 0 }).collect();
        Access { at: 0x1000, store: false, size: 8, part: Some(0), member: member.into(), structs, stepped: false }
    }

    /// The class of `access` where the register's variables point to `candidates`, each a struct
    /// and the offset the load has from it.
    fn judged(access: &Access, candidates: &[(&str, u64)]) -> Class {
        let (types, names) = types();
        let source = Source::new(&types, &names);
        let levels: Vec<Vec<Level>> = candidates.iter().map(|&(name, offset)| source.levels(source.named[name][0], offset)).collect();
        source.judge(access, &levels.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    #[test]
    fn a_nested_member_is_right_from_its_container_and_from_a_pointer_to_it() {
        let nested = access("prev", &[("inode", 16), ("list_head", 8)]);
        assert_eq!(judged(&nested, &[("inode", 16)]), Class::Right);
        // The variable is `&inode->io`, and the C still knows the inode it came from.
        assert_eq!(judged(&nested, &[("list_head", 8)]), Class::Right);
        // The C knows only the list, and the variable is the inode.
        assert_eq!(judged(&access("prev", &[("list_head", 8)]), &[("inode", 16)]), Class::Right);
        assert_eq!(judged(&nested, &[("inode", 24)]), Class::Wrong);
    }

    #[test]
    fn a_container_the_register_does_not_hold_is_wrong_though_the_inner_struct_agrees() {
        assert_eq!(judged(&access("next", &[("page", 8), ("list_head", 0)]), &[("inode", 8)]), Class::Wrong);
    }

    #[test]
    fn any_variable_that_shares_the_register_will_do() {
        let next = access("next", &[("list_head", 0)]);
        assert_eq!(judged(&next, &[("folio", 0)]), Class::Wrong);
        assert_eq!(judged(&next, &[("folio", 0), ("list_head", 0)]), Class::Right);
    }

    #[test]
    fn every_member_of_a_union_holds_the_place() {
        assert_eq!(judged(&access("private", &[("page", 8), ("anon_union_3", 0)]), &[("list_head", 0)]), Class::Right);
        // The C reads the folio's own union, and the variable is the page in the other half.
        assert_eq!(judged(&access("raw", &[("folio", 8)]), &[("page", 8)]), Class::Right);
    }

    #[test]
    fn an_index_off_the_struct_is_wrong_unless_there_is_an_element_there() {
        // `p[-1].next` for `inode->io.next`, with `p` at `inode->lru`.
        let stepped = Access { stepped: true, ..access("next", &[("list_head", 0)]) };
        assert_eq!(judged(&stepped, &[("inode", 8)]), Class::Wrong);
        assert_eq!(judged(&stepped, &[("inode", 40)]), Class::Wrong);
        assert_eq!(judged(&stepped, &[("table", 16)]), Class::Right);
        assert_eq!(judged(&stepped, &[("list_head", 0)]), Class::Right);
    }

    #[test]
    fn a_place_without_a_name_and_one_without_a_struct_are_no_right_ones() {
        assert_eq!(judged(&access("field_0x28", &[("inode", 40)]), &[("inode", 40)]), Class::Nameless);
        assert_eq!(judged(&access("field_0x28", &[("inode", 40)]), &[("folio", 0)]), Class::Wrong);
        assert_eq!(judged(&access("", &[]), &[("inode", 40)]), Class::Arithmetic);
        // A struct recovery made up for the function's first argument.
        assert_eq!(judged(&access("field_0x28", &[("S_1000_x0", 40)]), &[("inode", 40)]), Class::Arithmetic);
    }

    #[test]
    fn a_member_read_whole_covers_the_byte_the_instruction_tests() {
        let whole = access("dirtied", &[("inode", 40)]);
        assert_eq!(judged(&whole, &[("inode", 41)]), Class::Right);
        assert_eq!(judged(&Access { size: 1, ..whole }, &[("inode", 41)]), Class::Wrong);
    }

    #[test]
    fn the_number_after_a_second_struct_of_a_name_is_no_part_of_it() {
        assert_eq!(judged(&access("flags", &[("page_3", 0)]), &[("page", 0)]), Class::Right);
        assert_eq!(judged(&access("flags", &[("page_a", 0)]), &[("page", 0)]), Class::Wrong);
    }

    #[test]
    fn an_instruction_reaches_where_its_form_says() {
        let reached = |word| reaches(word).map(|reach| (reach.base, reach.offset, reach.store)).collect::<Vec<_>>();
        assert_eq!(reached(0xf940_0808), [(0, 16, false)]); // ldr x8, [x0, #0x10]
        assert_eq!(reached(0x3900_a669), [(19, 41, true)]); // strb w9, [x19, #0x29]
        assert_eq!(reached(0xf85f_002b), [(1, -16, false)]); // ldur x11, [x1, #-0x10]
        assert_eq!(reached(0x3dc0_0420), [(1, 16, false)]); // ldr q0, [x1, #0x10]
        assert_eq!(reached(0xa941_a809), [(0, 24, false), (0, 32, false)]); // ldp x9, x10, [x0, #0x18]
        assert_eq!(reached(0x6941_a809), [(0, 12, false), (0, 16, false)]); // ldpsw x9, x10, [x0, #0xc]
        assert_eq!(reached(0xf840_8420), [(1, 0, false)]); // ldr x0, [x1], #0x8
        assert_eq!(reached(0xf840_8c20), [(1, 8, false)]); // ldr x0, [x1, #0x8]!
        assert_eq!(reached(0xf940_0be0), []); // ldr x0, [sp, #0x10]
        assert_eq!(reached(0xf860_6820), []); // ldr x0, [x1, x0]
        assert_eq!(reached(0xf980_0020), []); // prfm pldl1keep, [x1]
        assert_eq!(reached(0xf820_0020), []); // ldadd x0, x0, [x1]
    }

    #[test]
    fn a_register_past_the_start_of_the_struct_reaches_that_much_further_in() {
        let (types, names) = types();
        let inode = Source::new(&types, &names).named["inode"][0];
        // The register is `&inode->io`, so the inode is the register less 8.
        let held = vec![Held { code: 0x1000..0x1008, register: 0, offset: -8, to: inode, name: "inode".into() }];
        let words = [0xf940_1000_u32, 0xf85f_8000]; // ldr x0, [x0, #0x20]; ldur x0, [x0, #-0x8]
        let code = vec![(0x1000, words.iter().flat_map(|word| word.to_le_bytes()).collect())];
        let holding = Holding { types, held, functions: std::iter::once(0x1000..0x1008).collect(), names, code, symbols: Default::default() };
        let truth = truth(&holding, &Source::new(&holding.types, &holding.names));
        let reached: Vec<Vec<u64>> = truth.accesses.iter().map(|known| known.candidates.iter().map(|&place| truth.places[place].1).collect()).collect();
        assert_eq!(reached, [[0x28], [0]]);
    }

    #[test]
    fn code_two_functions_show_counts_as_the_nearer_one_before_it_shows_it() {
        let function = |addr, member| FunctionRecord { members: vec![access(member, &[("inode", 0)])], ..FunctionRecord::failed(addr, Status::Ok, String::new(), 0.0) };
        let report = |functions| BinaryReport { name: String::new(), fragments_skipped: 0, functions };
        let member = |report: &BinaryReport| by_instruction(report)[&0x1000].iter().map(|access| access.member.clone()).collect::<Vec<_>>();
        // A cold part that jumps back into its function, the function, and one behind both.
        assert_eq!(member(&report(vec![function(0x800, "cold"), function(0xf00, "own"), function(0x2000, "after")])), ["own"]);
        assert_eq!(member(&report(vec![function(0x2000, "after"), function(0x3000, "later")])), ["after"]);
    }

    #[test]
    fn one_access_left_of_a_pair_goes_to_its_half() {
        let known = |part| Known { at: 0x1000, function: 0x1000, reach: Reach { base: 0, offset: 24 + 8 * part as i64, store: false }, part, parts: 2, candidates: Vec::new() };
        let second = Access { part: Some(1), ..access("prev", &[("inode", 32)]) };
        assert_eq!(matching(&known(0), &[&second]), Vec::<&Access>::new());
        assert_eq!(matching(&known(1), &[&second]), [&second]);
        let first = access("next", &[("inode", 24)]);
        assert_eq!(matching(&known(0), &[&first, &second]), [&first]);
    }
}
