//! Which functions of one build of a program are which in another, and which of them changed.
//!
//! Functions are paired by what stays the same between two builds: a name, then a body that no
//! other function has, then a place among functions already paired, since a function is called
//! by the same callers and calls the same callees in the same order, and last by instructions
//! that no other function has, whatever the numbers in them. A pair whose bodies differ
//! in more than the addresses they hold is a change. Code that cannot be hashed, as the 8051's,
//! is paired all the same, and says it was not compared.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;

use crate::program::Program;
use crate::report::{AnalyzedFunction, CallTarget};
use crate::{FxHashMap, FxHashSet};

/// Why two functions are taken for the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Both have the name, and no other function of either build does.
    Name,
    /// Both have the body, and no other function of either build does.
    Body,
    /// Both have the shape and refer to the same texts, and no other function of either build does
    /// both.
    Texts,
    /// Both have the shape, which is the instructions without the numbers in them, and no other
    /// function of either build does. Neither is very short.
    Shape,
    /// The same call, counted from the start, of two functions already paired goes to them.
    Callee,
    /// Each is the one function left unpaired that a set of paired functions calls.
    Callers,
    /// They are in the same place in a run of unpaired functions between the same two paired
    /// ones. Nothing else reaches a function that is only called through a table.
    Order,
}

/// A function of the old build and the function it is in the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    pub old: u64,
    pub new: u64,
    pub evidence: Evidence,
    /// How the code differs, beyond the addresses it holds.
    pub change: Change,
}

/// How the code of a function differs between two builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// In nothing but the addresses it holds.
    Same,
    /// The code is the same and uses another variable of a name that several have: see
    /// [`Diff::switched`].
    Variable,
    /// The instructions are the same and only numbers in them differ: a constant, or the
    /// offsets of fields, as in every function that uses a structure which gained one.
    Numbers,
    /// The instructions differ.
    Code,
    /// The code of one or both could not be compared, so whether it differs is not known:
    /// [`crate::signature::hashes`] does not hash the machine, or the image lacks the bytes.
    Unknown,
}

/// How two builds of a program differ, function by function.
#[derive(Debug, Default)]
pub struct Diff {
    /// Sorted by the old address.
    pub pairs: Vec<Pair>,
    /// Entries of the old build's functions that the new build has no counterpart for.
    pub removed: Vec<u64>,
    /// Entries of the new build's functions that the old build has no counterpart for.
    pub added: Vec<u64>,
    /// By the old address of a paired function, the variables it uses in place of others of the
    /// same name, whatever else changed in it.
    pub switched: BTreeMap<u64, Vec<Switch>>,
}

/// A function that uses another variable than it did, where the name does not say so: static
/// variables of two source files can share one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    pub name: String,
    /// The address in the old build of the variable the function used there.
    pub before: u64,
    /// Where that variable is in the new build, if other functions show it.
    pub moved: Option<u64>,
    /// The address in the new build of the variable it uses now.
    pub after: u64,
}

/// What a call goes to, in terms two builds share.
#[derive(PartialEq, Eq)]
enum Callee<'a> {
    Function(u64),
    Import(&'a str),
}

/// One build, with what pairing asks of each function.
struct Side<'a> {
    program: &'a Program,
    /// The body and shape hashes of each function whose code could be hashed, fragments
    /// included: see [`crate::signature::hashes`].
    bodies: FxHashMap<u64, (u64, u64)>,
    /// What each function calls, in the order of the calls in its code. Fragments too, since a
    /// call can go to one and a fragment can own others.
    callees: FxHashMap<u64, Vec<Callee<'a>>>,
}

impl<'a> Side<'a> {
    fn new(program: &'a Program) -> Side<'a> {
        let slots: FxHashMap<u64, u64> = program.image.relative_targets.iter().copied().collect();
        let read = |function: &AnalyzedFunction| {
            let body = program.body(function.addr);
            let hashes = if function.fragment_of.is_none() { crate::signature::hashes(&program.image, &slots, &body) } else { None };
            let callee = |target| match target {
                CallTarget::Function(callee) => Callee::Function(callee),
                CallTarget::Import(slot) => Callee::Import(program.import_name(slot).unwrap_or_default()),
            };
            (function.addr, hashes, body.into_iter().flat_map(|(start, end)| program.calls_in(start, end)).map(|call| callee(call.target)).collect())
        };
        let functions: Vec<_> = program.analysis.functions.par_iter().map(read).collect();
        let (mut bodies, mut callees) = (FxHashMap::default(), FxHashMap::default());
        for (entry, hashes, calls) in functions {
            bodies.extend(hashes.map(|hashes| (entry, hashes)));
            callees.insert(entry, calls);
        }
        Side { program, bodies, callees }
    }

    fn entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.program.functions().map(|function| function.addr)
    }

    /// What the function calls, in the order of the calls in its code.
    fn callees(&self, entry: u64) -> &[Callee<'a>] {
        self.callees.get(&entry).map_or(&[], Vec::as_slice)
    }

    /// The texts the function refers to, in an order that two builds of it share.
    fn texts(&self, entry: u64) -> Vec<Cow<'a, str>> {
        let program = self.program;
        let body = program.body(entry);
        let referred = body.iter().flat_map(|&(start, end)| program.refs_in(start, end)).filter_map(|reference| Some(Cow::Borrowed(program.string_at(reference.to)?.text.as_str())));
        // The analysis lists a short text only where it saw a reference to it.
        let from_table = crate::signature::reached_from_offset_table(&program.image, &body).into_iter().filter_map(|to| Some(Cow::Owned(crate::strings::string_at(&program.image, to, true)?.text)));
        referred.chain(from_table).collect()
    }

    /// The functions that call the function.
    fn callers(&self, entry: u64) -> impl Iterator<Item = u64> + '_ {
        self.program.calls_to(entry).flat_map(|call| self.program.owners(call.at))
    }
}

/// The pairs so far, readable from either side.
#[derive(Default)]
struct Pairing {
    by_old: BTreeMap<u64, (u64, Evidence)>,
    new: FxHashSet<u64>,
}

impl Pairing {
    /// Pairs the two unless either is paired already. Says whether it did.
    fn pair(&mut self, old: u64, new: u64, evidence: Evidence) -> bool {
        if self.by_old.contains_key(&old) || self.new.contains(&new) {
            return false;
        }
        self.by_old.insert(old, (new, evidence));
        self.new.insert(new)
    }

    /// Pairs the functions that alone on their side have a key: see [`unique_in_both`].
    fn pair_unique<K: std::hash::Hash + Eq>(&mut self, old: impl Iterator<Item = (K, u64)>, new: impl Iterator<Item = (K, u64)>, evidence: Evidence) -> bool {
        unique_in_both(old, new).into_iter().fold(false, |any, (old, new)| self.pair(old, new, evidence) | any)
    }
}

/// The functions of each side that alone on their side have a key, where the other side has one
/// with the same key, sorted.
fn unique_in_both<K: std::hash::Hash + Eq>(old: impl Iterator<Item = (K, u64)>, new: impl Iterator<Item = (K, u64)>) -> Vec<(u64, u64)> {
    /// Each key to its one function, or to `None` when several have it.
    fn unique<K: std::hash::Hash + Eq>(keyed: impl Iterator<Item = (K, u64)>) -> FxHashMap<K, Option<u64>> {
        let mut by_key = FxHashMap::with_capacity_and_hasher(keyed.size_hint().0, Default::default());
        for (key, entry) in keyed {
            by_key.entry(key).and_modify(|seen| *seen = None).or_insert(Some(entry));
        }
        by_key
    }
    let (old, new) = (unique(old), unique(new));
    let mut found: Vec<(u64, u64)> = old.into_iter().filter_map(|(key, entry)| Some((entry?, (*new.get(&key)?)?))).collect();
    found.sort_unstable();
    found
}

/// Pairs, in address order, the unpaired functions that lie between two neighbouring pairs on
/// both sides, where both sides have as many. Says whether it paired any.
fn pair_in_order(old: &Side, new: &Side, pairing: &mut Pairing) -> bool {
    let left: Vec<u64> = new.entries().filter(|entry| !pairing.new.contains(entry)).collect();
    let mut found = Vec::new();
    // The unpaired old functions since the last pair, and the new address of that pair.
    let (mut run, mut after) = (Vec::new(), 0);
    for entry in old.entries().map(Some).chain([None]) {
        let before = match entry.map(|entry| pairing.by_old.get(&entry).map(|paired| paired.0).ok_or(entry)) {
            Some(Err(unpaired)) => {
                run.push(unpaired);
                continue;
            }
            Some(Ok(paired)) => paired,
            None => u64::MAX,
        };
        if !run.is_empty() {
            let (first, end) = (left.partition_point(|&entry| entry < after), left.partition_point(|&entry| entry < before));
            let candidates = &left[first..end.max(first)];
            if candidates.len() == run.len() {
                found.extend(run.iter().copied().zip(candidates.iter().copied()));
            }
            run.clear();
        }
        after = before;
    }
    found.into_iter().fold(false, |any, (old, new)| pairing.pair(old, new, Evidence::Order) | any)
}

/// The variables of names that several variables of either build share, by name and in order.
fn alike<'a>(old: &'a Program, new: &'a Program) -> [FxHashMap<&'a str, Vec<u64>>; 2] {
    let [mut old, mut new] = [old, new].map(|program| {
        let mut by_name: FxHashMap<&str, Vec<u64>> = FxHashMap::default();
        for (&addr, name) in program.image.symbol_names.iter().filter(|&(&addr, _)| !program.image.is_code(addr)) {
            by_name.entry(name).or_default().push(addr);
        }
        by_name.values_mut().for_each(|addrs| addrs.sort_unstable());
        by_name
    });
    old.retain(|name, addrs| new.get(name).is_some_and(|others| addrs.len().max(others.len()) > 1));
    new.retain(|name, _| old.contains_key(name));
    [old, new]
}

/// Which functions use another variable than before of the same name. Which variable of the old
/// build is which of the new, functions whose instructions did not change tell, use by use.
/// Only where they disagree is there a switch, so variables that merely moved are none, and the
/// most functions then decide which of them switched.
fn switches(old: &Program, new: &Program, pairs: &[Pair]) -> BTreeMap<u64, Vec<Switch>> {
    let names = alike(old, new);
    if names[0].is_empty() {
        return BTreeMap::new();
    }
    let [names_before, names_after] = names.each_ref().map(|names| -> FxHashMap<u64, &str> { names.iter().flat_map(|(&name, addrs)| addrs.iter().map(move |&addr| (addr, name))).collect() });
    // What each function uses of them, in the order of its code.
    let uses = |program: &Program, names: &FxHashMap<u64, &str>| -> FxHashMap<u64, Vec<u64>> {
        let mut found: Vec<(u64, u64, u64)> = names.keys().flat_map(|&addr| program.refs_to(addr)).flat_map(|reference| program.owners(reference.from).into_iter().map(|entry| (entry, reference.from, reference.to))).collect();
        found.sort_unstable();
        let mut by_function: FxHashMap<u64, Vec<u64>> = FxHashMap::default();
        for (entry, _, to) in found {
            by_function.entry(entry).or_default().push(to);
        }
        by_function
    };
    let (mut before, mut after) = (uses(old, &names_before), uses(new, &names_after));
    // In a pair of which only one uses any, none took the place of another. All evidence but the
    // name may pair two functions that differ in nothing but the variable they use, crosswise.
    let named = pairs.iter().filter(|pair| pair.evidence == Evidence::Name);
    let used: Vec<(&Pair, Vec<u64>, Vec<u64>)> = named.filter_map(|pair| Some((pair, before.remove(&pair.old)?, after.remove(&pair.new)?))).collect();

    // Use by use, which variable of the new build stands where one of the old did, in a function
    // whose instructions did not change.
    let in_place = |pair: &Pair, before: &[u64], after: &[u64]| -> Option<BTreeSet<(u64, u64)>> {
        let same_names = before.iter().map(|addr| names_before[addr]).eq(after.iter().map(|addr| names_after[addr]));
        (matches!(pair.change, Change::Same | Change::Numbers) && same_names).then(|| before.iter().copied().zip(after.iter().copied()).collect())
    };
    // How many functions say that the one variable is the other.
    let mut votes: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for (pair, before, after) in &used {
        for vote in in_place(pair, before, after).into_iter().flatten() {
            *votes.entry(vote).or_default() += 1;
        }
    }
    let (mut claims_before, mut claims_after): (FxHashMap<u64, usize>, FxHashMap<u64, usize>) = Default::default();
    for &(before, after) in votes.keys() {
        *claims_before.entry(before).or_default() += 1;
        *claims_after.entry(after).or_default() += 1;
    }
    // Between as many functions, for the variables that fewer others are said to be, and then
    // for those at the same place among the ones of the name.
    let place = |names: &FxHashMap<&str, Vec<u64>>, name: &str, addr: u64| (names[name].len(), names[name].binary_search(&addr));
    let mut ranked: Vec<_> = votes
        .iter()
        .map(|(&(before, after), &count)| {
            let name = names_before[&before];
            let elsewhere = place(&names[0], name, before) != place(&names[1], name, after);
            (Reverse(count), claims_before[&before] + claims_after[&after], elsewhere, before, after)
        })
        .collect();
    ranked.sort_unstable();
    let (mut moved, mut came): (FxHashMap<u64, u64>, FxHashMap<u64, u64>) = Default::default();
    for (.., before, after) in ranked {
        if !moved.contains_key(&before) && !came.contains_key(&after) {
            moved.insert(before, after);
            came.insert(after, before);
        }
    }

    // In code that changed, a variable gone is taken to be replaced by one of its name that came.
    let replaced = |before: &[u64], after: &[u64]| -> BTreeSet<(u64, u64)> {
        let [had, has] = [before, after].map(|used| used.iter().copied().collect::<FxHashSet<u64>>());
        let mut gone: FxHashMap<&str, BTreeSet<u64>> = FxHashMap::default();
        for &from in had.iter().filter(|addr| moved.get(addr).is_none_or(|to| !has.contains(to))) {
            gone.entry(names_before[&from]).or_default().insert(from);
        }
        let came_in: BTreeSet<u64> = has.iter().copied().filter(|addr| came.get(addr).is_none_or(|from| !had.contains(from))).collect();
        came_in.into_iter().filter_map(|to| Some((gone.get_mut(names_after[&to])?.pop_first()?, to))).collect()
    };
    // Of two variables that no function pairs with others, nothing says that they are not one.
    let another = |&(from, to): &(u64, u64)| moved.get(&from) != Some(&to) && (moved.contains_key(&from) || came.contains_key(&to));
    let switches_of = |(pair, before, after): &(&Pair, Vec<u64>, Vec<u64>)| {
        let changed = in_place(pair, before, after).unwrap_or_else(|| replaced(before, after));
        let switches: Vec<Switch> = changed.into_iter().filter(another).map(|(from, to)| Switch { name: names_after[&to].to_string(), before: from, moved: moved.get(&from).copied(), after: to }).collect();
        (!switches.is_empty()).then_some((pair.old, switches))
    };
    used.iter().filter_map(switches_of).collect()
}

/// The fewest bytes of code in functions paired by their shape: shorter ones have the same few
/// instructions without being the same function. Of the least sizes tried on two releases each of
/// six Debian libraries and programs for five processors, the largest that lost no right pair.
const LEAST_SHAPED: u64 = 24;

/// Pairs the functions of `old` with those of `new`.
pub fn diff<'a>(old: &'a Program, new: &'a Program) -> Diff {
    let (old, new) = (Side::new(old), Side::new(new));
    let mut pairing = Pairing::default();
    let named = |side: &Side| -> Vec<(String, u64)> { side.program.functions().filter_map(|function| Some((function.name.clone()?, function.addr))).collect() };
    pairing.pair_unique(named(&old).into_iter(), named(&new).into_iter(), Evidence::Name);
    loop {
        let mut progress = false;
        let open_old = |pairing: &Pairing, entry: &u64| !pairing.by_old.contains_key(entry);
        let open_new = |pairing: &Pairing, entry: &u64| !pairing.new.contains(entry);
        // The functions left over whose code could be hashed, with their body and shape.
        let left_old: Vec<(u64, (u64, u64))> = old.entries().filter(|entry| open_old(&pairing, entry)).filter_map(|entry| Some((entry, *old.bodies.get(&entry)?))).collect();
        let left_new: Vec<(u64, (u64, u64))> = new.entries().filter(|entry| open_new(&pairing, entry)).filter_map(|entry| Some((entry, *new.bodies.get(&entry)?))).collect();
        let bodies = |left: &[(u64, (u64, u64))]| -> Vec<(u64, u64)> { left.iter().map(|&(entry, (body, _))| (body, entry)).collect() };
        let found = unique_in_both(bodies(&left_old).into_iter(), bodies(&left_new).into_iter());
        // Functions of one shape can differ in nothing but the line of the source they report. When
        // the lines move, one gets the number another had, and some of the shape find no body like
        // theirs. The texts, such as the function's name beside the line, then go before the body.
        let (paired_old, paired_new): (FxHashSet<u64>, FxHashSet<u64>) = found.iter().copied().unzip();
        let alone_old = left_old.iter().filter(|(entry, _)| !paired_old.contains(entry));
        let alone_new = left_new.iter().filter(|(entry, _)| !paired_new.contains(entry));
        let unsure: FxHashSet<u64> = alone_old.chain(alone_new).map(|&(_, (_, shape))| shape).collect();
        let texts = |side: &Side<'a>, left: &[(u64, (u64, u64))]| -> Vec<((u64, Vec<Cow<'a, str>>), u64)> {
            let unsure = left.iter().filter(|(_, (_, shape))| unsure.contains(shape));
            unsure.map(|&(entry, (_, shape))| ((shape, side.texts(entry)), entry)).filter(|((_, texts), _)| !texts.is_empty()).collect()
        };
        for (from, to) in unique_in_both(texts(&old, &left_old).into_iter(), texts(&new, &left_new).into_iter()) {
            let evidence = if old.bodies[&from].0 == new.bodies[&to].0 { Evidence::Body } else { Evidence::Texts };
            progress |= pairing.pair(from, to, evidence);
        }
        for (from, to) in found {
            progress |= pairing.pair(from, to, Evidence::Body);
        }

        // Two paired functions that make the same number of calls make them to the same
        // functions, unless a call that is already paired on both sides says otherwise.
        let pairs: Vec<(u64, u64)> = pairing.by_old.iter().map(|(&old, &(new, _))| (old, new)).collect();
        for (old_entry, new_entry) in pairs {
            let (old_calls, new_calls) = (old.callees(old_entry), new.callees(new_entry));
            let agree = |(from, to): (&Callee, &Callee)| match (from, to) {
                (Callee::Function(from), Callee::Function(to)) => match pairing.by_old.get(from) {
                    Some((paired, _)) => paired == to,
                    None => !pairing.new.contains(to),
                },
                (from, to) => from == to,
            };
            if old_calls.len() != new_calls.len() || !old_calls.iter().zip(new_calls).all(agree) {
                continue;
            }
            for calls in old_calls.iter().zip(new_calls) {
                if let (Callee::Function(from), Callee::Function(to)) = calls {
                    progress |= pairing.pair(*from, *to, Evidence::Callee);
                }
            }
        }

        // A function left over whose callers are all paired, and are the callers of one
        // function left over on the other side.
        let callers_of_old = |entry: u64| -> Option<Vec<u64>> {
            let mut callers: Vec<u64> = old.callers(entry).map(|caller| pairing.by_old.get(&caller).map(|paired| paired.0)).collect::<Option<_>>()?;
            callers.sort_unstable();
            callers.dedup();
            (!callers.is_empty()).then_some(callers)
        };
        let callers_of_new = |entry: u64| -> Option<Vec<u64>> {
            let mut callers: Vec<u64> = new.callers(entry).map(|caller| pairing.new.contains(&caller).then_some(caller)).collect::<Option<_>>()?;
            callers.sort_unstable();
            callers.dedup();
            (!callers.is_empty()).then_some(callers)
        };
        let by_callers_old: Vec<(Vec<u64>, u64)> = old.entries().filter(|entry| open_old(&pairing, entry)).filter_map(|entry| Some((callers_of_old(entry)?, entry))).collect();
        let by_callers_new: Vec<(Vec<u64>, u64)> = new.entries().filter(|entry| open_new(&pairing, entry)).filter_map(|entry| Some((callers_of_new(entry)?, entry))).collect();
        progress |= pairing.pair_unique(by_callers_old.into_iter(), by_callers_new.into_iter(), Evidence::Callers);
        // Late, since it is weak: the linker keeps functions in order, so what is
        // left between two pairs is the same functions if it is as many.
        if !progress {
            progress = pair_in_order(&old, &new, &mut pairing);
        }
        // Last, since two functions left over can swap shapes, where a compiler arranged their
        // code otherwise, and their order then still tells them apart.
        if !progress && old.entries().any(|entry| open_old(&pairing, &entry)) && new.entries().any(|entry| open_new(&pairing, &entry)) {
            let shapes = |side: &Side| -> Vec<(u64, u64)> {
                let sizes = side.program.sizes();
                side.bodies.iter().filter(|(entry, _)| sizes.get(entry).is_some_and(|&size| size >= LEAST_SHAPED)).map(|(&entry, hashes)| (hashes.1, entry)).collect()
            };
            progress = pairing.pair_unique(shapes(&old).into_iter(), shapes(&new).into_iter(), Evidence::Shape);
        }
        if !progress {
            break;
        }
    }

    let change = |from: u64, to: u64| match (old.bodies.get(&from), new.bodies.get(&to)) {
        (Some(before), Some(after)) if before.0 == after.0 => Change::Same,
        (Some(before), Some(after)) if before.1 == after.1 => Change::Numbers,
        (Some(_), Some(_)) => Change::Code,
        _ => Change::Unknown,
    };
    let mut pairs: Vec<Pair> = pairing.by_old.iter().map(|(&from, &(to, evidence))| Pair { old: from, new: to, evidence, change: change(from, to) }).collect();
    let switched = switches(old.program, new.program, &pairs);
    for pair in pairs.iter_mut().filter(|pair| pair.change == Change::Same && switched.contains_key(&pair.old)) {
        pair.change = Change::Variable;
    }
    Diff {
        pairs,
        switched,
        removed: old.entries().filter(|entry| !pairing.by_old.contains_key(entry)).collect(),
        added: new.entries().filter(|entry| !pairing.new.contains(entry)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Format, Image, Machine, Section};
    use crate::report::{Analysis, CallSite, DataRef, StringLiteral};

    /// A program of `code` at 0 that is one function, `main`.
    fn program(machine: Machine, code: Vec<u8>) -> Program {
        let end = code.len() as u64;
        let text = Section { name: ".text".into(), addr: 0, data: code, file_offset: None, executable: true, writable: false };
        let main = AnalyzedFunction { addr: 0, ranges: vec![(0, end)], noreturn: false, thunk: false, origin: Default::default(), name: Some("main".into()), fragment_of: None, runs_on: None };
        let analysis = Analysis { name: String::new(), functions: vec![main], noreturn_calls: vec![], instructions: 0, jump_tables: vec![], calls: vec![], imports: vec![], data_refs: vec![], strings: vec![], classes: vec![], sends: vec![], types: vec![] };
        Program::new(Image::bare(String::new(), Format::Raw, machine, 0, vec![text]), analysis)
    }

    #[test]
    fn a_pair_whose_code_cannot_be_hashed_is_not_called_the_same() {
        let change = |machine, before: &[u8], after: &[u8]| diff(&program(machine, before.to_vec()), &program(machine, after.to_vec())).pairs[0].change;
        // mov r0, #1; bx lr against mov r0, #2; bx lr.
        let (one, two) = ([1, 0, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1], [2, 0, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1]);
        assert_eq!(change(Machine::Arm, &one, &one), Change::Same);
        assert_eq!(change(Machine::Arm, &one, &two), Change::Numbers);
        // The 8051 is not hashed: mov a, #1; ret, the same in both, is not known to be.
        assert_eq!(change(Machine::I8051, &[0x74, 1, 0x22], &[0x74, 1, 0x22]), Change::Unknown);
    }

    /// Position-independent 32-bit x86 `code` at 0, with its global offset table at `table`.
    fn with_offset_table(table: u32, code: Vec<u8>) -> Program {
        let Program { mut image, analysis, .. } = program(Machine::X86, code);
        (image.got, image.position_independent) = (Some(table.into()), true);
        Program::new(image, analysis)
    }

    #[test]
    fn an_offset_from_a_moved_offset_table_is_no_change() {
        // call 5; pop ebx; add ebx, <table - 5>; lea eax, [ebx+global]; mov ecx, [esi+field];
        // `other`; mov edx, [ebx+later]; ret, where ebx holds the table until `other`.
        let build = |other: [u8; 2], table: u32, global: u32, field: u32, later: u32| {
            let parts: [(&[u8], u32); 4] = [(&[0xE8, 0, 0, 0, 0, 0x5B, 0x81, 0xC3], table - 5), (&[0x8D, 0x83], global), (&[0x8B, 0x8E], field), (&[other[0], other[1], 0x8B, 0x93], later)];
            with_offset_table(table, parts.into_iter().flat_map(|(bytes, number)| [bytes, &number.to_le_bytes()].concat()).chain([0xC3]).collect())
        };
        // mov ebx, esi; and push esi; pop ebx.
        for other in [[0x89, 0xF3], [0x56, 0x5B]] {
            let before = build(other, 0x2000, 0x140, 0x128, 0x130);
            let change = |after| diff(&before, &after).pairs[0].change;
            assert_eq!(change(build(other, 0x2100, 0x180, 0x128, 0x130)), Change::Same);
            assert_eq!(change(build(other, 0x2000, 0x140, 0x12C, 0x130)), Change::Numbers);
            assert_eq!(change(build(other, 0x2000, 0x140, 0x128, 0x134)), Change::Numbers);
        }
    }

    #[test]
    fn a_local_far_down_the_stack_is_no_offset_from_the_offset_table() {
        // push ebp; `second`; mov eax, [ebp+offset]; ret, with a table 0x2000 past the code.
        let build = |second: [u8; 2], offset: i32| with_offset_table(0x2000, [&[0x55, second[0], second[1], 0x8B, 0x85], &offset.to_le_bytes()[..], &[0xC3]].concat());
        let change = |second| diff(&build(second, -0x1FFC), &build(second, -0x1FF8)).pairs[0].change;
        // mov ebp, esp makes it the frame.
        assert_eq!(change([0x89, 0xE5]), Change::Numbers);
        // After xor eax, eax it may be the table, got back from the stack.
        assert_eq!(change([0x31, 0xC0]), Change::Same);
        // One that lands in the image in one build only is told as an address there.
        let numbers = |offset| {
            let Program { image, .. } = build([0x31, 0xC0], offset);
            crate::signature::numbers(&image, &Default::default(), &[(0, 10)])
        };
        assert_eq!([numbers(-0x1FFC), numbers(-0x2FFC)], [[None], [Some(0xFFFF_D004)]]);
    }

    #[test]
    fn functions_that_differ_in_a_line_number_are_told_apart_by_their_texts() {
        // Functions 0x20 apart, each moving the number of a line into a register and taking the
        // address of its text, which lies 0x10 after the one before.
        let build = |machine, uses: &[(u32, &str)]| {
            const TEXTS: u32 = 0x1000;
            const TABLE: u32 = 0x2000;
            let (mut code, mut data) = (Vec::new(), Vec::new());
            for (index, &(line, text)) in uses.iter().enumerate() {
                let (at, to) = (index as u32 * 0x20, TEXTS + index as u32 * 0x10);
                let parts: &[(&[u8], u32)] = match machine {
                    // mov esi, line; lea rdi, [rip+text]; ret
                    Machine::X86_64 => &[(&[0xBE], line), (&[0x48, 0x8D, 0x3D], to - at - 12), (&[0xC3], 0)],
                    // call to the next instruction; pop ebx; add ebx, table; mov ecx, line;
                    // lea eax, [ebx+text]; ret
                    _ => &[(&[0xE8], 0), (&[0x5B, 0x81, 0xC3], TABLE - at - 5), (&[0xB9], line), (&[0x8D, 0x83], to.wrapping_sub(TABLE)), (&[0xC3], 0)],
                };
                code.resize(at as usize, 0xCC);
                code.extend(parts.iter().flat_map(|(bytes, number)| [bytes, &number.to_le_bytes()[..]].concat()));
                data.resize(index * 0x10, 0);
                data.extend([text.as_bytes(), &[0]].concat());
            }
            let Program { mut image, mut analysis, .. } = program(machine, code);
            image.sections.push(Section { name: ".rodata".into(), addr: TEXTS.into(), data, file_offset: None, executable: false, writable: false });
            let (main, size) = (analysis.functions[0].clone(), if machine == Machine::X86 { 24 } else { 13 });
            let entries = (0..uses.len() as u64).map(|index| index * 0x20);
            analysis.functions = entries.clone().map(|addr| AnalyzedFunction { addr, ranges: vec![(addr, addr + size)], name: None, ..main.clone() }).collect();
            // The analysis does not follow offsets from the table of the 32-bit code.
            if machine == Machine::X86 {
                (image.got, image.position_independent) = (Some(TABLE.into()), true);
            } else {
                let texts = (u64::from(TEXTS)..).step_by(0x10);
                analysis.data_refs = entries.zip(texts.clone()).map(|(addr, to)| DataRef { from: addr + 5, to, access: false }).collect();
                analysis.strings = texts.zip(uses).map(|(addr, &(_, text))| StringLiteral { addr, text: text.into(), wide: false }).collect();
            }
            Program::new(image, analysis)
        };
        for machine in [Machine::X86_64, Machine::X86] {
            // The place of each paired function among those of its build, and why it is paired.
            let paired = |before, after| diff(&build(machine, before), &build(machine, after)).pairs.iter().map(|pair| (pair.old / 0x20, pair.new / 0x20, pair.evidence)).collect::<Vec<_>>();
            let before = [(10, "dh"), (20, "dhx"), (30, "rsa")];
            // Ten lines more before them give each the number the next one had. One is new, so that
            // their order does not pair them.
            assert_eq!(paired(&before, &[(20, "dh"), (30, "dhx"), (40, "rsa"), (50, "ec")]), [(0, 0, Evidence::Texts), (1, 1, Evidence::Texts), (2, 2, Evidence::Texts)]);
            // The linker put two the other way round.
            assert_eq!(paired(&before, &[(20, "dhx"), (10, "dh"), (30, "rsa")]), [(0, 1, Evidence::Body), (1, 0, Evidence::Body), (2, 2, Evidence::Body)]);
            // The text of one changed and its line did not, one is gone and one is new.
            assert_eq!(paired(&before, &[(40, "ec"), (10, "dh: bad"), (30, "rsa")]), [(0, 1, Evidence::Body), (2, 2, Evidence::Body)]);
        }
    }

    #[test]
    fn a_function_left_over_is_paired_by_instructions_no_other_has() {
        // Each word is a function: that instruction as often as given, and `bx lr`. Nothing calls
        // them, so only their code and their order can pair them.
        let build = |times: usize, words: &[u32]| {
            let code = words.iter().flat_map(|&word| std::iter::repeat_n(word, times).chain([0xE12F_FF1E]).flat_map(u32::to_le_bytes)).collect();
            let Program { image, mut analysis, .. } = program(Machine::Arm, code);
            let main = analysis.functions[0].clone();
            let size = times as u64 * 4 + 4;
            analysis.functions = (0..words.len() as u64).map(|index| AnalyzedFunction { addr: index * size, ranges: vec![(index * size, index * size + size)], name: None, ..main.clone() }).collect();
            Program::new(image, analysis)
        };
        // The place of each paired function among those of its build, and why it is paired.
        let paired = |times: usize, before: &[u32], after: &[u32]| -> Vec<(u64, u64, Evidence)> {
            let size = times as u64 * 4 + 4;
            diff(&build(times, before), &build(times, after)).pairs.iter().map(|pair| (pair.old / size, pair.new / size, pair.evidence)).collect()
        };
        // mov r0, #n; add r0, r0, #n; and sub r0, r0, #n.
        let (mov, add, sub) = (0xE3A0_0000, 0xE280_0000, 0xE240_0000);
        assert_eq!(paired(5, &[mov | 1], &[add | 1, mov | 2]), [(0, 1, Evidence::Shape)]);
        // Two instructions are too few to go by.
        assert_eq!(paired(1, &[mov | 1], &[add | 1, mov | 2]), []);
        // Another function has them too, though that one is paired.
        assert_eq!(paired(5, &[mov | 9, mov | 1], &[add | 1, mov | 9, mov | 2, sub | 1]), [(0, 1, Evidence::Body)]);
        // Where both builds have as many, their order goes before their instructions.
        assert_eq!(paired(5, &[mov | 1, add | 1], &[add | 2, mov | 2]), [(0, 0, Evidence::Order), (1, 1, Evidence::Order)]);
    }

    #[test]
    fn only_functions_paired_by_name_say_which_variable_is_which() {
        // Two source files, each with a static `count`, a static function that reads it and calls
        // another that reads it, and a named one that sets it. The linker of the later build put
        // the static ones, alike but for the variable, the other way round.
        let build = |counts: [u64; 2], extra: &[Option<&str>]| {
            let names: Vec<_> = [None, None, Some("set_a"), None, None].iter().chain(extra).chain(&[Some("set_b")]).copied().collect();
            // mov eax, [rip]; ret
            let Program { mut image, mut analysis, .. } = program(Machine::X86_64, [0x8B, 5, 0, 0, 0, 0, 0xC3, 0xCC].repeat(names.len()));
            let main = analysis.functions[0].clone();
            let last = names.len() as u64 * 8 - 8;
            analysis.functions = names.into_iter().zip((0..).step_by(8)).map(|(name, addr)| AnalyzedFunction { addr, ranges: vec![(addr, addr + 7)], name: name.map(Into::into), ..main.clone() }).collect();
            analysis.calls = [(0, 0x18), (8, 0x20)].map(|(at, to)| CallSite { at, target: CallTarget::Function(to), noreturn: false, tail: false, conditional: false }).to_vec();
            image.symbol_names.extend([(0x100, "count".into()), (0x104, "count".into())]);
            analysis.data_refs = [(0, counts[0]), (8, counts[1]), (0x10, 0x100), (0x18, counts[0]), (0x20, counts[1]), (last, 0x104)].map(|(from, to)| DataRef { from, to, access: true }).to_vec();
            Program::new(image, analysis)
        };
        // One function more among those called, so that their order does not pair them.
        let found = diff(&build([0x100, 0x104], &[]), &build([0x104, 0x100], &[None]));
        assert_eq!([0, 1, 3, 4].map(|index| found.pairs[index].evidence), [Evidence::Order, Evidence::Order, Evidence::Callee, Evidence::Callee]);
        assert_eq!(found.switched, BTreeMap::new());
    }

    #[test]
    fn a_call_from_a_fragment_of_a_fragment_pairs_its_callee() {
        // main calls 0x10, a fragment of 0x20 that owns the fragment 0x30, which calls 0x40.
        // 0x40 is also called by 0x50, which nothing pairs, and 8051 code is not hashed, so only
        // the call from the fragment can pair 0x40.
        let function = |addr: u64, name: Option<&str>, fragment_of| AnalyzedFunction { addr, ranges: vec![(addr, addr + 0x10)], noreturn: false, thunk: false, origin: Default::default(), name: name.map(Into::into), fragment_of, runs_on: None };
        let call = |at, to| CallSite { at, target: CallTarget::Function(to), noreturn: false, tail: false, conditional: false };
        let side = || {
            let Program { image, mut analysis, .. } = program(Machine::I8051, vec![0; 0x60]);
            analysis.functions = vec![function(0, Some("main"), None), function(0x10, None, Some(0x20)), function(0x20, None, None), function(0x30, None, Some(0x10)), function(0x40, None, None), function(0x50, None, None)];
            analysis.calls = vec![call(0, 0x10), call(0x30, 0x40), call(0x50, 0x40)];
            Program::new(image, analysis)
        };
        let found = diff(&side(), &side());
        assert_eq!(found.pairs.iter().find(|pair| pair.old == 0x40).map(|pair| (pair.new, pair.evidence)), Some((0x40, Evidence::Callee)));
    }
}
