//! An analyzed binary with the lookups that queries about it share.

use std::collections::BTreeSet;
use rustc_hash::FxHashMap;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};

use crate::Image;
use crate::cfg::Cfg;
use crate::image::Machine;
use crate::report::{Analysis, AnalyzedFunction, CallSite, CallTarget, DataRef, JumpTable, MessageSend, StringLiteral};

/// Part of a function's body.
struct Extent {
    start: u64,
    end: u64,
    /// Entry of the function it belongs to.
    owner: u64,
}

/// An image, its analysis, and indexes from addresses to the functions, calls and references
/// that involve them.
pub struct Program {
    pub image: Image,
    pub analysis: Analysis,
    /// Every range of every function, sorted by start. Ranges of different functions can
    /// overlap, because functions share exits.
    extents: Vec<Extent>,
    /// For each extent, the furthest end among it and those before it.
    reach: Vec<u64>,
    /// Every extent as `(owner, start, end)`, sorted, so a function's body is one run of it.
    by_owner: Vec<(u64, u64, u64)>,
    /// Data address to the indices in `Analysis::data_refs` that refer to it.
    refs_to: FxHashMap<u64, Vec<usize>>,
    /// Function entry or import slot to the indices in `Analysis::calls` that go there.
    calls_to: FxHashMap<u64, Vec<usize>>,
    /// Method entry to the indices in `Analysis::sends` of the message sends that only it can
    /// answer.
    sends_to: FxHashMap<u64, Vec<usize>>,
    /// Import slot to the index in `Analysis::imports` of the first import there, built when a
    /// name is first asked for, so that loading a program does not pay for it.
    import_at: OnceLock<FxHashMap<u64, usize>>,
}

/// The address a call or tail call goes to: a function entry or an import slot.
fn target_addr(target: CallTarget) -> u64 {
    match target {
        CallTarget::Function(addr) | CallTarget::Import(addr) => addr,
    }
}

/// What a listing is narrowed by: a regular expression matched anywhere in the text, ignoring
/// case, or the text as it is written. `chr() arg` is a valid expression that finds only
/// "chr arg", and `c++` is not one at all; both also find what they spell. `a\|b` finds either, as
/// it does in `grep`.
pub struct Pattern(regex::Regex);

/// `pattern` with each `\|` as `|`. The second backslash of `\\|` belongs to the first.
fn either_of(pattern: &str) -> String {
    let mut out = String::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match (c, chars.as_str().chars().next()) {
            ('\\', Some('|')) => {}
            ('\\', Some(_)) => out.extend([c].into_iter().chain(chars.next())),
            _ => out.push(c),
        }
    }
    out
}

impl Pattern {
    pub fn new(pattern: &str) -> Pattern {
        let build = |source: &str| regex::RegexBuilder::new(source).case_insensitive(true).build();
        let written = regex::escape(pattern);
        // `operator\|\|` has nothing on one side, which would match everything: it means itself.
        let empty = |source: &str| build(source).is_ok_and(|regex| regex.is_match(""));
        let either = Some(either_of(pattern)).filter(|either| either == pattern || !empty(either)).unwrap_or_else(|| pattern.into());
        Pattern(build(&format!("(?:{either})|{written}")).or_else(|_| build(&written)).expect("an escaped pattern is valid"))
    }

    pub fn matches(&self, text: &str) -> bool {
        self.0.is_match(text)
    }
}

/// Whether `text` matches `pattern`. No pattern matches everything.
pub fn matches(text: &str, pattern: Option<&Pattern>) -> bool {
    pattern.is_none_or(|pattern| pattern.matches(text))
}

/// Reads an address in hex, with or without `0x`. Also takes the names the decompiler prints
/// for unnamed functions, `func_0x401000` and Ghidra's `FUN_00401000`.
pub fn parse_addr(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = ["func_0x", "FUN_", "0x", "0X"].iter().find_map(|prefix| text.strip_prefix(prefix)).unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}

impl Program {
    /// Loads and analyzes the binary at `path`.
    pub fn load(path: &Path) -> Result<Program> {
        let image = Image::load(path)?;
        let analysis = crate::analyze(&image);
        Ok(Program::new(image, analysis))
    }

    pub fn new(image: Image, analysis: Analysis) -> Program {
        // A fragment is a piece of its owner, whether or not the owner's ranges list it.
        let mut by_owner: Vec<(u64, u64, u64)> = analysis
            .functions
            .iter()
            .flat_map(|f| f.ranges.iter().map(move |&(start, end)| (f.fragment_of.unwrap_or(f.addr), start, end)))
            .collect();
        // The functions come by address, so both lists are long runs in order, which only the
        // stable sort makes use of.
        by_owner.sort();
        by_owner.dedup();
        let mut extents: Vec<(u64, u64, u64)> = by_owner.iter().map(|&(owner, start, end)| (start, end, owner)).collect();
        extents.sort();
        let extents: Vec<Extent> = extents.into_iter().map(|(start, end, owner)| Extent { start, end, owner }).collect();
        let reach = extents
            .iter()
            .scan(0, |furthest, extent| {
                *furthest = extent.end.max(*furthest);
                Some(*furthest)
            })
            .collect();

        let mut refs_to: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        for (index, reference) in analysis.data_refs.iter().enumerate() {
            refs_to.entry(reference.to).or_default().push(index);
        }
        let mut calls_to: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        for (index, call) in analysis.calls.iter().enumerate() {
            calls_to.entry(target_addr(call.target)).or_default().push(index);
        }
        let mut sends_to: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        for (index, send) in analysis.sends.iter().enumerate() {
            if let Some(method) = send.implementation {
                sends_to.entry(method).or_default().push(index);
            }
        }
        Program { image, analysis, extents, reach, by_owner, refs_to, calls_to, sends_to, import_at: OnceLock::new() }
    }

    /// The function entered at `entry`, if it is one in its own right and not a fragment.
    pub fn function(&self, entry: u64) -> Option<&AnalyzedFunction> {
        let functions = &self.analysis.functions;
        let index = functions.binary_search_by_key(&entry, |f| f.addr).ok()?;
        Some(&functions[index]).filter(|f| f.fragment_of.is_none())
    }

    /// Functions in their own right, sorted by address.
    pub fn functions(&self) -> impl Iterator<Item = &AnalyzedFunction> {
        self.analysis.functions.iter().filter(|f| f.fragment_of.is_none())
    }

    /// Entries of the functions whose body contains `addr`, sorted. More than one when the
    /// address is in an exit that functions share.
    pub fn owners(&self, addr: u64) -> Vec<u64> {
        let mut index = self.extents.partition_point(|extent| extent.start <= addr);
        let mut owners = Vec::new();
        while index > 0 && self.reach[index - 1] > addr {
            index -= 1;
            if self.extents[index].end > addr {
                owners.push(self.extents[index].owner);
            }
        }
        owners.sort_unstable();
        owners.dedup();
        owners
    }

    /// The instructions that load the word of a literal pool at `addr`, each with the
    /// `[start, end)` it loads. None when `addr` is in a function's code.
    pub fn pool_loads(&self, addr: u64) -> Vec<(u64, (u64, u64))> {
        /// Further than a PC-relative load of 32-bit ARM reaches from its own address.
        const REACH: u64 = 4096 + 8;
        if !matches!(self.image.machine, Machine::Arm | Machine::Thumb) || !self.image.is_code(addr) || !self.owners(addr).is_empty() {
            return Vec::new();
        }
        let first = self.reach.partition_point(|&end| end.saturating_add(REACH) <= addr);
        let last = self.extents.partition_point(|extent| extent.start <= addr.saturating_add(REACH));
        // Functions that share code each have an extent of it.
        let mut code: Vec<(u64, u64)> = self.extents[first..last].iter().map(|extent| (extent.start, extent.end)).collect();
        code.dedup();
        let mut loads = crate::cfg::literal_loads(&self.image, &code, addr);
        loads.sort_unstable();
        loads.dedup();
        loads
    }

    /// The jump tables among the code that hold `addr`, each with the entry it is in, counted from
    /// 0. Several jumps may read one table. For a byte of the table of indexes that MSVC puts right
    /// after a jump table, that jump table with the entry the byte names. No entry of a jump table when
    /// `addr` is in a function's code.
    pub fn table_entries(&self, addr: u64) -> Vec<(&JumpTable, usize)> {
        let mut tables: Vec<_> = self.analysis.jump_tables.iter().filter_map(|table| Some((table, table.entry_at(addr)?))).collect();
        // Asked last: few addresses are in a table, and `owners` may go over many functions.
        if !tables.is_empty() && (!self.image.is_code(addr) || !self.owners(addr).is_empty()) {
            tables.clear();
        }
        if tables.is_empty() {
            tables.extend(self.index_byte(addr));
        }
        tables
    }

    /// The jump table that the bytes up to `addr` hold indexes into, and the index at `addr`. In
    /// 64-bit code the analysis has those bytes for code of the function.
    fn index_byte(&self, addr: u64) -> Option<(&JumpTable, usize)> {
        if !matches!(self.image.machine, Machine::X86 | Machine::X86_64) || !self.image.is_code(addr) {
            return None;
        }
        let table = self.analysis.jump_tables.iter().filter(|table| table.end() <= addr).max_by_key(|table| table.end())?;
        let indexes = self.image.bytes_from(table.end())?.get(..=(addr - table.end()) as usize)?;
        if indexes.iter().any(|&index| usize::from(index) >= table.order.len()) {
            return None;
        }
        let graph = crate::cfg::cfg(&self.image, &self.analysis, &self.body(*self.owners(table.jump).first()?));
        (self.index_bytes(&graph, table)? == table.end()).then_some((table, usize::from(*indexes.last()?)))
    }

    /// The table of bytes that a switch of the function with the blocks `graph` reads its index
    /// into `table` from, as MSVC compiles one with few targets for its cases.
    pub fn index_bytes(&self, graph: &Cfg, table: &JumpTable) -> Option<u64> {
        let block = graph.blocks.iter().find(|block| (block.start..block.end).contains(&table.jump))?;
        crate::x86::index_bytes(&self.image, block.start, table)
    }

    /// The body of the function at `entry` as `[start, end)` ranges, sorted: its own ranges and
    /// those of its fragments.
    pub fn body(&self, entry: u64) -> Vec<(u64, u64)> {
        let first = self.by_owner.partition_point(|&(owner, ..)| owner < entry);
        self.by_owner[first..].iter().take_while(|&&(owner, ..)| owner == entry).map(|&(_, start, end)| (start, end)).collect()
    }

    /// Bytes of code per function entry.
    pub fn sizes(&self) -> FxHashMap<u64, u64> {
        let mut sizes = FxHashMap::default();
        for extent in &self.extents {
            *sizes.entry(extent.owner).or_default() += extent.end - extent.start;
        }
        sizes
    }

    /// A function as `address` or `address(name)`.
    pub fn label(&self, entry: u64) -> String {
        match self.function(entry).and_then(|f| f.name.as_ref()) {
            Some(name) => format!("{entry:#x}({name})"),
            None => format!("{entry:#x}"),
        }
    }

    /// The function that the one at `entry` does nothing but jump to, after a landing pad or none,
    /// as an entry of the jump tables of Clang's CFI does: what a pointer to that entry stands for.
    pub fn behind(&self, entry: u64) -> Option<u64> {
        const BTI_C: [u8; 4] = [0x5f, 0x24, 0x03, 0xd5];
        let function = self.function(entry)?;
        let &[(start, end)] = function.ranges.as_slice() else { return None };
        let lands = self.image.machine == Machine::Aarch64 && end - start == 8 && self.image.bytes_from(start).is_some_and(|bytes| bytes.starts_with(&BTI_C));
        if !function.thunk && !lands {
            return None;
        }
        let calls = &self.analysis.calls;
        calls[calls.partition_point(|call| call.at < start)..].iter().take_while(|call| call.at < end).find_map(|call| match call.target {
            CallTarget::Function(target) if call.tail && target != entry => Some(target),
            _ => None,
        })
    }

    /// The functions containing an instruction, as labels; `?` if none does.
    pub fn site_label(&self, site: u64) -> String {
        let owners = self.owners(site);
        if owners.is_empty() { "?".into() } else { owners.iter().map(|&entry| self.label(entry)).collect::<Vec<_>>().join(" ") }
    }

    /// Distinct functions containing the given instruction addresses.
    pub fn users(&self, sites: impl Iterator<Item = u64>) -> BTreeSet<u64> {
        sites.flat_map(|site| self.owners(site)).collect()
    }

    pub fn import_name(&self, slot: u64) -> Option<&str> {
        let at = self.import_at.get_or_init(|| self.analysis.imports.iter().enumerate().rev().map(|(index, import)| (import.slot, index)).collect());
        at.get(&slot).map(|&index| self.analysis.imports[index].name.as_str()).or_else(|| self.image.import_slots.get(&slot).map(String::as_str))
    }

    pub fn string_at(&self, addr: u64) -> Option<&StringLiteral> {
        let strings = &self.analysis.strings;
        strings.binary_search_by_key(&addr, |s| s.addr).ok().map(|index| &strings[index])
    }

    /// Calls and tail calls that go to the function or import slot at `target`.
    pub fn calls_to(&self, target: u64) -> impl Iterator<Item = &CallSite> {
        self.call_indices_to(target).iter().map(|&index| &self.analysis.calls[index])
    }

    /// Indices in `Analysis::calls` of [`Program::calls_to`], in address order, for a caller that
    /// picks some of the many calls a function can have without going through them all.
    pub fn call_indices_to(&self, target: u64) -> &[usize] {
        self.calls_to.get(&target).map_or(&[], Vec::as_slice)
    }

    /// Message sends whose selector only the method at `method` implements in this image.
    pub fn sends_to(&self, method: u64) -> impl Iterator<Item = &MessageSend> {
        self.sends_to.get(&method).into_iter().flatten().map(|&index| &self.analysis.sends[index])
    }

    /// The instructions that reach the function at `entry`: calls, tail calls, and message sends
    /// that only it can answer.
    pub fn sites_reaching(&self, entry: u64) -> impl Iterator<Item = u64> {
        self.calls_to(entry).map(|call| call.at).chain(self.sends_to(entry).map(|send| send.at))
    }

    /// Instructions that refer to the data at `addr`.
    pub fn refs_to(&self, addr: u64) -> impl Iterator<Item = &DataRef> {
        self.refs_to.get(&addr).into_iter().flatten().map(|&index| &self.analysis.data_refs[index])
    }

    /// Calls made from `[start, end)`.
    pub fn calls_in(&self, start: u64, end: u64) -> impl Iterator<Item = &CallSite> {
        let calls = &self.analysis.calls;
        calls[calls.partition_point(|call| call.at < start)..].iter().take_while(move |call| call.at < end)
    }

    /// Data references made from `[start, end)`.
    pub fn refs_in(&self, start: u64, end: u64) -> impl Iterator<Item = &DataRef> {
        let refs = &self.analysis.data_refs;
        refs[refs.partition_point(|reference| reference.from < start)..].iter().take_while(move |reference| reference.from < end)
    }

    /// The entry of the function that `addr` is in. In a shared exit, the function that starts
    /// there if one does, else the first that has it.
    pub fn function_at(&self, addr: u64) -> Result<u64> {
        let owners = self.owners(addr);
        owners.iter().copied().find(|&entry| entry == addr).or_else(|| owners.first().copied()).with_context(|| format!("no function contains {addr:#x}"))
    }

    /// Whether some function is called exactly `name`, so that `name` is not to be read as an
    /// address even where it would parse as one.
    pub fn names_function(&self, name: &str) -> bool {
        self.functions().any(|f| f.name.as_deref() == Some(name))
    }

    /// The entry of the function called `name`: the only exact match, or else the only function
    /// whose name contains it. A stub that jumps to a function often carries its name, and
    /// then the function is meant. Overloads share a name, and then the function is asked for
    /// by address.
    pub fn function_named(&self, name: &str) -> Result<u64> {
        let named = || self.functions().filter_map(|f| Some((f.addr, f.name.as_deref()?)));
        let several = |found: &[(u64, &str)], how: &str| -> anyhow::Error {
            let shown: Vec<String> = found.iter().take(10).map(|&(entry, _)| self.label(entry)).collect();
            let more = if found.len() > 10 { " ..." } else { "" };
            anyhow::anyhow!("`{name}` {how} {} functions: {}{more}; ask for one by address, which `functions --pattern` lists with each one's size", found.len(), shown.join(" "))
        };
        let mut exact: Vec<(u64, &str)> = named().filter(|&(_, candidate)| candidate == name).collect();
        let bodies: Vec<(u64, &str)> = exact.iter().copied().filter(|&(entry, _)| !self.function(entry).is_some_and(|f| f.thunk)).collect();
        if !bodies.is_empty() {
            exact = bodies;
        }
        match exact.as_slice() {
            [(entry, _)] => return Ok(*entry),
            [] => {}
            found => return Err(several(found, "names")),
        }
        let lowered = name.to_lowercase();
        // Every call that gives an address comes here first and goes over every name, so one copy
        // and one searcher serve them all.
        let part = memchr::memmem::Finder::new(&lowered);
        let mut copy = String::new();
        let mut holds = |candidate: &str| {
            if !candidate.is_ascii() {
                return part.find(candidate.to_lowercase().as_bytes()).is_some();
            }
            copy.clear();
            copy.push_str(candidate);
            copy.make_ascii_lowercase();
            part.find(copy.as_bytes()).is_some()
        };
        let partial: Vec<(u64, &str)> = named().filter(|&(_, candidate)| holds(candidate)).collect();
        match partial.as_slice() {
            [(entry, _)] => Ok(*entry),
            [] => bail!("no function is named `{name}`; the `functions` tool lists the names this binary carries"),
            found => Err(several(found, "matches")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Pattern, Program};
    use crate::report::AnalyzedFunction;

    /// A program of 16-byte functions at 0, 0x10 and so on, each named and a thunk or not.
    fn program(functions: &[(&str, bool)]) -> Program {
        let layout: crate::layout::Layout = toml::from_str("machine = \"8051\"\nentry = [0]\nregion = []").unwrap();
        let section = crate::image::Section { name: String::new(), addr: 0, data: vec![0x22; 16 * functions.len()], file_offset: None, executable: true, writable: false };
        let image = layout.image(String::new(), vec![section], None).unwrap();
        let mut analysis = crate::analyze(&image);
        analysis.functions = functions
            .iter()
            .zip((0..).step_by(16))
            .map(|(&(name, thunk), addr)| AnalyzedFunction { addr, ranges: vec![(addr, addr + 16)], noreturn: false, thunk, origin: Default::default(), name: Some(name.into()), fragment_of: None, runs_on: None })
            .collect();
        Program::new(image, analysis)
    }

    #[test]
    fn a_name_a_stub_shares_is_its_function_and_one_overloads_share_is_asked_for_by_address() {
        let program = program(&[("Create", false), ("Create", true), ("Raycast", false), ("Raycast", false)]);
        assert_eq!(program.function_named("Create").unwrap(), 0);
        let error = program.function_named("Raycast").unwrap_err().to_string();
        assert!(error.starts_with("`Raycast` names 2 functions: 0x20(Raycast) 0x30(Raycast);"), "{error}");
        assert!(program.names_function("Raycast") && !program.names_function("Ray"));
    }

    #[test]
    fn a_part_of_a_name_in_any_case_finds_the_one_function_that_has_it() {
        let program = program(&[("Create", false), ("RayCast", false), ("ÖffneDatei", false)]);
        assert_eq!(["raycast", "YCA", "öffne", "eat"].map(|part| program.function_named(part).unwrap()), [0x10, 0x10, 0x20, 0]);
        assert!(program.function_named("at").unwrap_err().to_string().contains("matches 2 functions"));
        assert!(program.function_named("RayCasts").unwrap_err().to_string().contains("no function is named"));
    }

    #[test]
    fn a_pattern_finds_what_it_spells_as_well_as_what_it_matches() {
        assert!(Pattern::new("chr() arg").matches("chr() arg not in range(0x110000)"));
        assert!(Pattern::new("c++").matches("libc++abi"));
        assert!(Pattern::new("^xml_parse").matches("XML_ParseBuffer"));
        assert!(!Pattern::new("^xml_parse").matches("_XML_Parse"));
        let either = Pattern::new(r"malloc\|free");
        assert!(either.matches("kfree") && either.matches(r"malloc\|free") && !either.matches("realloc"));
        let operator = Pattern::new(r"operator\|\|");
        assert!(operator.matches("operator||") && !operator.matches("operator+") && !Pattern::new(r"\|").matches("free"));
        // A backslash, or `free`.
        let backslash = Pattern::new(r"\\|free");
        assert!(backslash.matches(r"C:\") && backslash.matches("kfree") && !backslash.matches("malloc|"));
    }
}
