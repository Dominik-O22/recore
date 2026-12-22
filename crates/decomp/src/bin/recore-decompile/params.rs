//! Compares the parameter counts of a corpus run, whether each function returns a value, and
//! what its parameters, its return and the globals it uses are, with the debug info of each
//! binary.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use object::Object;
use recore::image::Machine;
use recore_decomp::dwarf::{self, DebugInfo, Defined, Entry};
use recore_decomp::isolate::{FunctionRecord, Status};
use recore_decomp::types::{Base, Type, TypeId, Types};
use recore_decomp::{Kind, Shape};

use crate::report::{BinaryReport, alike};

/// Source language and build of a corpus file, from its name: `[deb__]<package>__<binary>`.
/// The `deb` binaries are distribution builds of the same packages.
fn group(binary: &str) -> String {
    let (package, build) = match binary.strip_prefix("deb__") {
        Some(rest) => (rest, " (deb)"),
        None => (binary, ""),
    };
    let language = match package.split("__").next().unwrap_or(package) {
        "ripgrep" | "fish" | "bat" | "fd" | "eza" | "hyperfine" => "Rust",
        "cmake" | "ninja" | "ninja-build" | "re2c" | "gperf" => "C++",
        "fzf" => "Go",
        _ => "C",
    };
    format!("{language}{build}")
}

/// Why a count can differ for reasons the decompiler cannot see in the machine code.
fn cause(name: &str, difference: i64) -> &'static str {
    let clone = [".isra.", ".constprop.", ".part.", ".cold", ".lto_priv."].iter().any(|marker| name.contains(marker));
    match (clone, difference < 0) {
        (true, _) => "compiler clone (.isra, .constprop, .part)",
        (false, true) => "decompiler found fewer",
        (false, false) => "decompiler found more",
    }
}

/// What the debug information says a value of type `id` is, as the machine code holds it. `None`
/// for nothing at all, for bytes it gives no type, and for a struct or union by value: that
/// arrives split among registers or on the stack as the ABI says, which the parameter count
/// already scores. Also for a float wider than a double, which the engine sizes by the 10
/// bytes x87 holds and DWARF by the 16 it is stored in, and for an array that is no `parameter`:
/// a global one is its elements, C returns none, and the reader spells a pointer to a member
/// function as one, two words wide.
fn shape(types: &Types, mut id: TypeId, parameter: bool) -> Option<Shape> {
    loop {
        let (kind, size) = match types.get(id) {
            Type::Typedef { target, .. } | Type::Alias(target) => {
                id = *target;
                continue;
            }
            Type::Base { base: Base::Float, size } if *size <= 8 => (Kind::Float, *size),
            Type::Base { base: Base::Float | Base::Unknown, .. } | Type::Void | Type::Composite { .. } => return None,
            Type::Array { .. } if !parameter => return None,
            Type::Base { size, .. } | Type::Enum { size, .. } => (Kind::Int, *size),
            // An array parameter is a pointer to its first element, and a function one a
            // pointer to the function.
            Type::Pointer(_) | Type::Array { .. } | Type::Function(_) => (Kind::Pointer, types.pointer),
        };
        return Some(Shape { kind, size: size as u32 });
    }
}

/// `found` as it is compared: the decompiler calls a value it did arithmetic on or passed along
/// `undefinedN` or an integer from one build to the next, and either reads as a number of that
/// size. Calling a number a pointer, or a pointer a number, is what the score is after.
fn comparable(found: Shape) -> Shape {
    Shape { kind: if found.kind == Kind::Unknown { Kind::Int } else { found.kind }, ..found }
}

/// What [`Typed::score`] counts.
#[derive(Default, Clone, Copy, PartialEq, Debug)]
struct Shapes {
    params: usize,
    params_matched: usize,
    returns: usize,
    returns_matched: usize,
    /// Of `params`, the pointers, and of `params_matched`. Typing every untyped value a pointer
    /// would raise these two and `params_matched` with them, so `pointers_claimed` counts the
    /// parameters the decompiler calls a pointer, right or wrong.
    pointers: usize,
    pointers_matched: usize,
    pointers_claimed: usize,
    /// Globals a function uses that the debug information gives a shape, a use each.
    globals: usize,
    globals_matched: usize,
}

impl std::ops::AddAssign for Shapes {
    fn add_assign(&mut self, other: Shapes) {
        self.params += other.params;
        self.params_matched += other.params_matched;
        self.returns += other.returns;
        self.returns_matched += other.returns_matched;
        self.pointers += other.pointers;
        self.pointers_matched += other.pointers_matched;
        self.pointers_claimed += other.pointers_claimed;
        self.globals += other.globals;
        self.globals_matched += other.globals_matched;
    }
}

fn spelled(shape: Shape) -> String {
    let kind = match shape.kind {
        Kind::Unknown | Kind::Int => "a number",
        Kind::Float => "a float",
        Kind::Pointer => "a pointer",
        Kind::Aggregate => "a struct",
    };
    format!("{kind} of {}", shape.size)
}

/// What the debug information says each function's parameters and return are, and each global.
#[derive(Default)]
struct Typed {
    machine: Option<Machine>,
    /// By address: each parameter's shape, and the return's.
    functions: BTreeMap<u64, (Vec<Option<Shape>>, Option<Shape>)>,
    /// By address, the globals that have a shape: a struct or an array has none.
    globals: BTreeMap<u64, Shape>,
}

impl Typed {
    fn load(debug: &Path) -> Result<Typed> {
        let data = std::fs::read(debug)?;
        // Reading types needs the size of a pointer and the ABI, which the instruction set
        // within 32-bit ARM does not change.
        let machine = match object::File::parse(&*data)?.architecture() {
            object::Architecture::X86_64 => Machine::X86_64,
            object::Architecture::I386 => Machine::X86,
            object::Architecture::Aarch64 => Machine::Aarch64,
            object::Architecture::Arm => Machine::Arm,
            other => anyhow::bail!("{}: no types are read for {other:?}", debug.display()),
        };
        drop(data);
        let types = dwarf::types(debug, machine)?;
        let functions = types
            .functions
            .iter()
            .filter_map(|function| match types.get(function.prototype) {
                Type::Function(prototype) if !prototype.variadic => Some((function.addr, (prototype.params.iter().map(|&(_, kind)| shape(&types, kind, true)).collect(), shape(&types, prototype.returns, false)))),
                _ => None,
            })
            .collect();
        let globals = types.globals.iter().filter_map(|global| Some((global.addr, shape(&types, global.kind, false)?))).collect();
        Ok(Typed { machine: Some(machine), functions, globals })
    }

    /// Whether `found`, what a function takes the global at `addr` for, is what the debug
    /// information declares it. `None` where it declares none there, or one without a shape.
    fn global(&self, addr: u64, found: Shape) -> Option<(Shape, bool)> {
        let expected = *self.globals.get(&addr)?;
        Some((expected, comparable(found) == expected))
    }

    /// For the function `record` is of, its parameters the decompiler has a parameter of the
    /// same shape for, and whether its return is of the right one. Parameters pair off by shape
    /// and not by position, since the decompiler lists the ones in integer registers before the
    /// ones in float registers whatever order the source has them in, so two it swapped still
    /// count. Nothing is counted for parameters where the count is wrong, which that score
    /// already says, or where the debug information gives one of them no shape: what the
    /// decompiler made of that one could pair with another. Nor for a return that only one of
    /// the two accounts has. A global counts once for each function that reads or writes it,
    /// by the widest use that function makes of it. `misses` counts what was taken for what, as `a pointer of 8 as a
    /// number of 8`: a global, a return, and a parameter where the function has one miss, so
    /// that it is plain which was which.
    fn score(&self, record: &FunctionRecord, misses: &mut BTreeMap<String, usize>) -> Shapes {
        let mut counts = Shapes::default();
        let mut miss = |what: &str, expected: Shape, found: Shape| *misses.entry(format!("{what}: {} as {}", spelled(expected), spelled(found))).or_default() += 1;
        for &(addr, found) in &record.globals {
            let Some((expected, matched)) = self.global(addr, found) else { continue };
            counts.globals += 1;
            counts.globals_matched += usize::from(matched);
            if !matched {
                miss("global", expected, comparable(found));
            }
        }
        let Some((params, returns)) = self.functions.get(&record.addr) else { return counts };
        if let Some(params) = params.iter().copied().collect::<Option<Vec<Shape>>>().filter(|params| params.len() == record.shapes.len()) {
            let mut found: Vec<Shape> = record.shapes.iter().copied().map(comparable).collect();
            counts.pointers_claimed = found.iter().filter(|found| found.kind == Kind::Pointer).count();
            let mut missed = Vec::new();
            for expected in params {
                let pointer = usize::from(expected.kind == Kind::Pointer);
                counts.params += 1;
                counts.pointers += pointer;
                match found.iter().position(|&found| found == expected) {
                    Some(at) => {
                        found.swap_remove(at);
                        counts.params_matched += 1;
                        counts.pointers_matched += pointer;
                    }
                    None => missed.push(expected),
                }
            }
            if let ([expected], [found]) = (missed.as_slice(), found.as_slice()) {
                miss("parameter", *expected, *found);
            }
        }
        if let (Some(expected), Some(found)) = (*returns, record.return_shape.map(comparable)) {
            counts.returns += 1;
            if found == expected {
                counts.returns_matched += 1;
            } else {
                miss("return", expected, found);
            }
        }
        counts
    }
}

/// The parameters DWARF lists of the functions of an arm64 binary, by whether the decompiler gives
/// the register each arrives in the name DWARF gives it. A prototype is the source's, and a
/// function the linker dropped an argument of takes the ones after it a register earlier: then
/// what the source lists and what the code does disagree, and this scores the code.
#[derive(Default, Clone, Copy, PartialEq, Debug)]
struct Arrivals {
    right: usize,
    /// The register has the name of another parameter.
    wrong: usize,
    /// It is no parameter in the C, or one the decompiler numbered.
    unnamed: usize,
    /// DWARF does not say where the parameter arrives, or it is nowhere.
    unknown: usize,
}

impl Arrivals {
    /// Of `defined`, what DWARF says a function takes, against `record`, its result.
    fn of(defined: &Defined, record: &FunctionRecord) -> Arrivals {
        // A 32-bit parameter is stored in a `w` register.
        let number = |storage: &str| storage.strip_prefix(['x', 'w'])?.parse::<u16>().ok();
        // A parameter without a name in the prototype is numbered.
        let numbered = |name: &str| name.is_empty() || name.strip_prefix("param_").is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()));
        let mut counts = Arrivals::default();
        for param in defined.params.iter().filter(|param| !param.name.is_empty()) {
            let Some(Entry::Register(register @ 0..=7) | Entry::Address(register @ 0..=7)) = param.entry else {
                counts.unknown += 1;
                continue;
            };
            let at = record.storage.iter().position(|storage| number(storage) == Some(register));
            match at.and_then(|at| record.names.get(at)).filter(|name| !numbered(name)) {
                Some(name) if *name == param.name => counts.right += 1,
                Some(_) => counts.wrong += 1,
                None => counts.unnamed += 1,
            }
        }
        counts
    }
}

impl std::ops::AddAssign for Arrivals {
    fn add_assign(&mut self, other: Arrivals) {
        self.right += other.right;
        self.wrong += other.wrong;
        self.unnamed += other.unnamed;
        self.unknown += other.unknown;
    }
}

/// Counts for one group of functions.
#[derive(Default, Clone)]
struct Tally {
    /// Functions with DWARF parameters that the run decompiled successfully.
    compared: usize,
    matched: usize,
    /// The same, of the functions in C units.
    compared_c: usize,
    matched_c: usize,
    /// Functions whose debug info says whether they return a value, and of them those the
    /// decompiler agrees with. Variadic functions count here.
    returns_compared: usize,
    returns_matched: usize,
    types: Shapes,
    arrivals: Arrivals,
    /// Functions with a parameter that arrives in a register the C names as another.
    shifted: Vec<String>,
    /// What was taken for what, as [`Typed::score`] words it.
    type_misses: BTreeMap<String, usize>,
    /// Variadic functions, which are left out of the comparison.
    variadic: usize,
    /// Functions with DWARF parameters that the run has no successful result for.
    missing: usize,
    /// `decompiler - DWARF` to number of functions.
    differences: BTreeMap<i64, usize>,
    causes: BTreeMap<&'static str, usize>,
    mismatches: Vec<String>,
}

impl Tally {
    fn add(&mut self, other: &Tally) {
        self.compared += other.compared;
        self.matched += other.matched;
        self.compared_c += other.compared_c;
        self.matched_c += other.matched_c;
        self.returns_compared += other.returns_compared;
        self.returns_matched += other.returns_matched;
        self.types += other.types;
        self.arrivals += other.arrivals;
        self.shifted.extend(other.shifted.iter().cloned());
        for (miss, count) in &other.type_misses {
            *self.type_misses.entry(miss.clone()).or_default() += count;
        }
        self.variadic += other.variadic;
        self.missing += other.missing;
        for (&difference, count) in &other.differences {
            *self.differences.entry(difference).or_default() += count;
        }
        for (&cause, count) in &other.causes {
            *self.causes.entry(cause).or_default() += count;
        }
        self.mismatches.extend(other.mismatches.iter().cloned());
    }

    fn print(&self, label: &str) {
        println!(
            "{label}: {} of {} match ({:.1}%); {} variadic skipped, {} without a result",
            self.matched,
            self.compared,
            100.0 * self.matched as f64 / self.compared.max(1) as f64,
            self.variadic,
            self.missing
        );
    }
}

fn tally(report: &BinaryReport, debug: &DebugInfo, typed: &Typed, defined: &BTreeMap<u64, Defined>) -> Tally {
    let mut tally = Tally::default();
    for record in report.functions.iter().filter(|record| record.status == Status::Ok) {
        let Some(defined) = defined.get(&record.addr) else { continue };
        let arrivals = Arrivals::of(defined, record);
        tally.arrivals += arrivals;
        if arrivals.wrong > 0 {
            tally.shifted.push(format!("{} {:#x} {}", report.name, record.addr, debug.symbols.get(&record.addr).map_or("", String::as_str)));
        }
    }
    for record in report.functions.iter().filter(|record| record.status == Status::Ok) {
        tally.types += typed.score(record, &mut tally.type_misses);
    }
    let results: BTreeMap<u64, (usize, bool)> = report.functions.iter().filter(|r| r.status == Status::Ok).map(|r| (r.addr, (r.params, r.returns_value))).collect();
    for (addr, expected) in &debug.functions {
        let Some(&(found, returns_value)) = results.get(addr) else {
            tally.missing += 1;
            continue;
        };
        if let Some(expected) = expected.returns_value {
            tally.returns_compared += 1;
            tally.returns_matched += usize::from(returns_value == expected);
        }
        // The fixed parameters of a variadic function say little about the registers it reads.
        if expected.variadic {
            tally.variadic += 1;
            continue;
        }
        let difference = found as i64 - expected.params as i64;
        tally.compared += 1;
        tally.compared_c += usize::from(expected.c);
        tally.matched_c += usize::from(expected.c && difference == 0);
        *tally.differences.entry(difference).or_default() += 1;
        if difference == 0 {
            tally.matched += 1;
        } else {
            let name = debug.symbols.get(addr).map_or("", String::as_str);
            *tally.causes.entry(cause(name, difference)).or_default() += 1;
            tally.mismatches.push(format!("{} {addr:#x} {name}: DWARF {}, decompiler {found}", report.name, expected.params));
        }
    }
    tally
}

/// The reports of a corpus run in `out_dir`, sorted.
pub fn reports(out_dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut reports: Vec<_> = std::fs::read_dir(out_dir)?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "json") && path.file_stem().is_some_and(|s| s != "summary"))
        .collect();
    reports.sort();
    Ok(reports)
}

/// Runs `work` on each of `items` on up to `jobs` threads, and collects what it returns.
fn in_parallel<T: Sync, R: Send>(items: &[T], jobs: usize, work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let results = Mutex::new(Vec::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs.max(1) {
            scope.spawn(|| {
                while let Some(item) = items.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    let result = work(item);
                    results.lock().unwrap().push(result);
                }
            });
        }
    });
    results.into_inner().unwrap()
}

pub fn compare(out_dir: &Path, debug_dir: &Path, jobs: usize, list: usize) -> Result<()> {
    let reports = reports(out_dir)?;

    // Reading DWARF dominates, so binaries are compared in parallel.
    let tallies: Mutex<BTreeMap<String, Tally>> = Mutex::new(BTreeMap::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs.max(1) {
            scope.spawn(|| {
                while let Some(path) = reports.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    let one = || -> Result<Option<(String, Tally)>> {
                        let report: BinaryReport = serde_json::from_slice(&std::fs::read(path)?).with_context(|| format!("parsing {path:?}"))?;
                        let debug_path = debug_dir.join(format!("{}.debug", report.name));
                        if !debug_path.exists() {
                            return Ok(None);
                        }
                        let typed = Typed::load(&debug_path)?;
                        // Where parameters arrive is scored for arm64 alone.
                        let defined = if typed.machine == Some(Machine::Aarch64) { dwarf::located(&debug_path, Machine::Aarch64, &[])?.functions } else { BTreeMap::new() };
                        let tally = tally(&report, &DebugInfo::load(&debug_path)?, &typed, &defined);
                        Ok(Some((report.name, tally)))
                    };
                    match one() {
                        Ok(Some((name, tally))) => drop(tallies.lock().unwrap().insert(name, tally)),
                        Ok(None) => {}
                        Err(error) => eprintln!("{}: {error:#}", path.display()),
                    }
                }
            });
        }
    });
    let tallies = tallies.into_inner().unwrap();

    let mut total = Tally::default();
    let mut groups: BTreeMap<String, Tally> = BTreeMap::new();
    for (name, tally) in &tallies {
        total.add(tally);
        groups.entry(group(name)).or_default().add(tally);
    }
    total.print(&format!("{} binaries with debug info", tallies.len()));
    println!("of them in C units: {} of {} match ({:.1}%)", total.matched_c, total.compared_c, 100.0 * total.matched_c as f64 / total.compared_c.max(1) as f64);
    println!("returns a value or not: {} of {} match ({:.1}%)", total.returns_matched, total.returns_compared, 100.0 * total.returns_matched as f64 / total.returns_compared.max(1) as f64);
    let Shapes { params, params_matched, returns, returns_matched, pointers, pointers_matched, pointers_claimed, globals, globals_matched } = total.types;
    println!("parameter types, a number, a float or a pointer of the size: {params_matched} of {params} match ({:.1}%)", 100.0 * params_matched as f64 / params.max(1) as f64);
    println!("return types: {returns_matched} of {returns} match ({:.1}%)", 100.0 * returns_matched as f64 / returns.max(1) as f64);
    println!("of the parameters, pointers: {pointers_matched} of {pointers} match ({:.1}%), and the decompiler calls {pointers_claimed} one", 100.0 * pointers_matched as f64 / pointers.max(1) as f64);
    println!("global types, a use in each function: {globals_matched} of {globals} match ({:.1}%)", 100.0 * globals_matched as f64 / globals.max(1) as f64);
    let Arrivals { right, wrong, unnamed, unknown } = total.arrivals;
    println!("arm64 parameters by the register they arrive in: {right} named as DWARF names them, {wrong} named as another in {} functions, {unnamed} without a name; {unknown} whose register the DWARF does not say or this does not read", total.shifted.len());
    for (group, tally) in &groups {
        tally.print(group);
    }
    let mut misses: Vec<(&String, &usize)> = total.type_misses.iter().collect();
    misses.sort_by_key(|&(_, &count)| std::cmp::Reverse(count));
    println!("types taken for another, the most often:");
    for (miss, count) in misses.iter().take(10) {
        println!("  {count} {miss}");
    }
    println!("decompiler minus DWARF: {:?}", total.differences);
    println!("mismatches: {:?}", total.causes);
    for (group, tally) in &groups {
        println!("  {group}: {:?}", tally.causes);
    }
    println!("lowest match rates:");
    let mut worst: Vec<(&String, &Tally)> = tallies.iter().filter(|(_, t)| t.compared >= 50).collect();
    worst.sort_by(|a, b| (a.1.matched * b.1.compared).cmp(&(b.1.matched * a.1.compared)));
    for (name, tally) in worst.iter().take(8) {
        tally.print(&format!("  {name}"));
    }
    // An even sample across the corpus, since the list is sorted by binary.
    for line in total.mismatches.iter().step_by((total.mismatches.len() / list.max(1)).max(1)).take(list) {
        println!("  {line}");
    }
    for line in total.shifted.iter().step_by((total.shifted.len() / list.max(1)).max(1)).take(list) {
        println!("  named as another: {line}");
    }
    Ok(())
}

/// The counts [`against`] holds a run to, each with whether more of it is better and what it is
/// counted in: a function, or a function's use of a global.
const MEASURES: [(&str, bool, &str); 8] = [
    ("parameter counts right", true, "function"),
    ("returns a value or not right", true, "function"),
    ("failed, crashed or hung", false, "function"),
    ("parameter types right", true, "function"),
    ("return types right", true, "function"),
    // What keeps typing every untyped value a pointer from passing for better types.
    ("parameters wrongly called a pointer", false, "function"),
    ("global types right", true, "use of a global"),
    ("globals wrongly called a pointer", false, "use of a global"),
];

/// A measure's count in one function in the base and in the head, or in one use of a global.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Unit {
    function: u64,
    base: usize,
    head: usize,
}

/// One binary's [`MEASURES`], each unit by unit, over the functions that both runs decompiled.
/// A total is the sum of its units.
type Units = [Vec<Unit>; 8];

/// A binary's name, its [`MEASURES`], and what [`counted`] compared.
type Compared = (String, Units, [usize; 4]);

/// The functions that reached the time limit in `head` and took `base` less than a tenth of it. A
/// busy machine was measured to make a function take up to 5 times as long, so these hang for the
/// change and not for the load, on which any other timeout can depend.
fn hung(base: &BinaryReport, head: &BinaryReport) -> Vec<u64> {
    let finished: BTreeMap<u64, f64> = base.functions.iter().filter(|r| r.status == Status::Ok).map(|r| (r.addr, r.ms)).collect();
    head.functions.iter().filter(|r| r.status == Status::Timeout && finished.get(&r.addr).is_some_and(|ms| ms * 10.0 < r.ms)).map(|r| r.addr).collect()
}

/// The [`MEASURES`] of `base` and of `head`, two runs of the same functions of one binary, and
/// how many functions have their parameters' types scored in both, how many uses of a global,
/// and how many functions each run left out of every count for the load: those that reached
/// the time limit, and those whose worker had lost a child the other run's had not.
fn counted(base: &BinaryReport, head: &BinaryReport, debug: &DebugInfo, typed: &Typed) -> (Units, [usize; 4]) {
    // Neither a function that timed out nor one decompiled after a timeout lost its worker what
    // the other run's still knew: either depends on the load, not on the change.
    let by_address = |report: &'_ BinaryReport| -> BTreeMap<u64, usize> { report.functions.iter().enumerate().map(|(index, r)| (r.addr, index)).collect() };
    let (base_index, head_index) = (by_address(base), by_address(head));
    let unlike: BTreeSet<u64> = base.functions.iter().filter(|r| head_index.get(&r.addr).is_some_and(|&index| !alike(r, &head.functions[index]))).map(|r| r.addr).collect();
    let compared = |r: &FunctionRecord| r.status == Status::Ok && !r.after_failure && !unlike.contains(&r.addr);
    let ok = |report: &BinaryReport| -> BTreeMap<u64, (usize, bool)> { report.functions.iter().filter(|r| compared(r)).map(|r| (r.addr, (r.params, r.returns_value))).collect() };
    let (base_ok, head_ok) = (ok(base), ok(head));
    let mut units = Units::default();
    // Over every function: a decompiler that starts to fail drops functions from the ones both
    // runs finished.
    let (base_failed, mut head_failed) = (base.failed(), head.failed());
    head_failed.extend(hung(base, head));
    for &function in base_failed.union(&head_failed) {
        units[2].push(Unit { function, base: usize::from(base_failed.contains(&function)), head: usize::from(head_failed.contains(&function)) });
    }
    // Types count where both runs have them scored: a function whose parameter count one run
    // got wrong has no parameters scored in that run, and a build from before shapes were
    // recorded has none scored at all. Its wrong pointers would otherwise read as new ones.
    let scored = |report: &BinaryReport| -> BTreeMap<u64, Shapes> { report.functions.iter().filter(|r| compared(r)).map(|r| (r.addr, typed.score(r, &mut BTreeMap::new()))).collect() };
    let (base_scored, head_scored) = (scored(base), scored(head));
    let mut typed_in_both = 0;
    for (&function, base_shapes) in &base_scored {
        let Some(head_shapes) = head_scored.get(&function) else { continue };
        if base_shapes.params > 0 && head_shapes.params > 0 {
            typed_in_both += 1;
            units[3].push(Unit { function, base: base_shapes.params_matched, head: head_shapes.params_matched });
            let wrong_pointers = |shapes: &Shapes| shapes.pointers_claimed - shapes.pointers_matched;
            units[5].push(Unit { function, base: wrong_pointers(base_shapes), head: wrong_pointers(head_shapes) });
        }
        if base_shapes.returns > 0 && head_shapes.returns > 0 {
            units[4].push(Unit { function, base: base_shapes.returns_matched, head: head_shapes.returns_matched });
        }
    }
    // A global counts where both runs have the function use it: one a run no longer reads, or
    // that a build from before they were recorded does not list, is no type gone wrong.
    let uses = |report: &'_ BinaryReport| -> BTreeMap<(u64, u64), Shape> { report.functions.iter().filter(|r| compared(r)).flat_map(|r| r.globals.iter().map(|&(addr, shape)| ((r.addr, addr), shape))).collect() };
    let (base_uses, head_uses) = (uses(base), uses(head));
    let mut globals_in_both = 0;
    for (&(function, addr), &base_shape) in &base_uses {
        let (Some(&head_shape), Some(_)) = (head_uses.get(&(function, addr)), typed.global(addr, base_shape)) else { continue };
        globals_in_both += 1;
        let matched = |found: Shape| typed.global(addr, found).is_some_and(|(_, matched)| matched);
        let wrong_pointer = |found: Shape| found.kind == Kind::Pointer && !matched(found);
        units[6].push(Unit { function, base: usize::from(matched(base_shape)), head: usize::from(matched(head_shape)) });
        units[7].push(Unit { function, base: usize::from(wrong_pointer(base_shape)), head: usize::from(wrong_pointer(head_shape)) });
    }
    for (&function, expected) in &debug.functions {
        // A function that timed out in one run says nothing about the other.
        let (Some(&(base_params, base_returns)), Some(&(head_params, head_returns))) = (base_ok.get(&function), head_ok.get(&function)) else { continue };
        let params = |params: usize| usize::from(!expected.variadic && params == expected.params);
        let returns = |returns_value: bool| usize::from(expected.returns_value == Some(returns_value));
        units[0].push(Unit { function, base: params(base_params), head: params(head_params) });
        units[1].push(Unit { function, base: returns(base_returns), head: returns(head_returns) });
    }
    // One whose workers lost different children counts for the run that lost one the other did not.
    let left_out = |report: &BinaryReport, other: &BinaryReport, index: &BTreeMap<u64, usize>| {
        let lost_more = |r: &FunctionRecord| index.get(&r.addr).is_some_and(|&index| r.without.iter().any(|addr| !other.functions[index].without.contains(addr)));
        report.functions.iter().filter(|r| r.status == Status::Timeout || (r.status == Status::Ok && (r.after_failure || lost_more(r)))).count()
    };
    (units, [typed_in_both, globals_in_both, left_out(base, head, &head_index), left_out(head, base, &base_index)])
}

/// How the measure `index` of [`MEASURES`] moved over `binaries`: its total in the base and in
/// the head, and the lines that say so, none where no unit moved. Besides the total and the
/// binaries it moved in, they say in how many units it got better and in how many worse, with
/// the first of those that got worse, so that a gain elsewhere in the same binary hides no loss.
fn moved(binaries: &[Compared], index: usize) -> (usize, usize, Vec<String>) {
    let (measure, more_is_better, unit) = MEASURES[index];
    let totals = |units: &[Unit]| units.iter().fold((0, 0), |(base, head), unit| (base + unit.base, head + unit.head));
    let per_binary: Vec<(&str, usize, usize)> = binaries.iter().map(|(name, units, _)| (name.as_str(), totals(&units[index]))).map(|(name, (base, head))| (name, base, head)).collect();
    let (base, head) = per_binary.iter().fold((0, 0), |(base, head), &(_, b, h)| (base + b, head + h));
    let changed: Vec<(&str, &Unit)> = binaries.iter().flat_map(|(name, units, _)| units[index].iter().filter(|unit| unit.base != unit.head).map(move |unit| (name.as_str(), unit))).collect();
    if changed.is_empty() {
        return (base, head, Vec::new());
    }
    let (better, worse): (Vec<_>, Vec<_>) = changed.into_iter().partition(|(_, unit)| (unit.head > unit.base) == more_is_better);
    let label = if base == head {
        "even"
    } else if (head > base) == more_is_better {
        "better"
    } else {
        "worse"
    };
    let mut lines = vec![format!("  {label:<7} {measure:<30} {base} -> {head} ({:+})", head as i64 - base as i64)];
    for gained in [true, false] {
        let moved: Vec<(&str, usize)> = per_binary.iter().filter(|&&(_, b, h)| (h > b) == gained && h != b).map(|&(name, b, h)| (name, h.abs_diff(b))).collect();
        if !moved.is_empty() {
            let total: usize = moved.iter().map(|m| m.1).sum();
            let list: Vec<String> = moved.iter().take(8).map(|(name, count)| format!("{name} {count}")).collect();
            lines.push(format!("            {} {total} in {} binaries ({})", if gained { "gained" } else { "lost  " }, moved.len(), list.join(", ")));
        }
    }
    let mut named: Vec<String> = worse.iter().take(8).map(|(name, unit)| format!("{name} {:#x}", unit.function)).collect();
    if worse.len() > named.len() {
        named.push("...".into());
    }
    let named = if named.is_empty() { String::new() } else { format!(" ({})", named.join(", ")) };
    lines.push(format!("            by {unit}: {} better, {} worse{named}", better.len(), worse.len()));
    (base, head, lines)
}

/// Prints each of [`MEASURES`] that moved from the corpus run in `base_dir` to the one in
/// `head_dir`, over the functions both decompiled, with the binaries it moved in and how many
/// functions it got better and worse in, as [`moved`] words it. Fails when the head has no report
/// of a binary the base has one of, when the decompiler failed on more functions, or when more than
/// 5% more of them are left out, and otherwise with exit status 3 when a measure got worse, each printed as a `Worse:` line, after a `Left out:` line with how many functions each
/// run left out for the load. The run is named `<corpus>/<run>` after the directory that holds
/// `debug_dir` and after `head_dir`.
pub fn against(base_dir: &Path, head_dir: &Path, debug_dir: &Path, jobs: usize) -> Result<()> {
    let reports = reports(head_dir)?;
    let missing: Vec<String> = self::reports(base_dir)?.iter().filter_map(|path| path.file_name()).filter(|name| !head_dir.join(name).exists()).map(|name| name.to_string_lossy().into_owned()).collect();
    anyhow::ensure!(missing.is_empty(), "{} has no {}, which {} has", head_dir.display(), missing.join(", "), base_dir.display());
    let read = |path: &Path| -> Result<BinaryReport> { serde_json::from_slice(&std::fs::read(path)?).with_context(|| format!("parsing {path:?}")) };
    let functions = std::sync::atomic::AtomicUsize::new(0);
    let mut binaries: Vec<Compared> = in_parallel(&reports, jobs, |path| -> Result<Option<Compared>> {
        let head = read(path)?;
        let base_path = base_dir.join(path.file_name().context("no file name")?);
        let debug_path = debug_dir.join(format!("{}.debug", head.name));
        if !base_path.exists() || !debug_path.exists() {
            return Ok(None);
        }
        functions.fetch_add(head.functions.len(), std::sync::atomic::Ordering::Relaxed);
        let (units, both) = counted(&read(&base_path)?, &head, &DebugInfo::load(&debug_path)?, &Typed::load(&debug_path)?);
        Ok(Some((head.name, units, both)))
    })
    .into_iter()
    .collect::<Result<Vec<_>>>()?
    .into_iter()
    .flatten()
    .collect();
    binaries.sort_by(|a, b| a.0.cmp(&b.0));
    // A base from before shapes were recorded has none, and then no type count can move.
    let both = |index: usize| binaries.iter().map(|binary| binary.2[index]).sum::<usize>();
    println!("  parameter types compared in {} functions, global types in {} uses", both(0), both(1));
    // A head that hangs on a callee leaves the rest of the shard out of the comparison, and a slower
    // one more functions at the time limit, so many more left out here than in the base can hide
    // what changed. One timeout leaves out up to a shard of 25, which has come to 1% of a corpus by
    // the load alone. So a sample can pass with a callee outside it that hangs. A whole run has few
    // outside it, those the debug file does not list.
    let left_out = format!("for a timeout or after a lost worker, {} in the base and {} here", both(2), both(3));
    if both(2) + both(3) > 0 {
        println!("  left out {left_out}");
    }

    let mut worse = Vec::new();
    for (index, &(measure, more_is_better, _)) in MEASURES.iter().enumerate() {
        let (base, head, lines) = moved(&binaries, index);
        for line in lines {
            println!("{line}");
        }
        if base != head && (head > base) != more_is_better {
            worse.push((measure, base, head));
        }
    }
    let enough = both(3) * 20 <= both(2) * 20 + functions.into_inner();
    if worse.is_empty() && enough {
        if binaries.iter().all(|(_, units, _)| units.iter().flatten().all(|unit| unit.base == unit.head)) {
            println!("  no count changed");
        }
        return Ok(());
    }
    let measures: Vec<&str> = worse.iter().map(|w| w.0).collect();
    let fails = format!("{} is worse than {}: {}", head_dir.display(), base_dir.display(), measures.join(", "));
    // In the form `recore-corpus compare` prints a loss, which a line of bench/accepted-losses.txt names.
    let name = |path: &Path| path.file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let run = format!("{}/{}", debug_dir.parent().map(name).unwrap_or_default(), name(head_dir));
    // Beside each loss, so that whoever accepts one sees whether timeouts are behind it.
    println!("Left out: {run} {left_out}");
    for (measure, base, head) in worse {
        println!("Worse: {run} {measure} {base} -> {head} ({:+})", head as i64 - base as i64);
    }
    // A decompiler that fails on more functions is broken, not a knock-on of a right change, and
    // the functions it failed on drop out of every other count.
    anyhow::ensure!(!measures.contains(&FAILED), fails);
    anyhow::ensure!(enough, "{} leaves out too many functions to compare, {left_out}", head_dir.display());
    eprintln!("{fails}");
    std::process::exit(LOSSES_ONLY)
}

/// The measure of functions the decompiler failed, crashed or hung on, which no `Worse:` line accepts.
const FAILED: &str = MEASURES[2].0;

/// The exit status of a comparison whose only failing is a total that got worse, which a
/// `Worse:` line may accept. check.sh tells it from a failing no such line accepts.
pub const LOSSES_ONLY: i32 = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use recore_decomp::dwarf::Function;

    /// Each measure's total in the base and in the head, and the rest of what [`counted`] says.
    fn totals((units, both): (Units, [usize; 4])) -> ([usize; 8], [usize; 8], [usize; 4]) {
        let total = |count: fn(&Unit) -> usize| units.each_ref().map(|units| units.iter().map(count).sum());
        (total(|unit| unit.base), total(|unit| unit.head), both)
    }

    fn run(records: &[(u64, Status, usize, bool)]) -> BinaryReport {
        let functions = records.iter().map(|&(addr, status, params, returns_value)| FunctionRecord { status, params, returns_value, ..FunctionRecord::failed(addr, status, String::new(), 0.0) }).collect();
        BinaryReport { name: "b".into(), fragments_skipped: 0, functions }
    }

    #[test]
    fn a_return_gone_wrong_counts_and_a_timeout_counts_for_neither_run() {
        let function = |params, returns_value| Function { params, variadic: false, returns_value, c: true, split: false };
        let debug = DebugInfo { functions: BTreeMap::from([(0x10, function(1, Some(false))), (0x20, function(2, Some(true))), (0x30, function(0, None))]), ..DebugInfo::default() };
        let base = run(&[(0x10, Status::Ok, 1, false), (0x20, Status::Ok, 2, true), (0x30, Status::Ok, 0, true)]);
        // 0x10 now reads as returning a value, and 0x20 timed out.
        let head = run(&[(0x10, Status::Ok, 1, true), (0x20, Status::Timeout, 0, false), (0x30, Status::Ok, 0, false)]);
        let typed = Typed::default();
        assert_eq!(totals(counted(&base, &head, &debug, &typed)), ([2, 1, 0, 0, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0, 0, 0], [0, 0, 0, 1]));
        // A function that fails drops out of the comparison, and counts as failed.
        let head = run(&[(0x10, Status::Error, 0, false), (0x20, Status::Ok, 2, true), (0x30, Status::Ok, 0, false)]);
        assert_eq!(totals(counted(&base, &head, &debug, &typed)), ([2, 1, 0, 0, 0, 0, 0, 0], [2, 1, 1, 0, 0, 0, 0, 0], [0, 0, 0, 0]));
        // 0x10 lost a parameter after its worker lost a child, which is the load's doing.
        let mut head = run(&[(0x10, Status::Ok, 0, false), (0x20, Status::Ok, 2, true), (0x30, Status::Ok, 0, true)]);
        head.functions[0].after_failure = true;
        assert_eq!(totals(counted(&base, &head, &debug, &typed)), ([2, 1, 0, 0, 0, 0, 0, 0], [2, 1, 0, 0, 0, 0, 0, 0], [0, 0, 0, 1]));
        // One the base finished in no time hangs for the change. One near the limit may be the load.
        let mut head = run(&[(0x10, Status::Timeout, 0, false), (0x20, Status::Timeout, 0, false), (0x30, Status::Ok, 0, false)]);
        (head.functions[0].ms, head.functions[1].ms) = (5000.0, 5000.0);
        let mut slow = base.clone();
        (slow.functions[0].ms, slow.functions[1].ms) = (400.0, 1600.0);
        assert_eq!(totals(counted(&slow, &head, &debug, &typed)).1[2], 1);
        // Only the head's worker went without 0x40, so what it then made of 0x10 is no loss. Where
        // both did, it is.
        let mut head = run(&[(0x10, Status::Ok, 0, false), (0x20, Status::Ok, 2, true), (0x30, Status::Ok, 0, true)]);
        head.functions[0].without = vec![0x40];
        assert_eq!(totals(counted(&base, &head, &debug, &typed)), ([2, 1, 0, 0, 0, 0, 0, 0], [2, 1, 0, 0, 0, 0, 0, 0], [0, 0, 0, 1]));
        let mut both = base.clone();
        both.functions[0].without = vec![0x40];
        assert_eq!(totals(counted(&both, &head, &debug, &typed)), ([3, 2, 0, 0, 0, 0, 0, 0], [2, 2, 0, 0, 0, 0, 0, 0], [0, 0, 0, 0]));
        // A function that fails after a lost child still fails: a head that crashes everywhere
        // marks every function after its first crash.
        let mut head = run(&[(0x10, Status::Crash, 0, false), (0x20, Status::Ok, 2, true), (0x30, Status::Ok, 0, false)]);
        head.functions[0].after_failure = true;
        assert_eq!(totals(counted(&base, &head, &debug, &typed)).1[2], 1);
        // So does one that crashed ahead of its caller or was saved by a second try, though every
        // function has a result.
        let mut head = run(&[(0x10, Status::Ok, 1, false), (0x20, Status::Ok, 2, true), (0x30, Status::Ok, 0, false)]);
        head.functions[0].crashed = vec![0x10, 0x40];
        assert_eq!(totals(counted(&base, &head, &debug, &typed)).1[2], 2);
    }

    #[test]
    fn a_function_made_wrong_shows_beside_one_made_right_in_the_same_binary() {
        let function = |returns_value| Function { params: 0, variadic: false, returns_value: Some(returns_value), c: true, split: false };
        let debug = DebugInfo { functions: BTreeMap::from([(0x10, function(false)), (0x20, function(true))]), ..DebugInfo::default() };
        // Both are void in the base and return a value in the head: 0x20 is now right, 0x10 wrong.
        let base = run(&[(0x10, Status::Ok, 0, false), (0x20, Status::Ok, 0, false)]);
        let head = run(&[(0x10, Status::Ok, 0, true), (0x20, Status::Ok, 0, true)]);
        let (units, both) = counted(&base, &head, &debug, &Typed::default());
        let (base_total, head_total, lines) = moved(&[("b".into(), units, both)], 1);
        assert_eq!((base_total, head_total), (1, 1));
        assert_eq!(lines, ["  even    returns a value or not right   1 -> 1 (+0)", "            by function: 1 better, 1 worse (b 0x10)"]);
    }

    #[test]
    fn a_parameter_counts_by_the_register_it_arrives_in() {
        let param = |name: &str, entry| dwarf::Parameter { name: name.into(), kind: recore_decomp::types::VOID, entry };
        // `cmd` is dropped, so `arg` and `thread` arrive one register earlier than listed.
        let defined = Defined { returns: recore_decomp::types::VOID, params: vec![param("filp", Some(Entry::Register(0))), param("cmd", None), param("arg", Some(Entry::Register(1))), param("thread", Some(Entry::Register(2)))] };
        let record = |names: &[&str], storage: &[&str]| FunctionRecord {
            storage: storage.iter().map(|&register| register.into()).collect(),
            names: names.iter().map(|&name| name.into()).collect(),
            ..FunctionRecord::failed(0x10, Status::Ok, String::new(), 0.0)
        };
        let source = record(&["filp", "cmd", "arg", "thread"], &["x0", "w1", "x2", "x3"]);
        assert_eq!(Arrivals::of(&defined, &source), Arrivals { right: 1, wrong: 2, unnamed: 0, unknown: 1 });
        let compiled = record(&["filp", "param_2", "thread"], &["x0", "x1", "x2"]);
        assert_eq!(Arrivals::of(&defined, &compiled), Arrivals { right: 2, wrong: 0, unnamed: 1, unknown: 1 });
        assert_eq!(Arrivals::of(&defined, &record(&[], &["x0", "x1", "x2"])), Arrivals { right: 0, wrong: 0, unnamed: 3, unknown: 1 });
    }

    #[test]
    fn parameters_pair_off_by_shape_and_an_untyped_value_reads_as_a_number() {
        let shape = |kind, size| Shape { kind, size };
        // f(double, char *, int) returning a pointer.
        let expected = (vec![Some(shape(Kind::Float, 8)), Some(shape(Kind::Pointer, 8)), Some(shape(Kind::Int, 4))], Some(shape(Kind::Pointer, 8)));
        let typed = Typed { functions: BTreeMap::from([(0x10, expected)]), ..Typed::default() };
        let record = |shapes: &[Shape], return_shape| FunctionRecord { shapes: shapes.to_vec(), return_shape, ..FunctionRecord::failed(0x10, Status::Ok, String::new(), 0.0) };
        // The integer registers first, the pointer taken for a number, and the int untyped.
        let found = record(&[shape(Kind::Unknown, 8), shape(Kind::Unknown, 4), shape(Kind::Float, 8)], Some(shape(Kind::Pointer, 8)));
        let mut misses = BTreeMap::new();
        let scored = Shapes { params: 3, params_matched: 2, returns: 1, returns_matched: 1, pointers: 1, pointers_matched: 0, pointers_claimed: 0, ..Shapes::default() };
        assert_eq!(typed.score(&found, &mut misses), scored);
        assert_eq!(misses, BTreeMap::from([("parameter: a pointer of 8 as a number of 8".to_string(), 1)]));
        // With a parameter missing the count is what is wrong, and a return the decompiler
        // does not see is scored as whether it returns.
        assert_eq!(typed.score(&record(&[shape(Kind::Float, 8)], None), &mut misses), Shapes::default());
    }

    #[test]
    fn types_count_only_where_both_runs_have_them_scored() {
        let shape = |kind, size| Shape { kind, size };
        let function = |params| Function { params, variadic: false, returns_value: Some(false), c: true, split: false };
        let debug = DebugInfo { functions: BTreeMap::from([(0x10, function(1)), (0x20, function(1))]), ..DebugInfo::default() };
        // Both take a number of 8.
        let typed = Typed { functions: BTreeMap::from([(0x10, (vec![Some(shape(Kind::Int, 8))], None)), (0x20, (vec![Some(shape(Kind::Int, 8))], None))]), ..Typed::default() };
        let run = |shapes: [&[Shape]; 2]| {
            let functions = [0x10, 0x20].into_iter().zip(shapes).map(|(addr, shapes)| FunctionRecord { params: shapes.len(), shapes: shapes.to_vec(), ..FunctionRecord::failed(addr, Status::Ok, String::new(), 0.0) }).collect();
            BinaryReport { name: "b".into(), fragments_skipped: 0, functions }
        };
        let (number, pointer) = (shape(Kind::Int, 8), shape(Kind::Pointer, 8));
        // A build that records no shapes has no type scored, so the head's wrong pointer is no
        // loss. Its records here have no parameters either, which is what the first count says.
        let head = run([&[pointer], &[number]]);
        assert_eq!(totals(counted(&run([&[], &[]]), &head, &debug, &typed)), ([0, 2, 0, 0, 0, 0, 0, 0], [2, 2, 0, 0, 0, 0, 0, 0], [0, 0, 0, 0]));
        // Against a run that had both right, it is one: a type lost and a pointer wrongly called.
        assert_eq!(totals(counted(&run([&[number], &[number]]), &head, &debug, &typed)), ([2, 2, 0, 2, 0, 0, 0, 0], [2, 2, 0, 1, 0, 1, 0, 0], [2, 0, 0, 0]));
    }

    #[test]
    fn a_global_counts_where_it_is_declared_and_both_runs_use_it() {
        let shape = |kind, size| Shape { kind, size };
        // A pointer at 0x100 and a 4-byte number at 0x200. Nothing is declared at 0x300.
        let typed = Typed { globals: BTreeMap::from([(0x100, shape(Kind::Pointer, 8)), (0x200, shape(Kind::Int, 4))]), ..Typed::default() };
        let run = |globals: &[(u64, Shape)]| BinaryReport { name: "b".into(), fragments_skipped: 0, functions: vec![FunctionRecord { globals: globals.to_vec(), ..FunctionRecord::failed(0x10, Status::Ok, String::new(), 0.0) }] };
        let head = run(&[(0x100, shape(Kind::Unknown, 8)), (0x200, shape(Kind::Unknown, 4)), (0x300, shape(Kind::Float, 8))]);
        let mut misses = BTreeMap::new();
        assert_eq!(typed.score(&head.functions[0], &mut misses), Shapes { globals: 2, globals_matched: 1, ..Shapes::default() });
        assert_eq!(misses, BTreeMap::from([("global: a pointer of 8 as a number of 8".to_string(), 1)]));
        let debug = DebugInfo::default();
        // A build that lists no globals has none to compare, so the head's miss is no loss.
        assert_eq!(totals(counted(&run(&[]), &head, &debug, &typed)), ([0; 8], [0; 8], [0, 0, 0, 0]));
        // Against a run that had the pointer right and did not use the number, it is one.
        assert_eq!(totals(counted(&run(&[(0x100, shape(Kind::Pointer, 8))]), &head, &debug, &typed)), ([0, 0, 0, 0, 0, 0, 1, 0], [0; 8], [0, 1, 0, 0]));
        // Calling the number a pointer is no better type, and counts against the run.
        let pointers = run(&[(0x100, shape(Kind::Pointer, 8)), (0x200, shape(Kind::Pointer, 4))]);
        assert_eq!(totals(counted(&head, &pointers, &debug, &typed)), ([0, 0, 0, 0, 0, 0, 1, 0], [0, 0, 0, 0, 0, 0, 1, 1], [0, 2, 0, 0]));
    }

    #[test]
    fn a_parameter_without_a_shape_leaves_the_others_unscored() {
        let shape = |kind, size| Shape { kind, size };
        // f(struct by value, char *): the struct arrives as a pointer the debug information
        // does not describe, which would pair with the `char *` the decompiler took for a number.
        let typed = Typed { functions: BTreeMap::from([(0x10, (vec![None, Some(shape(Kind::Pointer, 8))], None))]), ..Typed::default() };
        let found = FunctionRecord { shapes: vec![shape(Kind::Pointer, 8), shape(Kind::Int, 8)], ..FunctionRecord::failed(0x10, Status::Ok, String::new(), 0.0) };
        assert_eq!(typed.score(&found, &mut BTreeMap::new()), Shapes::default());
    }
}
