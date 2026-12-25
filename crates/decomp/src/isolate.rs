//! Decompiling in a child process, so that a crash or an endless function costs one function.
//!
//! The engine cannot be cancelled and a C++ fault kills its process. A [`Worker`] is a child
//! process holding one [`Session`]; the parent sends it one address at a time and enforces a
//! wall-clock limit. The child side is [`serve`], which the program reaches through a
//! subcommand of its own executable.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rayon::prelude::*;
use recore::image::{Format, Machine};
use recore::program::Program;
use recore::report::{Analysis, CallSite, CallTarget};
use serde::{Deserialize, Serialize};

use recore::edits::Edits;
use recore::structs::{Recovered, auto_function};

use crate::members::Access;
use crate::{Callers, Converged, Decompiled, Facts, Flow, Instruction, Local, Others, Session, Shape, StructReport, Style};

/// Where switch targets come from.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JumpTables {
    /// recore's for PE images, which keep tables among the code, for 8051 code, whose tables
    /// the engine does not find, and for Cortex-M code, some of whose tables the engine reads
    /// past their end; the engine's own otherwise.
    #[default]
    Auto,
    Recore,
    Engine,
}

/// What a worker is told to do.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Options {
    pub style: Style,
    /// Send the C text back, not only its length.
    pub emit_c: bool,
    pub jump_tables: JumpTables,
    /// Address space in GiB a child may take beyond what loading the binary took. Past it the
    /// engine's allocations fail and the function is reported as an error, instead of the
    /// machine going into swap.
    pub memory_gb: u64,
    /// Decompile the functions a function calls before the function itself, so that its calls
    /// pass at least the parameters those were found to take. Only done for 32-bit x86, where a
    /// call shows what it pushes but not which registers the callee reads. Elsewhere it costs
    /// time and recovers parameters worse.
    pub callees_first: bool,
    /// Record what the C names at each load and store.
    pub members: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options { style: Style::Decompile, emit_c: true, jump_tables: JumpTables::Auto, memory_gb: 4, callees_first: true, members: false }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    /// The engine reported a failure for this function and carried on.
    Error,
    /// The function ran past the wall-clock limit and its worker was killed.
    Timeout,
    /// The worker died while decompiling this function.
    Crash,
}

/// The outcome for one function.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FunctionRecord {
    pub addr: u64,
    pub status: Status,
    /// The engine's error, or how the worker died.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Time inside the decompiler; for a timeout or crash, the time until it was noticed.
    pub ms: f64,
    pub params: usize,
    /// Where each parameter lives: a register name or `stack:<offset>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage: Vec<String>,
    /// The name each parameter was declared with, in the order of `storage`, empty for one the
    /// decompiler recovered. Left out where none has one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// What each parameter is, in the order of `storage`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shapes: Vec<Shape>,
    pub returns_value: bool,
    /// What it returns, where it returns a value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_shape: Option<Shape>,
    /// The globals it reads or writes, by address, and what it takes each for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<(u64, Shape)>,
    /// What the C names at each load and store, where [`Options::members`] asked for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Access>,
    pub c_len: usize,
    /// Decompiled by a child that took over from a lost one, and [`Worker::replay`] did not bring
    /// back the parameters kept so far. A comparison of two runs leaves the function out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub after_failure: bool,
    /// The functions that took a child down before this one, sorted. No later child is asked for
    /// them ahead of a caller or in a replay, and what they would have told it can change the C of any
    /// other function, so two runs compare where this is the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub without: Vec<u64>,
    /// The functions that crashed a child while the worker was asked for this one: itself, though a
    /// second try may have worked, or a callee decompiled ahead of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crashed: Vec<u64>,
}

impl FunctionRecord {
    /// A record for a function that produced no result.
    pub fn failed(addr: u64, status: Status, message: String, ms: f64) -> FunctionRecord {
        FunctionRecord { addr, status, message: Some(message), ms, params: 0, storage: Vec::new(), names: Vec::new(), shapes: Vec::new(), returns_value: false, return_shape: None, globals: Vec::new(), members: Vec::new(), c_len: 0, after_failure: false, without: Vec::new(), crashed: Vec::new() }
    }
}

/// One line of a worker's stdout.
#[derive(Serialize, Deserialize)]
enum Event {
    /// The binary is loaded and the session is set up.
    Ready,
    Done { record: Box<FunctionRecord>, c_text: Option<String> },
    /// The functions a function calls whose parameters the session does not hold yet.
    Callees(Vec<u64>),
    Listing(Result<Vec<Instruction>, String>),
    Register(Result<(String, u64, u32), String>),
    Flow(Result<Flow, String>),
    Locals(Result<Vec<Local>, String>),
    /// The answer to [`Request::Declare`], empty, or to [`Request::Type`].
    Text(Result<String, String>),
    /// Whether the session took [`Request::Edit`] in place.
    Edited(bool),
    Recovered(Result<Recovered, String>),
    Structs(Result<StructReport, String>),
}

/// One line of a worker's stdin.
#[derive(Serialize, Deserialize, Clone)]
enum Request {
    Decompile(u64),
    /// The same, without the names of parameters in front of a call's arguments.
    DecompileUnnamed(u64),
    /// Decompile the function for its parameters only, which the session keeps for its callers.
    Parameters(u64),
    /// List the function's callees not decompiled yet.
    Callees(u64),
    /// Disassemble `[start, end)`.
    Listing { start: u64, end: u64, pcode: bool },
    /// Lift `[start, end)` to raw p-code for a program to run.
    Lift { start: u64, end: u64 },
    /// Where a register is.
    Register(String),
    /// Decompile the function for its data flow.
    Flow(u64),
    /// Decompile the function for its variables.
    Locals(u64),
    /// Decompile the function with the address of its instruction before each line of C.
    Addressed(u64),
    /// Parse a C declaration, to learn whether the engine takes it.
    Declare(String),
    /// Describe a data type.
    Type(String),
    /// Take the binary's edits as they are now, in place if the session can.
    Edit(Edits),
    /// The recovered struct of this name and those it points to, decompiling the function its
    /// name says if the session has not.
    Recovered(String),
    /// Decompile the function for what struct recovery made of its objects.
    Structs(u64),
    /// The callers of the function, as [`returning_callers`] picks them, for each later
    /// decompilation of it. Not answered.
    Callers(u64, Callers),
}

impl Request {
    /// The function the request decompiles, if it decompiles one.
    fn function(&self) -> Option<u64> {
        match self {
            Request::Decompile(addr) | Request::DecompileUnnamed(addr) | Request::Parameters(addr) | Request::Flow(addr) | Request::Locals(addr) | Request::Addressed(addr) | Request::Structs(addr) => Some(*addr),
            Request::Recovered(name) => auto_function(name),
            _ => None,
        }
    }
}

/// The bytes of address space this process holds, where the system says.
fn address_space() -> Option<u64> {
    // The first number in `statm` is the size of the address space, in pages.
    let pages = std::fs::read_to_string("/proc/self/statm").ok()?.split_whitespace().next()?.parse::<u64>().ok()?;
    pages.checked_mul(unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64)
}

/// The most calls to a function whose code after them is read to see whether they take its
/// result. Reading each of the tens of thousands of calls some functions have would cost more
/// than decompiling them.
pub const CALLER_SAMPLE: usize = 32;

/// Up to [`CALLER_SAMPLE`] of the calls to the function at `entry` that come back to the code
/// after them, from other functions, picked at even steps through all the calls to it. A function
/// that ends by jumping to it hands its result on, so the calls to that one count too, as far as
/// there is room. Given to a [`Worker`] with [`Worker::callers`], they let the decompiler take the
/// function as returning a value where its own code shows none and the code after one of them reads
/// the result, and as returning nothing where it only passes on another's result and none does.
pub fn returning_callers(program: &Program, entry: u64) -> Callers {
    let mut callers = Callers::default();
    let mut reached = vec![entry];
    let mut next = 0;
    while let Some(&function) = reached.get(next) {
        next += 1;
        // A shared library may call a function it exports as it does an import, so that another's of
        // that name can take its place.
        let exported = program.image.symbol_names.get(&function).filter(|_| program.image.exports.contains(&function));
        let by_name = exported.into_iter().flat_map(|name| program.image.import_slots.iter().filter(move |&(_, import)| import == name)).flat_map(|(&slot, _)| program.call_indices_to(slot));
        let mut sites: Vec<usize> = program.call_indices_to(function).iter().chain(by_name).copied().collect();
        sites.sort_unstable();
        let room = CALLER_SAMPLE - callers.calls.len();
        if next > 1 && sites.len() > room {
            callers.others = Others::Seen;
            break;
        }
        if sites.len() > room {
            callers.others = Others::Seen;
        } else if sites.is_empty() || called_from_elsewhere(program, function) {
            callers.others = callers.others.max(Others::Unseen);
        }
        let body = program.body(function);
        for call in sites.iter().step_by(sites.len().div_ceil(room.max(1)).max(1)).map(|&index| &program.analysis.calls[index]) {
            if body.iter().any(|&(start, end)| (start..end).contains(&call.at)) {
                callers.others = Others::Seen;
            } else if call.tail {
                for owner in program.owners(call.at) {
                    if !reached.contains(&owner) {
                        reached.push(owner);
                    }
                }
            } else if !call.noreturn {
                callers.calls.push(call.at);
            }
        }
    }
    callers
}

/// Whether code recore sees no call in may call the function at `entry`: another image that it is
/// exported to, or whatever is handed a pointer to it. An image that records no pointers in its data
/// may hold one all the same: an ELF executable linked for one address records only the resolvers of
/// its `ifunc`s. A kernel exports functions to its modules by a table that recore does not read.
fn called_from_elsewhere(program: &Program, entry: u64) -> bool {
    let image = &program.image;
    let fixed = image.format == Format::Elf && !image.position_independent && !image.kernel_module;
    fixed || image.kernel_image || image.relative_targets.is_empty() || image.exports.contains(&entry) || program.refs_to(entry).next().is_some() || image.relative_targets.iter().any(|&(_, target)| target == entry)
}

/// Callees with more code than this, in bytes, are not decompiled ahead of their callers. The few
/// large functions take most of the time, and leaving them out costs no measurable accuracy.
const CALLEE_LIMIT: u64 = 4096;

/// Ends this process within a fifth of a second of its parent's death. The parent enforces the
/// time limit, and a child busy with a function does not read stdin, so without this a killed
/// parent leaves its child running for as long as the function takes, which may be forever.
///
/// It watches for the process being reparented, which works on macOS as well as Linux.
/// `PR_SET_PDEATHSIG` would not: it fires when the parent *thread* that spawned the child exits,
/// which a short-lived thread starting a worker would make kill a live child. A parent that dies
/// before this runs goes unnoticed; the child then sets up, reads end of file and exits.
fn exit_with_parent() {
    let parent = std::os::unix::process::parent_id();
    std::thread::spawn(move || {
        while std::os::unix::process::parent_id() == parent {
            std::thread::sleep(Duration::from_millis(200));
        }
        // No unwinding or exit handlers: the engine is running on another thread.
        unsafe { libc::_exit(1) }
    });
}

/// The child side: loads `binary`, then answers each request on stdin with one line on stdout,
/// until stdin closes. `options` is the JSON that [`Worker::new`] passed along.
pub fn serve(binary: &Path, options: &str) -> Result<()> {
    exit_with_parent();
    // Setting up frees much of what it builds, and the process lives on.
    let give_back = crate::GiveBackFreed::after(0);
    let options: Options = serde_json::from_str(options)?;
    let (image, variable_sizes) = recore::Image::load_with_sizes(binary)?;
    // The engine reads its language files, and debug information is read if there is any,
    // while the analysis runs.
    let (session, mut analysis, mut debug) = std::thread::scope(|scope| {
        let session = scope.spawn(|| Session::load(&image));
        let debug = scope.spawn(|| crate::types::load(binary, &image));
        let analysis = recore::cache::analyze(binary, &image);
        (session.join().expect("loading does not panic"), analysis, debug.join().ok().flatten())
    });
    if let Some(types) = &mut debug {
        crate::compiled::size_parameters(types, &image, &analysis);
    }
    // The limit is on what the engine takes from here on. Loading a large binary, with its
    // analysis and an IL2CPP build's metadata, takes gigabytes of its own, and is bounded by
    // the binary. Where the system does not say how much that was, there is no limit: one
    // counted from nothing could fail setup. Failing to set it only loses the protection.
    if let Some(loaded) = address_space() {
        let bytes = loaded.saturating_add(options.memory_gb << 30);
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &libc::rlimit { rlim_cur: bytes, rlim_max: bytes }) };
    }
    let mut session = session?;
    let mut edits = Edits::load(binary)?;
    session.add_imports(&image, &analysis)?;
    // What is known of a library routine goes by the name the analysis found, so renaming one
    // changes its name and no more, as it does in a running session.
    let mut facts = Facts::derive(&image, &analysis);
    edits.apply(&mut analysis);
    // Text that nothing writes keeps its characters in the C, which say more than a name such as
    // `__func__.12`.
    let is_text = |addr: u64| analysis.strings.binary_search_by_key(&addr, |string| string.addr).is_ok() && image.section_at(addr).is_some_and(|section| !section.writable);
    let is_function = |addr: u64| analysis.functions.binary_search_by_key(&addr, |function| function.addr).is_ok();
    let mut labels: Vec<(u64, Cow<str>)> = {
        let typed = |addr: u64| debug.as_ref().is_some_and(|debug| debug.globals.binary_search_by_key(&addr, |global| global.addr).is_ok());
        let untyped = image.symbol_names.iter().filter(|&(&addr, _)| !is_function(addr) && !image.is_code(addr) && !typed(addr) && !is_text(addr));
        untyped.map(|(&addr, name)| (addr, name.into())).collect()
    };
    tell_apart(&analysis, debug.as_mut().map_or(&mut [], |debug| &mut debug.globals), &mut labels);
    facts.names = crate::facts::function_names(&analysis);
    let aliases: HashSet<u64> = facts.import_aliases.iter().map(|alias| alias.0).collect();
    let calls = Calls::new(&analysis);
    let tail_callees = calls.tail_callees();
    // A function that only jumps to another, as an incremental linker's stub does, is described
    // by what that one's debug information says.
    let importer = debug.as_ref().map(|debug| {
        let stub = |f: &recore::report::AnalyzedFunction| match tail_callees.get(&f.addr)?.as_slice() {
            [CallTarget::Function(target)] if f.thunk && f.fragment_of.is_none() => Some((f.addr, *target)),
            _ => None,
        };
        crate::types::Importer::new(debug, analysis.functions.iter().filter_map(stub).collect())
    });
    if let Some(importer) = &importer {
        // A function the binary has no name for takes the one its debug information gives it.
        let named: HashSet<u64> = facts.names.iter().map(|name| name.0).collect();
        let unnamed = analysis.functions.iter().filter(|f| f.fragment_of.is_none() && !named.contains(&f.addr));
        facts.names.extend(unnamed.filter_map(|f| Some((f.addr, importer.describes(f.addr).filter(|described| !described.name.is_empty())?.name.clone()))));
    }
    let mut importer = importer;
    if let Some(importer) = &mut importer {
        importer.check_against(&image, &analysis);
        let declared = declared_functions(&edits.declarations);
        let named: HashSet<u64> = facts.names.iter().map(|name| name.0).collect();
        // A function with no name goes by the one the engine gives it, `func_0x` and its address
        // padded to the width of the space, or on a 64-bit machine to 8 or 12 digits where it can.
        let size = image.machine.pointer_size() as usize;
        let digits = |addr: u64| if size == 8 { [8, 12, 16][usize::from(addr >> 32 != 0) + usize::from(addr >> 48 != 0)] } else { 2 * size };
        let automatic = |name: &str| u64::from_str_radix(name.strip_prefix("func_0x")?, 16).ok().filter(|&addr| name == format!("func_0x{addr:0width$x}", width = digits(addr)));
        let unnamed = declared.iter().filter_map(|name| automatic(name)).filter(|addr| !named.contains(addr));
        importer.declared(facts.names.iter().filter(|(_, name)| declared.contains(name.as_str())).map(|name| name.0).chain(unnamed));
    }
    // From here on a fact the engine refuses is reported and costs only itself, or the facts
    // after it in the same call: a worker that stopped here would leave every function of the
    // binary undecompiled.
    refused("functions", session.add_functions(&facts));
    refused("strings", session.add_strings(&image, &analysis));
    refused("classes", session.add_classes(&analysis));
    refused("Objective-C references", session.add_objc(&image));
    let recores = image.format == Format::Pe || matches!(image.machine, Machine::I8051 | Machine::Thumb | Machine::Arm);
    if options.jump_tables == JumpTables::Recore || (options.jump_tables == JumpTables::Auto && recores) {
        refused("jump tables", session.override_jump_tables(&analysis, &facts));
    }

    // Types from debug information go in before the edits, which have the last word and may
    // name them. Prototypes follow as functions are asked for, and so do globals where a
    // function's references name all it needs.
    let lazy_globals = debug.as_ref().is_some_and(|debug| debug.globals_by_reference);
    if let Some(importer) = &mut importer {
        if !lazy_globals {
            importer.globals(&mut session);
        }
        for text in edits.declarations.iter().chain(edits.types.values()) {
            importer.mentioned(&mut session, text);
        }
    }

    // Named structs go in before declarations, which may mention them.
    refused("structs", session.set_structs(&edits.structs, &edits.holders));
    // Each edit was accepted by a session when it was made. One that no longer is, after a
    // change to an earlier declaration, is reported and costs only itself.
    for declaration in &edits.declarations {
        if let Err(error) = session.declare(declaration) {
            eprintln!("declaration `{declaration}`: {error}");
        }
    }
    // Data the image has a name for, such as a variable a library exports, goes by that name
    // in the C, unless the debug information gave it a type as well. An edit, which follows,
    // has the last word.
    for (addr, name) in &labels {
        let sized = match variable_sizes.get(addr) {
            // A Cortex-M's registers, the system's and a device's, are words.
            _ if image.machine == Machine::Thumb && image.is_zero_filled(*addr) => Some("uint"),
            Some(2) => Some("undefined2"),
            Some(4) => Some("undefined4"),
            Some(8) => Some("undefined8"),
            _ => None,
        };
        // One the engine does not take is only left without its name.
        let _ = session.add_global(*addr, name, sized);
    }
    // An import the code reads and does not call, such as `stderr` or `environ`, has a slot in the
    // GOT that holds its address: declared, the C reads `*__imp_stderr` and not a raw address. A
    // variable the loader copies into the program itself, in memory it zero-fills, already goes
    // by its own name above.
    let called: recore::FxHashSet<u64> = analysis.imports.iter().map(|import| import.slot).collect();
    for (&slot, name) in image.import_slots.iter().filter(|&(slot, _)| !called.contains(slot) && !image.is_zero_filled(*slot)) {
        let _ = session.add_global(slot, &format!("__imp_{name}"), Some("void *"));
    }
    for (addr, name, kind) in edits.globals(&analysis) {
        if let Err(error) = session.add_global(addr, &name, kind) {
            eprintln!("global {name} at {addr:#x}: {error}");
        }
    }

    for (&addr, text) in &edits.comments {
        if let Some(function) = comment_owner(&analysis, addr) {
            refused(format_args!("comment at {addr:#x}"), session.add_comment(function, addr, text));
        }
    }
    for (&function, names) in &edits.locals {
        for (place, name) in names {
            refused(format_args!("variable {name} of {function:#x}"), session.name_local(function, place, name));
        }
    }

    // Each function's fragments, as indexes into the analysis's functions, in order.
    let mut fragments_of: HashMap<u64, Vec<usize>> = HashMap::new();
    for (index, function) in analysis.functions.iter().enumerate() {
        if let Some(owner) = function.fragment_of {
            fragments_of.entry(owner).or_default().push(index);
        }
    }
    // The ranges of the function at `entry` and of its fragments, in the order of the functions.
    let body = |entry: u64| -> Vec<(u64, u64)> {
        let own = analysis.functions.binary_search_by_key(&entry, |function| function.addr).ok().filter(|&index| analysis.functions[index].fragment_of.is_none());
        let mut pieces: Vec<usize> = own.into_iter().chain(fragments_of.get(&entry).into_iter().flatten().copied()).collect();
        pieces.sort_unstable();
        pieces.into_iter().flat_map(|index| analysis.functions[index].ranges.iter().copied()).collect()
    };
    // The calls in the function at `entry` that pass text `is_text` accepts, as `(call, callee,
    // position, text)`: the first argument of each that is such text.
    let text_calls = |entry: u64, is_text: &dyn Fn(u64) -> bool| -> Vec<(u64, CallTarget, usize, u64)> {
        let body = body(entry);
        // Each call in the body once, in address order.
        let all = &analysis.calls;
        let mut found: Vec<usize> = body.iter().flat_map(|&(start, end)| all.partition_point(|call| call.at < start)..all.partition_point(|call| call.at < end)).collect();
        found.sort_unstable();
        found.dedup();
        let calls: Vec<&CallSite> = found.into_iter().map(|index| &all[index]).collect();
        let sites: Vec<u64> = calls.iter().map(|call| call.at).collect();
        recore::cfg::text_arguments(&image, &body, &sites, is_text)
            .into_iter()
            .map(|(at, position, text)| (at, calls[sites.binary_search(&at).expect("one of the sites asked about")].target, position, text))
            .collect()
    };
    let conversions: HashSet<u64> = analysis.strings.iter().filter(|string| !string.wide && string.text.contains('%')).map(|string| string.addr).collect();
    // Raw firmware imports nothing: its C library is linked in, and nothing names its `printf`.
    // There a function takes a format when some call passes it text with a conversion in it.
    let raw = image.format == Format::Raw;
    let passed_formats: HashSet<u64> = analysis
        .functions
        .iter()
        .filter(|function| raw && function.fragment_of.is_none())
        .flat_map(|function| text_calls(function.addr, &|addr| conversions.contains(&addr)))
        .filter_map(|(_, callee, _, _)| match callee {
            CallTarget::Function(entry) => Some(entry),
            CallTarget::Import(_) => None,
        })
        .collect();
    // The functions of the program that take a format and the arguments it asks for: those that
    // set up to read a variable number of arguments, and hand them to the C library's routine
    // for formats in an argument list, themselves or through a function or two, or in raw
    // firmware are passed a format. Taking a variable number alone does not make a string with
    // a `%` in it a format: a list of words ended by a null is passed the same way.
    let hands_on_formats = {
        /// Functions between one that takes a format and the library routine it ends in.
        const DEPTH: usize = 3;
        let library = |slot: &u64| analysis.imports.iter().find(|import| import.slot == *slot).is_some_and(|import| takes_argument_list(&import.name));
        fn reaches(calls: &Calls, library: &dyn Fn(&u64) -> bool, entry: u64, depth: usize) -> bool {
            calls.of(entry).any(|call| match &call.target {
                CallTarget::Import(slot) => library(slot),
                CallTarget::Function(callee) => depth > 0 && reaches(calls, library, *callee, depth - 1),
            })
        }
        let calls = &calls;
        move |entry: u64| passed_formats.contains(&entry) || reaches(calls, &library, entry, DEPTH)
    };
    let variadic: Vec<u64> = analysis
        .functions
        .par_iter()
        .filter(|function| function.fragment_of.is_none() && function.ranges.first().is_some_and(|&(start, end)| recore::cfg::takes_variable_arguments(&image, start, end)))
        .map(|function| function.addr)
        .collect();
    for function in variadic {
        session.saves_argument_registers(function);
        if hands_on_formats(function) {
            session.takes_variable_arguments(function);
        }
    }

    session.set_style(options.style)?;
    session.keep_members(options.members);
    // An 8051 function hands the registers it was passed on to the functions it calls without
    // reading them. Decompiled with those unknown it seems to take fewer parameters than it
    // does, and a call to it then lists what it passes out of order. So there no function's
    // parameters are kept for its callers.
    let hands_on_registers = image.machine == Machine::I8051;
    let callees_first = options.callees_first && !hands_on_registers;
    session.keep_prototypes(callees_first);
    // The functions the function at `entry` calls: with debug information, those whose
    // prototypes its calls need.
    let callees = |entry: u64| calls.of(entry).filter_map(|call| if let CallTarget::Function(callee) = call.target { Some(callee) } else { None });
    // A function that ends by jumping to another returns what that one returns, which the
    // engine only learns if the other is decompiled first: `tail_callees`.
    // A function jumped to takes its parameters from the function that jumps, which therefore
    // takes them too. Its parameters are kept so that the jump is seen to pass them.
    let jumped_to: HashSet<u64> = tail_callees.values().flatten().filter_map(|target| if let CallTarget::Function(entry) = target { Some(*entry) } else { None }).collect();
    // Functions decompiled so far, whose parameters the session holds if it could recover them.
    let mut known: HashSet<u64> = HashSet::new();
    // Bytes of code per function, fragments included.
    let mut sizes: HashMap<u64, u64> = HashMap::with_capacity(analysis.functions.len());
    for function in &analysis.functions {
        *sizes.entry(function.fragment_of.unwrap_or(function.addr)).or_default() += function.ranges.iter().map(|range| range.1 - range.0).sum::<u64>();
    }
    // Before a function is decompiled, each call in it that passes a format is given the
    // arguments the format asks for. Told beforehand it costs nothing; the engine left to find
    // out for itself gets a good many wrong, and correcting one means decompiling again.
    // In raw firmware a function known to take a format is called with text that has no `%`
    // too, where a hosted program calls `puts`; only such a function's calls are given any.
    let texts: HashSet<u64> = analysis.strings.iter().filter(|string| raw && !string.wide).map(|string| string.addr).collect();
    let formats = if raw { &texts } else { &conversions };
    let mut formatted: HashSet<u64> = HashSet::new();
    // The pieces of each function apart from its entry, whose code is its own too.
    let mut fragments: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    if lazy_globals {
        for function in &analysis.functions {
            if let Some(owner) = function.fragment_of {
                fragments.entry(owner).or_default().extend(&function.ranges);
            }
        }
    }
    // The data addresses the code of the function at `entry` refers to.
    let referred = |entry: u64| -> Vec<u64> {
        let own = analysis.functions.binary_search_by_key(&entry, |function| function.addr).map_or(&[][..], |index| &analysis.functions[index].ranges);
        let refs = &analysis.data_refs;
        own.iter()
            .chain(fragments.get(&entry).into_iter().flatten())
            .flat_map(|&(start, end)| &refs[refs.partition_point(|r| r.from < start)..refs.partition_point(|r| r.from < end)])
            .map(|r| r.to)
            .collect()
    };
    // What a stack protector calls when the canary is gone.
    let canary_failures: Vec<CallTarget> = {
        let is_failure = |name: &str| name == "__stack_chk_fail";
        let imports = analysis.imports.iter().filter(|import| is_failure(&import.name)).map(|import| CallTarget::Import(import.slot));
        facts.names.iter().filter(|(_, name)| is_failure(name)).map(|&(addr, _)| CallTarget::Function(addr)).chain(imports).collect()
    };
    // Readies the session to decompile the function at `entry`: what the debug information says
    // of it, of its callees with `with_callees`, and of the globals its code refers to if those
    // go in lazily, with the edits' names and types over them as they would be had every global
    // gone in first; and the arguments of the formats its calls pass.
    let mut prepare = |session: &mut Session, importer: &mut Option<crate::types::Importer>, edits: &Edits, entry: u64, with_callees: bool| {
        if let Some(importer) = importer {
            let callees = callees(entry).filter(|_| with_callees);
            importer.functions(session, std::iter::once(entry).chain(callees));
            let given = if lazy_globals { importer.globals_at(session, referred(entry)) } else { Vec::new() };
            if !given.is_empty() {
                for (addr, name, kind) in edits.globals(&analysis).into_iter().filter(|global| given.iter().any(|extent| extent.contains(&global.0))) {
                    let _ = session.add_global(addr, &name, kind);
                }
            }
        }
        if !formatted.insert(entry) {
            return;
        }
        let calls = &analysis.calls;
        let call = |at: u64| calls.binary_search_by_key(&at, |call| call.at).ok().map(|index| &calls[index]);
        let fails = |at: u64| call(at).is_some_and(|call| canary_failures.contains(&call.target));
        let ends = |at: u64| call(at).is_some_and(|call| call.noreturn);
        session.fold(&recore::idioms::folds(&image, entry, || body(entry), &fails, &ends));
        for (at, target, position, format) in text_calls(entry, &|addr| formats.contains(&addr)) {
            // One the engine does not take leaves the call to be worked out as before.
            let _ = session.format_call(entry, at, target, position, format);
        }
    };
    // A function that ends by jumping to another returns what that one returns, which the engine
    // does not see. Said before every decompilation, so that what a function returns does not
    // depend on which tool asked first.
    let settle_return = |session: &mut Session, entry: u64| {
        for &callee in tail_callees.get(&entry).into_iter().flatten() {
            if session.returns_like(entry, callee) {
                break;
            }
        }
    };
    // The calls to each function the parent gave with Request::Callers.
    let mut given: HashMap<u64, Callers> = HashMap::new();
    // A function whose own code shows no value returned may still return one that a caller
    // reads, which only the callers show. The session reads them only for such a function.
    let decompile = |session: &mut Session, given: &HashMap<u64, Callers>, entry: u64| -> Result<Decompiled> {
        if let Some(callers) = given.get(&entry) {
            session.callers(entry, callers);
        }
        session.decompile(entry)
    };
    // Results of functions decompiled ahead of a caller that are as good as asked for, each with
    // whether the function's callers had been given then.
    let mut ready: HashMap<u64, (Event, bool)> = HashMap::new();

    let mut out = std::io::stdout().lock();
    let mut send = |event: &Event| -> Result<()> {
        serde_json::to_writer(&mut out, event)?;
        out.write_all(b"\n")?;
        Ok(out.flush()?)
    };
    // Decompiling frees and allocates again at once, which pages given back would slow.
    drop(give_back);
    crate::give_back_freed_memory();
    send(&Event::Ready)?;
    for line in std::io::stdin().lock().lines() {
        let request: Request = serde_json::from_str(&line?)?;
        let small = |callee: &u64| !known.contains(callee) && sizes.get(callee).is_some_and(|&size| size <= CALLEE_LIMIT);
        let unknown = |addr: u64| {
            let mut pending: Vec<u64> = if callees_first { callees(addr).filter(small).collect() } else { Vec::new() };
            pending.sort_unstable();
            pending.dedup();
            // Then the functions it jumps to, each after the ones that one jumps to in turn.
            let mut chain = Vec::new();
            tail_chain(&tail_callees, addr, &small, TAIL_DEPTH, &mut chain);
            pending.retain(|callee| !chain.contains(callee));
            pending.extend(chain);
            pending
        };
        let text = |result: Result<String>| Event::Text(result.map_err(|error| error.to_string()));
        let addr = match request {
            Request::Callees(addr) => {
                // A function ready to be handed over has nothing left to wait for.
                send(&Event::Callees(if ready.contains_key(&addr) { Vec::new() } else { unknown(addr) }))?;
                continue;
            }
            Request::Listing { start, end, pcode } => {
                send(&Event::Listing(session.listing(start, end, pcode).map_err(|error| error.to_string())))?;
                continue;
            }
            Request::Lift { start, end } => {
                send(&Event::Listing(session.lift(start, end).map_err(|error| error.to_string())))?;
                continue;
            }
            Request::Register(name) => {
                send(&Event::Register(session.register(&name).map_err(|error| error.to_string())))?;
                continue;
            }
            Request::Flow(addr) => {
                settle_return(&mut session, addr);
                prepare(&mut session, &mut importer, &edits, addr, true);
                session.keep_flow(true);
                let flow = decompile(&mut session, &given, addr).map(|function| function.flow.unwrap_or_default());
                session.keep_flow(false);
                send(&Event::Flow(flow.map_err(|error| error.to_string())))?;
                continue;
            }
            Request::Addressed(addr) => {
                settle_return(&mut session, addr);
                prepare(&mut session, &mut importer, &edits, addr, true);
                session.keep_addresses(true);
                let c_text = decompile(&mut session, &given, addr).map(|function| function.c_text);
                session.keep_addresses(false);
                send(&text(c_text))?;
                continue;
            }
            Request::Locals(addr) => {
                settle_return(&mut session, addr);
                prepare(&mut session, &mut importer, &edits, addr, true);
                send(&Event::Locals(decompile(&mut session, &given, addr).map(|function| function.locals).map_err(|error| error.to_string())))?;
                continue;
            }
            Request::Recovered(ref name) => {
                let found = match session.recovered(name) {
                    Some(found) => Some(found),
                    None => match auto_function(name) {
                        Some(function) => {
                            settle_return(&mut session, function);
                            prepare(&mut session, &mut importer, &edits, function, true);
                            let _ = decompile(&mut session, &given, function);
                            session.recovered(name)
                        }
                        None => None,
                    },
                };
                send(&Event::Recovered(found.ok_or_else(|| format!("no struct `{name}` was recovered; decompile the function it comes from to see the names its structs have now"))))?;
                continue;
            }
            Request::Structs(addr) => {
                settle_return(&mut session, addr);
                prepare(&mut session, &mut importer, &edits, addr, true);
                let report = decompile(&mut session, &given, addr).map_err(|error| error.to_string()).map(|_| session.structs_of(addr).unwrap_or_default());
                send(&Event::Structs(report))?;
                continue;
            }
            Request::Declare(ref declaration) => {
                if let Some(importer) = &mut importer {
                    importer.mentioned(&mut session, declaration);
                }
                send(&text(session.declare(declaration).map(|()| String::new())))?;
                continue;
            }
            Request::Type(ref name) => {
                if let Some(importer) = &mut importer {
                    importer.mentioned(&mut session, name);
                }
                send(&text(session.type_layout(name)))?;
                continue;
            }
            Request::Edit(changed) => {
                let done = edit_in_place(&mut session, &analysis, &aliases, &edits, &changed).unwrap_or(false);
                // Results kept for later show the names as they were.
                ready.clear();
                edits = changed;
                send(&Event::Edited(done))?;
                continue;
            }
            Request::Callers(function, callers) => {
                given.insert(function, callers);
                continue;
            }
            Request::Decompile(addr) | Request::DecompileUnnamed(addr) | Request::Parameters(addr) => addr,
        };
        if let (Request::Decompile(_), Some((event, with_callers))) = (&request, ready.remove(&addr)) {
            // One that came out void before its callers were given returns a value if they read it,
            // and one that passes on a callee's result may return nothing if they do not.
            let void = matches!(&event, Event::Done { record, .. } if !record.returns_value);
            let overturned = |session: &mut Session, callers: &Callers| if void { session.callers_read(addr, callers) } else { session.callers_ignore(addr, callers) };
            if with_callers || !given.get(&addr).is_some_and(|callers| overturned(&mut session, callers)) {
                send(&event)?;
                continue;
            }
        }
        // A function that ends by jumping to another passes on what that one takes, and with
        // that one unknown it seems to pass on every register. So before a function is
        // decompiled for a caller's sake, the functions it jumps to are, last in the chain first.
        let mut jumped_first = Vec::new();
        if matches!(request, Request::Parameters(_)) && callees_first {
            tail_chain(&tail_callees, addr, &small, TAIL_DEPTH, &mut jumped_first);
        }
        // Decompiled for a caller's sake with every callee of its own known, a function comes
        // out as it would when asked for, so the result is kept for then.
        let keep = matches!(request, Request::Parameters(_)) && unknown(addr).iter().all(|callee| jumped_first.contains(callee));
        for target in jumped_first {
            settle_return(&mut session, target);
            session.keep_prototypes(!hands_on_registers);
            prepare(&mut session, &mut importer, &edits, target, false);
            // A failure here only leaves the caller as well off as it was.
            let _ = session.decompile(target);
            known.insert(target);
        }
        settle_return(&mut session, addr);
        session.keep_prototypes(callees_first || (jumped_to.contains(&addr) && !hands_on_registers));
        let start = Instant::now();
        prepare(&mut session, &mut importer, &edits, addr, true);
        // A function decompiled only for the parameters it takes, whose result no one sees, is
        // not given its callers here: reading them costs more than what it changes. Where the
        // session was given them before, it still takes what they read.
        let asked_for = matches!(request, Request::Decompile(_) | Request::DecompileUnnamed(_));
        session.name_arguments(!matches!(request, Request::DecompileUnnamed(_)));
        let result = if asked_for || keep { decompile(&mut session, &given, addr) } else { session.decompile(addr) };
        session.name_arguments(true);
        known.insert(addr);
        let ms = start.elapsed().as_secs_f64() * 1e3;
        let event = match result {
            Ok(function) => Event::Done {
                record: Box::new(FunctionRecord {
                    addr,
                    status: Status::Ok,
                    message: None,
                    ms,
                    params: function.param_count(),
                    storage: function.params.iter().map(|p| p.storage.clone()).collect(),
                    names: if function.params.iter().any(|p| !p.name.is_empty()) { function.params.iter().map(|p| p.name.clone()).collect() } else { Vec::new() },
                    shapes: function.params.iter().map(|p| Shape { kind: p.kind, size: p.size }).collect(),
                    returns_value: function.returns_value,
                    return_shape: function.returns_value.then_some(function.return_shape),
                    globals: function.globals,
                    members: function.members,
                    c_len: function.c_text.len(),
                    // The parent knows whether a child was lost before this one.
                    after_failure: false,
                    without: Vec::new(),
                    crashed: Vec::new(),
                }),
                c_text: (options.emit_c && (keep || asked_for)).then_some(function.c_text),
            },
            Err(error) => Event::Done { record: Box::new(FunctionRecord::failed(addr, Status::Error, error.to_string(), ms)), c_text: None },
        };
        if keep {
            // The caller only waits for this to finish.
            send(&Event::Callees(Vec::new()))?;
            ready.insert(addr, (event, given.contains_key(&addr)));
        } else {
            send(&event)?;
        }
    }
    Ok(())
}

/// Puts its address after the name of each variable, of those debug information types and of
/// `labels`, that shares its name with another or with a function: `count_00404018`. Static
/// variables of several files do, and the C has nothing else to tell them apart by.
fn tell_apart(analysis: &Analysis, typed: &mut [crate::types::Global], labels: &mut [(u64, Cow<str>)]) {
    // Which variables those are, counted through `typed` and on through `labels`.
    let shared: Vec<usize> = {
        let variables = typed.iter().map(|global| global.name.as_str()).chain(labels.iter().map(|label| &*label.1)).enumerate();
        // The first of each name, until it is among `shared`.
        let mut seen: recore::FxHashMap<&str, Option<usize>> = Default::default();
        seen.reserve(typed.len() + labels.len());
        let mut shared = Vec::new();
        for (index, name) in variables {
            match seen.entry(name) {
                Entry::Occupied(mut first) => shared.extend(first.insert(None).into_iter().chain([index])),
                Entry::Vacant(place) => drop(place.insert(Some(index))),
            }
        }
        for name in analysis.functions.iter().filter_map(|function| function.name.as_deref()) {
            shared.extend(seen.get_mut(name).and_then(Option::take));
        }
        shared
    };
    for index in shared {
        match index.checked_sub(typed.len()) {
            None => typed[index].name = format!("{}_{:08x}", typed[index].name, typed[index].addr),
            Some(index) => labels[index].1 = format!("{}_{:08x}", labels[index].1, labels[index].0).into(),
        }
    }
}

/// Reports on stderr that the engine did not take `what`, if `result` says so. Setup goes on.
fn refused<T>(what: impl std::fmt::Display, result: Result<T>) {
    if let Err(error) = result {
        eprintln!("{what}: {error:#}");
    }
}

/// The function a comment at `addr` goes to: the one its address is in, by where that starts.
fn comment_owner(analysis: &Analysis, addr: u64) -> Option<u64> {
    let function = analysis.functions.iter().find(|function| function.ranges.iter().any(|&(start, end)| (start..end).contains(&addr)))?;
    Some(function.fragment_of.unwrap_or(function.addr))
}

/// Brings `session` from the edits `before` to `after` without a new process, and says whether
/// it could. It cannot for a change to declarations or types, for a name taken away, or for a
/// function's name that a declaration mentions, since a declared prototype finds its function
/// by name as the session starts. Having said no, it may have made part of the change.
fn edit_in_place(session: &mut Session, analysis: &Analysis, aliases: &HashSet<u64>, before: &Edits, after: &Edits) -> Result<bool> {
    if before.declarations != after.declarations || before.types != after.types || before.names.keys().any(|addr| !after.names.contains_key(addr)) {
        return Ok(false);
    }
    if (before.structs != after.structs || before.holders != after.holders) && session.set_structs(&after.structs, &after.holders)? == Converged::Restart {
        return Ok(false);
    }
    let declared: HashSet<&str> = after.declarations.iter().flat_map(|text| text.split(|c: char| !(c.is_alphanumeric() || c == '_'))).collect();
    let is_function = |addr: u64| analysis.functions.binary_search_by_key(&addr, |f| f.addr).is_ok_and(|index| analysis.functions[index].fragment_of.is_none());
    for (&addr, name) in after.names.iter().filter(|&(addr, name)| before.names.get(addr) != Some(name)) {
        if !is_function(addr) {
            session.add_global(addr, name, after.types.get(&addr).map(String::as_str))?;
        } else if !aliases.contains(&addr) {
            // A stub of an import keeps the import's name, as it does in a new session.
            let old = session.rename_function(addr, name)?;
            if declared.contains(name.as_str()) || declared.contains(old.as_str()) {
                return Ok(false);
            }
        }
    }
    // A function's comments and variable names are set afresh wherever one of them changed.
    let commented: BTreeSet<u64> = before.comments.keys().chain(after.comments.keys()).filter(|&addr| before.comments.get(addr) != after.comments.get(addr)).filter_map(|&addr| comment_owner(analysis, addr)).collect();
    for function in commented {
        session.forget_comments(function);
        for (&addr, text) in after.comments.iter().filter(|&(&addr, _)| comment_owner(analysis, addr) == Some(function)) {
            session.add_comment(function, addr, text)?;
        }
    }
    let named: BTreeSet<u64> = before.locals.keys().chain(after.locals.keys()).filter(|&function| before.locals.get(function) != after.locals.get(function)).copied().collect();
    for function in named {
        session.forget_local_names(function);
        for (place, name) in after.locals.get(&function).into_iter().flatten() {
            session.name_local(function, place, name)?;
        }
    }
    Ok(true)
}

/// The names of the functions whose prototypes `declarations` set: those of `extern`
/// declarations.
pub fn declared_functions(declarations: &[String]) -> HashSet<&str> {
    let statements = declarations.iter().flat_map(|text| text.split(';')).map(str::trim);
    let heads = statements.filter(|statement| statement.starts_with("extern")).filter_map(|statement| statement.split_once('(').map(|head| head.0));
    heads.filter_map(|head| head.rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).find(|word| !word.is_empty())).collect()
}

/// Whether an imported function formats or scans with arguments it is handed as a list, as
/// `vsnprintf` and `vfscanf` do, under any of the names the C libraries give such routines.
fn takes_argument_list(import: &str) -> bool {
    let name = import.trim_start_matches('_');
    // `vprintf`, `vsnprintf`, `vasprintf`, `vfwprintf`, `vsscanf`; glibc's checked `vsnprintf_chk`;
    // the Microsoft runtime's `stdio_common_vfprintf`; and `vsyslog`, `verr`, `vwarn` and kin.
    let formatted = ["printf", "scanf"].iter().any(|family| name.split(family).next().is_some_and(|before| before.len() < name.len() && before.rsplit('_').next().is_some_and(|prefix| prefix.starts_with('v'))));
    formatted || matches!(name, "vsyslog" | "vsyslog_chk" | "verr" | "verrx" | "vwarn" | "vwarnx")
}

/// How many jumps from function to function are followed to learn what the first returns.
const TAIL_DEPTH: usize = 8;

/// Appends to `chain` the functions `addr` jumps to that pass `wanted`, each after the ones it
/// jumps to itself, so that decompiling them in this order tells each what it returns.
fn tail_chain(tail_callees: &CallGraph, addr: u64, wanted: &impl Fn(&u64) -> bool, depth: usize, chain: &mut Vec<u64>) {
    for target in tail_callees.get(&addr).into_iter().flatten() {
        let CallTarget::Function(callee) = *target else { continue };
        if depth > 0 && callee != addr && wanted(&callee) && !chain.contains(&callee) {
            tail_chain(tail_callees, callee, wanted, depth - 1, chain);
            chain.push(callee);
        }
    }
}

/// What each function calls, by entry point, imports included: the jumps that leave the
/// function for good, as [`Calls::tail_callees`] lists them.
type CallGraph = HashMap<u64, Vec<CallTarget>>;

/// What each function calls, read off the analysis's calls in its code, where a map of them
/// all would hold a large binary's millions of calls twice. A call is in the function whose
/// range it lies in, of those that start last at or before it, and a call to the function
/// itself counts for none.
struct Calls<'a> {
    /// Sorted by address.
    calls: &'a [CallSite],
    /// Every range of code, `(start, end, owner)`, sorted: `owner` is the entry of the function
    /// the range is part of.
    ranges: Vec<(u64, u64, u64)>,
    /// Indexes into `ranges`, by owner and then by start.
    by_owner: Vec<usize>,
}

impl<'a> Calls<'a> {
    fn new(analysis: &'a Analysis) -> Calls<'a> {
        let mut ranges: Vec<(u64, u64, u64)> =
            analysis.functions.iter().flat_map(|f| f.ranges.iter().map(move |&(start, end)| (start, end, f.fragment_of.unwrap_or(f.addr)))).collect();
        ranges.sort_unstable();
        let mut by_owner: Vec<usize> = (0..ranges.len()).collect();
        by_owner.sort_by_key(|&index| ranges[index].2);
        Calls { calls: &analysis.calls, ranges, by_owner }
    }

    /// The calls in range `index`: up to its end, or to where the next range starts.
    fn in_range(&self, index: usize) -> &'a [CallSite] {
        let (start, end, _) = self.ranges[index];
        let end = self.ranges.get(index + 1).map_or(end, |next| end.min(next.0));
        let calls = self.calls;
        &calls[calls.partition_point(|call| call.at < start)..calls.partition_point(|call| call.at < end.max(start))]
    }

    /// The calls of the function at `entry`, in address order.
    fn of(&self, entry: u64) -> impl Iterator<Item = &'a CallSite> + '_ {
        let first = self.by_owner.partition_point(|&index| self.ranges[index].2 < entry);
        self.by_owner[first..]
            .iter()
            .take_while(move |&&index| self.ranges[index].2 == entry)
            .flat_map(|&index| self.in_range(index))
            .filter(move |call| call.target != CallTarget::Function(entry))
    }

    /// The jumps each function leaves by for good, by entry point.
    fn tail_callees(&self) -> CallGraph {
        let mut tail = CallGraph::new();
        for (index, &(_, _, owner)) in self.ranges.iter().enumerate() {
            for call in self.in_range(index).iter().filter(|call| call.tail && !call.conditional && call.target != CallTarget::Function(owner)) {
                tail.entry(owner).or_default().push(call.target);
            }
        }
        tail
    }
}

/// A worker gets this long to load its binary and declare every function.
const SETUP_LIMIT: Duration = Duration::from_secs(300);

/// A running child and the pipes to it. Dropping it kills the child.
struct Process {
    child: Child,
    stdin: ChildStdin,
    events: Receiver<Event>,
    stderr: Option<JoinHandle<String>>,
    /// The child has reported that its session is set up.
    ready: bool,
    /// The functions whose callers the child was given.
    told: HashSet<u64>,
}

/// How a request went wrong, with the child gone.
struct Failure {
    status: Status,
    message: String,
}

impl Process {
    fn start(mut command: Command) -> Result<Process> {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().context("spawning worker")?;
        let stdin = child.stdin.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let mut stderr = child.stderr.take().expect("piped");
        let (sender, events) = mpsc::channel();
        // Reading and draining each get a thread, so the caller only ever waits on a channel
        // with a timeout and a full pipe never blocks the child.
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let Ok(event) = serde_json::from_str(&line) else { break };
                if sender.send(event).is_err() {
                    break;
                }
            }
        });
        let drain = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        Ok(Process { child, stdin, events, stderr: Some(drain), ready: false, told: HashSet::new() })
    }

    /// Waits for the child to finish setting up.
    fn wait_ready(&mut self) -> Result<(), Failure> {
        if self.ready {
            return Ok(());
        }
        match self.events.recv_timeout(SETUP_LIMIT) {
            Ok(Event::Ready) => {
                self.ready = true;
                Ok(())
            }
            Ok(_) => Err(Failure { status: Status::Crash, message: "worker answered before it was asked".into() }),
            Err(error) => {
                let how = self.end(error == RecvTimeoutError::Timeout);
                Err(Failure { status: Status::Crash, message: format!("worker stopped during setup: {how}") })
            }
        }
    }

    /// Sends one request and waits up to `timeout` for the answer, with the calls to the function
    /// it decompiles first if `callers` has them and the child was not given them yet. Setup
    /// still under way does not count towards `timeout`.
    fn ask(&mut self, request: Request, callers: &HashMap<u64, Callers>, timeout: Duration) -> Result<Event, Failure> {
        self.wait_ready()?;
        let mut lines = String::new();
        if let Some((&function, calls)) = request.function().and_then(|function| callers.get_key_value(&function))
            && self.told.insert(function)
        {
            lines = serde_json::to_string(&Request::Callers(function, calls.clone())).expect("plain data") + "\n";
        }
        lines += &serde_json::to_string(&request).expect("plain data");
        // A failed write means the child is gone, which the receive below reports.
        let _ = writeln!(self.stdin, "{lines}").and_then(|()| self.stdin.flush());
        match self.events.recv_timeout(timeout) {
            Ok(Event::Ready) | Err(RecvTimeoutError::Disconnected) => Err(Failure { status: Status::Crash, message: self.end(false) }),
            Ok(event) => Ok(event),
            // The child is still busy; dropping this process kills it.
            Err(RecvTimeoutError::Timeout) => Err(Failure { status: Status::Timeout, message: format!("no result after {timeout:.0?}") }),
        }
    }

    /// Kills the child if it is still running and describes how it ended.
    fn end(&mut self, kill: bool) -> String {
        if kill {
            let _ = self.child.kill();
        }
        let how = match self.child.wait() {
            Ok(status) => status.signal().map_or_else(|| format!("exited with {status}"), |signal| format!("killed by signal {signal}")),
            Err(error) => error.to_string(),
        };
        // The end of stderr usually names the cause: an assertion, a panic, an abort message.
        let stderr = self.stderr.take().and_then(|drain| drain.join().ok()).unwrap_or_default();
        let tail: String = stderr.trim().chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect();
        if tail.is_empty() { how } else { format!("{how}: {tail}") }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Why a request got no answer of the kind it asks for.
fn unexpected(answer: Result<Event, Failure>) -> String {
    match answer {
        Ok(_) => "the decompiler process answered something else".into(),
        Err(failure) => format!("the decompiler process failed and was replaced: {}", failure.message),
    }
}

/// A child process with a warm session for one binary. A child that dies or stalls is replaced
/// by a new one, so a failure costs the one function and the parameters kept so far.
pub struct Worker {
    command: Box<dyn Fn() -> Command + Send>,
    options: Options,
    process: Option<Process>,
    /// Functions that took a child down. They are no longer decompiled ahead of their callers,
    /// nor in a replay.
    avoid: HashSet<u64>,
    /// Whether a child has been lost to a timeout or a crash, and what it knew with it.
    lost: bool,
    /// The functions that crashed a child since the last record: see [`FunctionRecord::crashed`].
    crashed: Vec<u64>,
    /// The calls to each function given with [`Worker::callers`].
    callers: HashMap<u64, Callers>,
    /// See [`Worker::until`].
    until: Option<Instant>,
    /// See [`Worker::callees_left`].
    callees_left: usize,
}

impl Worker {
    /// Starts a child without waiting for it, so that it sets up while the caller does other
    /// work. `command` must build a program that ends up calling [`serve`] with the two arguments
    /// appended here: the binary's path and the options as JSON.
    pub fn new(command: impl Fn() -> Command + Send + 'static, binary: &Path, options: &Options) -> Worker {
        let mut worker = Worker::idle(command, binary, options);
        worker.process = Process::start((worker.command)()).ok();
        worker
    }

    /// As [`Worker::new`], but the child is started by the first request, for a caller that may
    /// make none.
    pub fn idle(command: impl Fn() -> Command + Send + 'static, binary: &Path, options: &Options) -> Worker {
        let (binary, json) = (binary.to_path_buf(), serde_json::to_string(options).expect("plain data"));
        let command = move || {
            let mut command = command();
            command.arg(&binary).arg(&json);
            command
        };
        Worker { command: Box::new(command), options: options.clone(), process: None, avoid: HashSet::new(), lost: false, crashed: Vec::new(), callers: HashMap::new(), until: None, callees_left: 0 }
    }

    /// Gives the callers of `function`, as [`returning_callers`] picks them, for every later
    /// decompilation of it that is shown: one asked for, and one ahead of a caller that is kept for
    /// when it is. `callers` runs the first time a function is given. A function whose own code
    /// shows no value returned is then taken as returning one where the code after a call reads the
    /// result, and one that only passes on another's result as returning nothing where none does.
    /// Without them it stays as its own code has it.
    pub fn callers(&mut self, function: u64, callers: impl FnOnce() -> Callers) {
        self.callers.entry(function).or_insert_with(callers);
    }

    /// From `until` on, no callee is decompiled ahead of its caller any more, and a function that
    /// crashed its child is not tried again, so that what is under way comes to an end. `None`
    /// sets no end.
    pub fn until(&mut self, until: Option<Instant>) {
        self.until = until;
        self.callees_left = 0;
    }

    /// Whether the time given with [`Worker::until`] is over.
    pub fn out_of_time(&self) -> bool {
        self.until.is_some_and(|until| Instant::now() >= until)
    }

    /// How many callees of the function asked for last were not decompiled ahead of it, because
    /// the time was over. Those done are kept, so the next request for it goes on from there.
    pub fn callees_left(&self) -> usize {
        self.callees_left
    }

    /// Decompiles one function. If the child dies or exceeds `timeout`, the record says so.
    /// With [`Options::callees_first`] the function's callees are decompiled before it, each
    /// within `timeout` of its own.
    pub fn decompile(&mut self, addr: u64, timeout: Duration) -> (FunctionRecord, Option<String>) {
        self.decompile_as(Request::Decompile, addr, timeout)
    }

    /// As [`Worker::decompile`], without the names of parameters in the C, which one build of a
    /// program can have where another does not and which move the ends of lines.
    pub fn decompile_unnamed(&mut self, addr: u64, timeout: Duration) -> (FunctionRecord, Option<String>) {
        self.decompile_as(Request::DecompileUnnamed, addr, timeout)
    }

    fn decompile_as(&mut self, request: fn(u64) -> Request, addr: u64, timeout: Duration) -> (FunctionRecord, Option<String>) {
        let ahead = self.callees_first(addr, timeout);
        // A function's own failure is its own; one before it, as of a callee just now, is not.
        let lost_before = self.lost;
        let mut without: Vec<u64> = self.avoid.iter().copied().collect();
        without.sort_unstable();
        let start = Instant::now();
        let mut result = self.ask(request(addr), timeout);
        if let Err(failure) = &result {
            self.avoid.insert(addr);
            // Known parameters at its calls can send a function astray that decompiles well
            // without them. The new child knows none. One that ran out of time is not tried
            // again: none in the corpora that reaches 30 seconds is done in them without either,
            // and the caller would wait twice.
            if ahead > 0 && failure.status != Status::Timeout && !self.out_of_time() {
                result = self.ask(request(addr), timeout);
            }
        }
        let (record, c_text) = match result {
            // A retry that succeeded ran in a child that knew none of the kept parameters.
            Ok(Event::Done { record, c_text }) => (FunctionRecord { after_failure: self.lost, ..*record }, c_text),
            Ok(_) => (FunctionRecord::failed(addr, Status::Crash, "worker answered something else".into(), 0.0), None),
            Err(failure) => {
                // The time a new child took to set up is not the function's.
                let took = if failure.status == Status::Timeout { timeout } else { start.elapsed() };
                (FunctionRecord::failed(addr, failure.status, failure.message, took.as_secs_f64() * 1e3), None)
            }
        };
        // One that took a child down can work when asked for again. This child then knows what
        // `without` says it does not, so it counts as lost, and the next is made without.
        self.lost |= without.contains(&addr);
        (FunctionRecord { after_failure: record.after_failure || lost_before, without, crashed: std::mem::take(&mut self.crashed), ..record }, c_text)
    }

    /// Whether a child has been lost since this worker started or [`Worker::replay`] last made
    /// up for it.
    pub fn lost(&self) -> bool {
        self.lost
    }

    /// Makes up for a lost child: a new one decompiles `done`, the functions the worker was asked
    /// for so far, in the same order, so that it holds the parameters the lost one did. Those that took a
    /// child down are left out, as [`FunctionRecord::without`] then says, and the results are dropped. Should another take the new child
    /// down, the worker has lost a child again.
    pub fn replay(&mut self, done: impl IntoIterator<Item = u64>, timeout: Duration) {
        self.process = None;
        self.lost = false;
        for addr in done {
            if !self.avoid.contains(&addr) {
                self.decompile(addr, timeout);
            }
        }
    }

    /// With [`Options::callees_first`], decompiles the callees of the function at `addr` whose
    /// parameters the child does not hold yet, each within `timeout`. Returns how many it did
    /// since the child last started.
    fn callees_first(&mut self, addr: u64, timeout: Duration) -> usize {
        let mut ahead = 0;
        self.callees_left = 0;
        if self.options.callees_first
            && let Ok(Event::Callees(callees)) = self.ask(Request::Callees(addr), timeout)
        {
            for (index, &callee) in callees.iter().enumerate() {
                if self.out_of_time() {
                    self.callees_left = callees.len() - index;
                    break;
                }
                if self.avoid.contains(&callee) {
                    continue;
                }
                match self.ask(Request::Parameters(callee), timeout) {
                    Ok(_) => ahead += 1,
                    // The new child starts without the parameters of the callees before this one.
                    Err(_) => {
                        self.avoid.insert(callee);
                        ahead = 0;
                    }
                }
            }
        }
        ahead
    }

    /// Disassembles `[start, end)`, with raw p-code per instruction if `pcode`.
    pub fn listing(&mut self, start: u64, end: u64, pcode: bool, timeout: Duration) -> Result<Vec<Instruction>, String> {
        match self.ask(Request::Listing { start, end, pcode }, timeout) {
            Ok(Event::Listing(listing)) => listing,
            other => Err(unexpected(other)),
        }
    }

    /// Lifts `[start, end)` to raw p-code for a program to run: see [`Session::lift`].
    pub fn lift(&mut self, start: u64, end: u64, timeout: Duration) -> Result<Vec<Instruction>, String> {
        match self.ask(Request::Lift { start, end }, timeout) {
            Ok(Event::Listing(listing)) => listing,
            other => Err(unexpected(other)),
        }
    }

    /// The space, offset and size of the register `name`: see [`Session::register`].
    pub fn register(&mut self, name: &str, timeout: Duration) -> Result<(String, u64, u32), String> {
        match self.ask(Request::Register(name.to_string()), timeout) {
            Ok(Event::Register(place)) => place,
            other => Err(unexpected(other)),
        }
    }

    /// The data flow of the function at `addr`, which costs one decompilation.
    pub fn flow(&mut self, addr: u64, timeout: Duration) -> Result<Flow, String> {
        self.callees_first(addr, timeout);
        match self.ask(Request::Flow(addr), timeout) {
            Ok(Event::Flow(flow)) => flow,
            other => Err(unexpected(other)),
        }
    }

    /// The C of the function at `addr` with the address of its instruction before each line.
    pub fn addressed(&mut self, addr: u64, timeout: Duration) -> Result<String, String> {
        self.callees_first(addr, timeout);
        match self.ask(Request::Addressed(addr), timeout) {
            Ok(Event::Text(text)) => text,
            other => Err(unexpected(other)),
        }
    }

    /// The variables of the function at `addr`, which costs one decompilation.
    pub fn locals(&mut self, addr: u64, timeout: Duration) -> Result<Vec<Local>, String> {
        self.callees_first(addr, timeout);
        match self.ask(Request::Locals(addr), timeout) {
            Ok(Event::Locals(locals)) => locals,
            other => Err(unexpected(other)),
        }
    }

    /// The recovered struct `name` and those it points to: see [`Session::recovered`]. Its
    /// function is decompiled first if the child has not.
    pub fn recovered(&mut self, name: &str, timeout: Duration) -> Result<Recovered, String> {
        if let Some(function) = auto_function(name) {
            self.callees_first(function, timeout);
        }
        match self.ask(Request::Recovered(name.to_string()), timeout) {
            Ok(Event::Recovered(found)) => found,
            other => Err(unexpected(other)),
        }
    }

    /// What struct recovery made of the objects of the function at `addr`, which costs one
    /// decompilation: see [`Session::structs_of`].
    pub fn structs(&mut self, addr: u64, timeout: Duration) -> Result<StructReport, String> {
        self.callees_first(addr, timeout);
        match self.ask(Request::Structs(addr), timeout) {
            Ok(Event::Structs(report)) => report,
            other => Err(unexpected(other)),
        }
    }

    /// Checks that the engine takes a C declaration. The child's session keeps it, but only a
    /// declaration among the binary's edits is there again after [`Worker::update`].
    pub fn declare(&mut self, declaration: &str, timeout: Duration) -> Result<(), String> {
        match self.ask(Request::Declare(declaration.to_string()), timeout) {
            Ok(Event::Text(result)) => result.map(drop),
            other => Err(unexpected(other)),
        }
    }

    /// Describes a data type: see [`Session::type_layout`].
    pub fn type_layout(&mut self, name: &str, timeout: Duration) -> Result<String, String> {
        match self.ask(Request::Type(name.to_string()), timeout) {
            Ok(Event::Text(result)) => result,
            other => Err(unexpected(other)),
        }
    }

    /// Brings the child up to `edits`, the binary's edits as just saved, and says whether it
    /// took them in place. The child takes names, comments, variable names, new structs and
    /// names of fields in place and keeps the parameters it has found. Any other change
    /// replaces it with a new child, which reads the edits from their file and sets up before
    /// the next request.
    pub fn update(&mut self, edits: &Edits, timeout: Duration) -> bool {
        // With no child, the next one reads the file.
        let in_place = self.process.is_some() && matches!(self.ask(Request::Edit(edits.clone()), timeout), Ok(Event::Edited(true)));
        if self.process.is_some() && !in_place {
            self.process = Process::start((self.command)()).ok();
        }
        in_place
    }

    /// Waits until a child is set up, so that what is timed next is the decompiler alone.
    pub fn ready(&mut self) -> bool {
        let ready = self.process().and_then(Process::wait_ready).is_ok();
        if !ready {
            self.process = None;
        }
        ready
    }

    /// The most memory the running child has held at once, in bytes, if one is running.
    pub fn peak_bytes(&self) -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.process.as_ref()?.child.id())).ok()?;
        let kib = status.lines().find_map(|line| line.strip_prefix("VmHWM:"))?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
        Some(kib << 10)
    }

    /// The child, started now if the last one is gone. A child can also have died while idle,
    /// which is not the doing of the function asked for next.
    fn process(&mut self) -> Result<&mut Process, Failure> {
        if self.process.as_mut().is_none_or(|process| !matches!(process.child.try_wait(), Ok(None))) {
            // A child that died while idle takes the kept parameters with it too.
            self.lost |= self.process.as_ref().is_some_and(|process| process.ready);
            let started = Process::start((self.command)());
            self.process = Some(started.map_err(|error| Failure { status: Status::Error, message: format!("{error:#}") })?);
        }
        Ok(self.process.as_mut().expect("started above"))
    }

    /// Asks the child, starting one if the last one is gone.
    fn ask(&mut self, request: Request, timeout: Duration) -> Result<Event, Failure> {
        self.process()?;
        let process = self.process.as_mut().expect("started above");
        let function = request.function();
        let result = process.ask(request, &self.callers, timeout);
        // Only a child that had set up held any parameters to lose.
        let held = process.ready;
        if let Err(failure) = &result {
            self.process = None;
            self.lost |= held;
            if held && failure.status == Status::Crash {
                self.crashed.extend(function);
            }
        }
        result
    }
}
