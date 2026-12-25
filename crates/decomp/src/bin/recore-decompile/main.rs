//! Decompiles whole corpora with Ghidra's engine, one disposable child process per shard.

mod imports;
mod members;
mod noise;
mod params;
mod report;
mod run;
mod structs;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use recore_decomp::Style;
use recore_decomp::isolate::{self, JumpTables, Options};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// What every child process is told to do.
#[derive(clap::Args, Clone)]
struct WorkerOptions {
    #[arg(long, value_enum, default_value = "decompile")]
    style: StyleArg,
    /// Also write the C text to `<out-dir>/<name>.c`.
    #[arg(long)]
    emit_c: bool,
    /// Where switch targets come from: recore's jump tables, the engine's own recovery, or
    /// recore's for PE images and raw firmware and the engine's otherwise.
    #[arg(long, value_enum, default_value = "auto")]
    jump_tables: JumpTablesArg,
    /// Address space per child process, in GiB, beyond what loading the binary took. Past it the
    /// engine's allocations fail and the function is reported as an error.
    #[arg(long, default_value_t = 4)]
    memory_gb: u64,
    /// Decompile the functions a function calls before the function itself, so that its calls
    /// pass the parameters they were found to take.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    callees_first: bool,
    /// Record what the C names at each load and store, for the `members` command.
    #[arg(long)]
    members: bool,
}

#[derive(ValueEnum, Clone, Copy)]
enum JumpTablesArg {
    Auto,
    Recore,
    Engine,
}

#[derive(ValueEnum, Clone, Copy)]
enum StyleArg {
    Decompile,
    Normalize,
    Paramid,
}

impl From<&WorkerOptions> for Options {
    fn from(options: &WorkerOptions) -> Options {
        Options {
            style: match options.style {
                StyleArg::Decompile => Style::Decompile,
                StyleArg::Normalize => Style::Normalize,
                StyleArg::Paramid => Style::ParamId,
            },
            emit_c: options.emit_c,
            jump_tables: match options.jump_tables {
                JumpTablesArg::Auto => JumpTables::Auto,
                JumpTablesArg::Recore => JumpTables::Recore,
                JumpTablesArg::Engine => JumpTables::Engine,
            },
            memory_gb: options.memory_gb,
            callees_first: options.callees_first,
            members: options.members,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Decompiles every function of every binary in a directory, writing `<out-dir>/<name>.json`
    /// and `<out-dir>/summary.json`.
    Corpus {
        bin_dir: PathBuf,
        out_dir: PathBuf,
        /// Child processes running at once.
        #[arg(long, default_value_t = std::thread::available_parallelism().map_or(1, usize::from))]
        jobs: usize,
        /// Wall-clock seconds one function may take before its child is killed.
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
        /// Functions per child process. Each sets up the binary and decompiles the small callees
        /// of its own functions again: on a kernel image of 71,920 functions, 9000 with 8 jobs
        /// takes a third less time than 1000. The C of many functions depends on it, so two runs
        /// to compare take the same.
        #[arg(long, default_value_t = 1000)]
        shard: usize,
        /// Decompile only this many functions of each binary, chosen from its debug file in
        /// `--debug-dir`, the same each run. Binaries without one, or whose debug file lists no
        /// function, are left out.
        #[arg(long, requires = "debug_dir", group = "listed")]
        sample: Option<usize>,
        /// Decompile every function the debug file in `--debug-dir` lists, and the other pieces of
        /// the ones the compiler split. Assembly without debug information is not among them.
        #[arg(long, requires = "debug_dir", group = "listed")]
        whole: bool,
        /// Where `<name>.debug` of each binary is, for `--sample` and `--whole`.
        #[arg(long, requires = "listed")]
        debug_dir: Option<PathBuf>,
        #[command(flatten)]
        worker: WorkerOptions,
    },
    /// Prints the decompiled C of chosen functions of one binary.
    Function {
        binary: PathBuf,
        /// Hex addresses, or names the image carries (exports and symbols).
        functions: Vec<String>,
        /// Decompile every function instead.
        #[arg(long)]
        all: bool,
        /// Child processes for `--all`.
        #[arg(long, default_value_t = std::thread::available_parallelism().map_or(1, usize::from))]
        jobs: usize,
        /// Wall-clock seconds one function may take.
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
        #[command(flatten)]
        worker: WorkerOptions,
    },
    /// Compares the parameter counts of a `corpus` run, and whether each function returns a
    /// value, with DWARF in `<debug-dir>/<name>.debug`.
    Params {
        out_dir: PathBuf,
        debug_dir: PathBuf,
        /// Another `corpus` run of the same functions, by the build to compare with. Prints each
        /// count that moved over the functions both runs decompiled. Fails when more functions
        /// failed, and otherwise with exit status 3 when a count fell, each on a `Worse:` line.
        #[arg(long)]
        against: Option<PathBuf>,
        #[arg(long, default_value_t = std::thread::available_parallelism().map_or(1, usize::from))]
        jobs: usize,
        /// Mismatches to print.
        #[arg(long, default_value_t = 0)]
        list: usize,
    },
    /// Scores the struct members a `corpus` run with `--members` names in arm64 code against the
    /// DWARF of `<debug-dir>/<name>.debug`: at each load and store whose base register holds a
    /// variable that points to a struct, whether the C names that struct's member there.
    Members {
        out_dir: PathBuf,
        debug_dir: PathBuf,
        /// Another `corpus` run with `--members`, by the build to compare with. Prints how many
        /// accesses moved from each class to each other. Exits with status 3 when fewer are
        /// right or more are wrong, each on a `Worse:` line.
        #[arg(long)]
        against: Option<PathBuf>,
        /// Wrong accesses to print, at even steps through all of them.
        #[arg(long, default_value_t = 0)]
        list: usize,
        /// The class `--list` prints instead of the wrong ones.
        #[arg(long, value_enum, default_value = "wrong")]
        class: members::Class,
        /// Where `--list` starts, to print others than the last time.
        #[arg(long, default_value_t = 0)]
        skip: usize,
    },
    /// Scores the structs recovered for pointer parameters against the DWARF of each binary in
    /// `<corpus>/bin` that has `<corpus>/debug/<name>.debug`, decompiling a sample of its
    /// functions as the census does: every so many, the same each run, without debug
    /// information or edits.
    Structs {
        /// Corpus directories, each with `bin/` and `debug/`.
        corpora: Vec<PathBuf>,
        /// The binaries struct recovery was tuned on, one `<corpus>/bin/<name>` a line, as
        /// `bench/set.txt` lists them. Scored apart from the others.
        #[arg(long)]
        tuning: Option<PathBuf>,
        /// Functions per binary.
        #[arg(long, default_value_t = 200)]
        sample: usize,
        /// Binaries scored at once, each with its own decompiler process.
        #[arg(long, default_value_t = 6)]
        jobs: usize,
        /// Wall-clock seconds one function may take.
        #[arg(long, default_value_t = 20.0)]
        timeout: f64,
        /// Write each scored struct, and each parameter refused one, as a JSON line here.
        #[arg(long)]
        cases: Option<PathBuf>,
    },
    /// Prints how much of the C of a `corpus` run with `--emit-c` is hard to read: flags kept as
    /// bits of a status register, values seen only as their bytes, registers no convention
    /// accounts for, lines that spell out what C leaves unsaid, and lines of the sequences a
    /// kernel's compiler inlines everywhere.
    Noise {
        out_dir: PathBuf,
        /// Also list the functions or lines that carry this mark, by the name the report gives it.
        #[arg(long)]
        list: Option<String>,
    },
    /// Prints how many calls to imported functions in a directory of binaries have a prototype,
    /// and from which table.
    Imports {
        bin_dir: PathBuf,
        /// Imports without a prototype to print, most-called first.
        #[arg(long, default_value_t = 0)]
        list: usize,
    },
    /// Prints how many functions of the arm64 kernels and modules in a directory have a kCFI hash
    /// before them, how many take a prototype from it, how many take one from the hashes and the BTF
    /// of the file together, and how many binaries hash in each spelling.
    Kcfi { bin_dir: PathBuf },
    /// Reads a binary's debug information and gives its types to a decompiler session, printing
    /// what was found and how long each step took, and how long a child takes to be ready with
    /// the debug information and without.
    DebugInfo { binary: PathBuf },
    /// Child process of the other commands: see `recore_decomp::isolate`.
    #[command(hide = true)]
    Worker { binary: PathBuf, options: String },
}

#[global_allocator]
static ALLOCATOR: recore_decomp::MiMalloc = recore_decomp::MiMalloc;

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Corpus { bin_dir, out_dir, jobs, timeout, shard, sample, whole, debug_dir, worker } => {
            let which = if whole { Some(run::Listed::Whole) } else { sample.map(run::Listed::Sample) };
            run::corpus(&run::Config { bin_dir, out_dir, jobs, timeout: Duration::from_secs_f64(timeout), shard, worker: (&worker).into(), listed: which.zip(debug_dir) })
        }
        Command::Function { binary, functions, all, jobs, timeout, worker } => {
            run::functions(&binary, &functions, all, jobs, Duration::from_secs_f64(timeout), &(&worker).into())
        }
        Command::Params { out_dir, debug_dir, against, jobs, list } => match against {
            Some(base) => params::against(&base, &out_dir, &debug_dir, jobs),
            None => params::compare(&out_dir, &debug_dir, jobs, list),
        },
        Command::Members { out_dir, debug_dir, against, list, class, skip } => members::score(&out_dir, &debug_dir, against.as_deref(), &members::List { count: list, class, skip }),
        Command::Structs { corpora, tuning, sample, jobs, timeout, cases } => {
            let tuning = match tuning {
                Some(list) => std::fs::read_to_string(list)?.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).map(String::from).collect(),
                None => Default::default(),
            };
            // Each package unpacked as `<corpus>/pkgs/<source>/x/<package>`.
            let mut roots = Vec::new();
            for sources in corpora.iter().filter_map(|corpus| std::fs::read_dir(corpus.join("pkgs")).ok()).flatten().flatten() {
                roots.extend(std::fs::read_dir(sources.path().join("x")).into_iter().flatten().flatten().map(|package| package.path()));
            }
            structs::score(&structs::Config { corpora, roots, tuning, sample, jobs, timeout: Duration::from_secs_f64(timeout), cases })
        }
        Command::Noise { out_dir, list } => noise::report(&out_dir, list.as_deref()),
        Command::Imports { bin_dir, list } => imports::coverage(&bin_dir, list),
        Command::Kcfi { bin_dir } => imports::kcfi(&bin_dir),
        Command::DebugInfo { binary } => imports::debug_info(&binary),
        Command::Worker { binary, options } => isolate::serve(&binary, &options),
    }
}
