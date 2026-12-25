//! The parent side of a corpus run: plans shards, supervises child processes, writes reports.

use std::collections::HashMap;
use std::fs::{File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use recore::program::Program;
use recore_decomp::Callers;
use recore_decomp::isolate::{FunctionRecord, Options, Status, Worker, returning_callers};

use crate::report::{BinaryReport, Slow, Summary};

pub struct Config {
    pub bin_dir: PathBuf,
    pub out_dir: PathBuf,
    pub jobs: usize,
    pub timeout: Duration,
    pub shard: usize,
    pub worker: Options,
    /// Decompile what the debug file `<dir>/<name>.debug` of each binary lists, the same each run:
    /// every so many of its functions, up to this many, or all of its code. Binaries without a
    /// debug file, or whose debug file lists none, are left out.
    pub listed: Option<(Listed, PathBuf)>,
}

/// Which of the functions a debug file lists to decompile.
#[derive(Clone, Copy)]
pub enum Listed {
    Sample(usize),
    /// All of them, and the other pieces of split ones.
    Whole,
}

/// One binary's functions and the results collected for it so far.
struct Binary {
    name: String,
    path: PathBuf,
    /// Entry points to decompile. Cold fragments are not among them: the decompiler reaches
    /// them from the function they belong to.
    functions: Vec<u64>,
    /// How many of recore's entries were left out as fragments.
    fragments: usize,
    /// Shards not yet finished; the reports are written when it reaches zero.
    pending: usize,
    /// The calls to each of `functions`, read once for all its shards: see [`callers_of`].
    callers: Arc<CallersOf>,
    records: Vec<FunctionRecord>,
    c_text: Vec<(u64, String)>,
}

/// The directory whose locks runs that go on at once share, and how many there are, as `<count>:<dir>`.
const SLOTS_VAR: &str = "RECORE_DECOMPILE_SLOTS";

/// The right to run one more child, given back when dropped. Without [`SLOTS_VAR`] `--jobs` alone
/// says how many run. With it, check.sh starts one run per corpus, and they fill each other's gaps
/// without more children than cores, which would take some functions past their time limit.
fn slot() -> Result<Option<File>> {
    let Ok(slots) = std::env::var(SLOTS_VAR) else { return Ok(None) };
    let (count, dir) = slots.split_once(':').context("RECORE_DECOMPILE_SLOTS is not <count>:<dir>")?;
    let count: usize = count.parse().context("the count of RECORE_DECOMPILE_SLOTS")?;
    anyhow::ensure!(count > 0, "RECORE_DECOMPILE_SLOTS has no slot");
    loop {
        for index in 0..count {
            let file = File::create(Path::new(dir).join(index.to_string())).with_context(|| format!("a slot in {dir}"))?;
            match file.try_lock() {
                Ok(()) => return Ok(Some(file)),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(error)) => return Err(error).context("locking a slot"),
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs `work` on every item, on up to `jobs` threads.
fn for_each<T: Sync>(items: &[T], jobs: usize, work: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, items.len().max(1)) {
            scope.spawn(|| {
                while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                    work(item);
                }
            });
        }
    });
}

pub fn corpus(config: &Config) -> Result<()> {
    // Before any thread takes one, so that a wrong setting ends the run.
    drop(slot()?);
    std::fs::create_dir_all(&config.out_dir)?;
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&config.bin_dir)?.map(|e| Ok(e?.path())).collect::<Result<_>>()?;
    paths.sort();
    let start = Instant::now();

    // The parent analyzes each binary only to learn which functions exist and the calls to
    // them. Each child repeats the analysis, which costs far less than shipping the result to it
    // would save.
    let planned: Mutex<Vec<Binary>> = Mutex::new(Vec::new());
    let functions_of = |path: &PathBuf| match &config.listed {
        Some((listed, debug_dir)) => listed_in(path, *listed, debug_dir),
        None => plan(path),
    };
    for_each(&paths, config.jobs, |path| match functions_of(path) {
        Ok(mut binary) => {
            binary.callers = Arc::new(callers_of(path, &binary.functions));
            planned.lock().unwrap().push(binary);
        }
        Err(error) => eprintln!("{}: skipped: {error:#}", path.display()),
    });
    let mut binaries = planned.into_inner().unwrap();
    // Largest first, so the long ones do not all finish last on a few threads.
    binaries.sort_by_key(|b| std::cmp::Reverse(b.functions.len()));

    // Functions are dealt round-robin, because neighbours tend to be similar in size.
    let mut shards: Vec<(usize, Vec<u64>)> = Vec::new();
    for (index, binary) in binaries.iter_mut().enumerate() {
        let count = binary.functions.len().div_ceil(config.shard).max(1);
        binary.pending = count;
        shards.extend((0..count).map(|i| (index, binary.functions.iter().copied().skip(i).step_by(count).collect())));
    }
    eprintln!("{} binaries, {} functions, {} shards, {} jobs", binaries.len(), binaries.iter().map(|b| b.functions.len()).sum::<usize>(), shards.len(), config.jobs);

    let binaries: Vec<Mutex<Binary>> = binaries.into_iter().map(Mutex::new).collect();
    let fragments: usize = binaries.iter().map(|b| b.lock().unwrap().fragments).sum();
    let finished: Mutex<Vec<(String, Vec<FunctionRecord>)>> = Mutex::new(Vec::new());
    for_each(&shards, config.jobs, |(index, addrs)| {
        let (path, callers) = {
            let binary = binaries[*index].lock().unwrap();
            (binary.path.clone(), binary.callers.clone())
        };
        let held = slot().expect("a slot was free to take before");
        let (records, c_text) = run_shard(worker(&config.worker, &path), config.timeout, addrs, &callers);
        drop(held);
        let mut binary = binaries[*index].lock().unwrap();
        binary.records.extend(records);
        binary.c_text.extend(c_text);
        binary.pending -= 1;
        if binary.pending == 0 {
            match finish(config, &mut binary) {
                Ok(records) => finished.lock().unwrap().push((binary.name.clone(), records)),
                Err(error) => eprintln!("{}: writing reports failed: {error:#}", binary.name),
            }
        }
    });

    let summary = summarize(config, &finished.into_inner().unwrap(), fragments, start.elapsed());
    std::fs::write(config.out_dir.join("summary.json"), serde_json::to_vec_pretty(&summary)?)?;
    print_summary(&summary);
    Ok(())
}

fn plan(path: &Path) -> Result<Binary> {
    let image = recore::Image::load(path)?;
    let analysis = recore::analyze(&image);
    let (fragments, functions): (Vec<_>, Vec<_>) = analysis.functions.iter().partition(|f| f.fragment_of.is_some());
    Ok(Binary {
        name: image.name.clone(),
        path: path.to_path_buf(),
        functions: functions.iter().map(|f| f.addr).collect(),
        fragments: fragments.len(),
        pending: 0,
        callers: Arc::default(),
        records: Vec::new(),
        c_text: Vec::new(),
    })
}

/// The functions that the debug file of the binary at `path` lists, as `which` says. They come from
/// the debug file and not from the analysis, so that a change to the analysis changes neither which
/// functions are decompiled nor which others a worker decompiles before each.
fn listed_in(path: &Path, which: Listed, debug_dir: &Path) -> Result<Binary> {
    // A raw image goes by the name of its layout, as its debug file does.
    let name = if recore::layout::is_layout(path) { path.file_stem() } else { path.file_name() };
    let name = name.context("no file name")?.to_string_lossy().into_owned();
    let debug = debug_dir.join(format!("{name}.debug"));
    anyhow::ensure!(debug.exists(), "no debug file");
    let debug = recore_decomp::dwarf::DebugInfo::load(&debug)?;
    let listed: Vec<u64> = match which {
        Listed::Sample(_) => debug.functions.into_iter().filter(|(_, function)| !function.split).map(|(addr, _)| addr).collect(),
        Listed::Whole => debug.pieces.into_iter().collect(),
    };
    // An unstripped Mach-O original has symbols and no DWARF: nothing to sample or to score.
    anyhow::ensure!(!listed.is_empty(), "its debug file lists no function");
    let taken = match which {
        Listed::Sample(count) => count.min(listed.len()),
        Listed::Whole => listed.len(),
    };
    let functions = (0..taken).map(|index| listed[index * listed.len() / taken]).collect();
    Ok(Binary { name, path: path.to_path_buf(), functions, fragments: 0, pending: 0, callers: Arc::default(), records: Vec::new(), c_text: Vec::new() })
}

/// Writes the reports of a binary whose shards are all done, and returns its records.
fn finish(config: &Config, binary: &mut Binary) -> Result<Vec<FunctionRecord>> {
    binary.callers = Arc::default();
    let mut functions = std::mem::take(&mut binary.records);
    functions.sort_by_key(|r| r.addr);
    let report = BinaryReport { name: binary.name.clone(), fragments_skipped: binary.fragments, functions };
    std::fs::write(config.out_dir.join(format!("{}.json", binary.name)), serde_json::to_vec(&report)?)?;
    if config.worker.emit_c {
        let mut c_text = std::mem::take(&mut binary.c_text);
        c_text.sort_by_key(|c| c.0);
        let text: String = c_text.iter().map(|(addr, text)| format!("// {addr:#x}\n{text}\n")).collect();
        std::fs::write(config.out_dir.join(format!("{}.c", binary.name)), text)?;
    }
    let failed = report.functions.iter().filter(|r| r.status != Status::Ok).count();
    eprintln!("{}: {} functions, {failed} not ok", binary.name, report.functions.len());
    Ok(report.functions)
}

/// The calls to each function, as [`returning_callers`] picks them.
type CallersOf = HashMap<u64, Callers>;

/// The calls to each of `functions` of the binary at `path`, from the analysis the worker keeps
/// on disk. A binary that does not load has none, and fails in the worker.
fn callers_of(path: &Path, functions: &[u64]) -> CallersOf {
    let Ok(image) = recore::Image::load(path) else { return CallersOf::new() };
    let analysis = recore::cache::analyze(path, &image);
    let program = Program::new(image, analysis);
    functions.iter().map(|&addr| (addr, returning_callers(&program, addr))).collect()
}

/// How often a shard makes up for a lost child. Each time costs up to as long as the shard took so
/// far. One bad function can take two: ahead of a caller and when it is asked for itself. Past the
/// last, the rest of the shard is marked as decompiled after a loss.
const REPLAYS: usize = 4;

/// A worker for the binary at `path`, which is this program again.
fn worker(options: &Options, path: &Path) -> Worker {
    let command = || {
        // Without the path of this program no child starts, and each function reports that.
        let mut command = Command::new(std::env::current_exe().unwrap_or_default());
        command.arg("worker");
        command
    };
    Worker::new(command, path, options)
}

/// Decompiles `addrs` with `worker`, each given its calls from `callers`. A child that
/// dies or stalls costs only the function it was working on: that one is recorded as crashed or
/// timed out. The C of a function can depend on the ones its worker decompiled before it, so the
/// next child first decompiles those again.
fn run_shard(mut worker: Worker, timeout: Duration, addrs: &[u64], callers: &CallersOf) -> (Vec<FunctionRecord>, Vec<(u64, String)>) {
    for &addr in addrs {
        if let Some(calls) = callers.get(&addr) {
            worker.callers(addr, || calls.clone());
        }
    }
    let mut records = Vec::new();
    let mut c_texts = Vec::new();
    let mut replays = 0;
    for &addr in addrs {
        // Before the next function and not after the last, which would be for nothing.
        if worker.lost() && replays < REPLAYS {
            replays += 1;
            worker.replay(records.iter().map(|record: &FunctionRecord| record.addr), timeout);
        }
        let (record, c_text) = worker.decompile(addr, timeout);
        c_texts.extend(c_text.map(|text| (addr, text)));
        records.push(record);
    }
    (records, c_texts)
}

fn summarize(config: &Config, binaries: &[(String, Vec<FunctionRecord>)], fragments_skipped: usize, wall: Duration) -> Summary {
    let all = || binaries.iter().flat_map(|(name, records)| records.iter().map(move |r| (name, r)));
    let count = |status| all().filter(|(_, r)| r.status == status).count();
    let mut times: Vec<f64> = all().map(|(_, r)| r.ms).collect();
    times.sort_by(f64::total_cmp);
    let at = |q: f64| times.get(((times.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(0.0);
    let mut slowest: Vec<Slow> = all().map(|(name, r)| Slow { binary: name.clone(), addr: r.addr, ms: r.ms, status: r.status }).collect();
    slowest.sort_by(|a, b| b.ms.total_cmp(&a.ms));
    slowest.truncate(20);
    Summary {
        binaries: binaries.len(),
        functions: times.len(),
        fragments_skipped,
        ok: count(Status::Ok),
        error: count(Status::Error),
        timeout: count(Status::Timeout),
        crash: count(Status::Crash),
        jobs: config.jobs,
        wall_seconds: wall.as_secs_f64(),
        function_seconds: times.iter().sum::<f64>() / 1e3,
        median_ms: at(0.5),
        p90_ms: at(0.9),
        p99_ms: at(0.99),
        max_ms: at(1.0),
        slowest,
    }
}

fn print_summary(s: &Summary) {
    println!("{} binaries, {} functions ({} cold fragments not decompiled on their own)", s.binaries, s.functions, s.fragments_skipped);
    println!("ok {}, error {}, timeout {}, crash {}", s.ok, s.error, s.timeout, s.crash);
    println!("wall {:.1}s with {} jobs; {:.1}s summed over functions", s.wall_seconds, s.jobs, s.function_seconds);
    println!("per function: median {:.2}ms, p90 {:.2}ms, p99 {:.1}ms, max {:.0}ms", s.median_ms, s.p90_ms, s.p99_ms, s.max_ms);
    println!("slowest:");
    for slow in &s.slowest {
        println!("  {:>9.0}ms {:?} {} {:#x}", slow.ms, slow.status, slow.binary, slow.addr);
    }
}

/// Prints the C of chosen functions, or of all of them. Each argument is a hex address or a
/// name the image carries for a function, mangled or demangled.
pub fn functions(binary: &Path, wanted: &[String], all: bool, jobs: usize, timeout: Duration, options: &Options) -> Result<()> {
    let options = Options { emit_c: true, ..options.clone() };
    let shards: Vec<Vec<u64>> = if all {
        // Listing every function means analyzing here as well as in the children.
        let functions = plan(binary)?.functions;
        let count = jobs.clamp(1, functions.len().max(1));
        (0..count).map(|i| functions.iter().copied().skip(i).step_by(count).collect()).collect()
    } else {
        // Loading without analyzing is enough to resolve names, and takes milliseconds.
        let image = recore::Image::load(binary)?;
        let resolve = |text: &String| {
            if let Ok(addr) = u64::from_str_radix(text.trim_start_matches("0x"), 16) {
                return Ok(addr);
            }
            let named = image.symbol_names.iter().filter(|(addr, name)| image.is_code(**addr) && (*name == text || recore::names::display_name(name) == *text));
            match named.map(|(&addr, _)| addr).collect::<Vec<u64>>()[..] {
                [addr] => Ok(addr),
                [] => anyhow::bail!("{text} is neither a hex address nor the name of a function"),
                ref several => anyhow::bail!("{text} names several functions: {several:#x?}; ask for one by address"),
            }
        };
        vec![wanted.iter().map(resolve).collect::<Result<_>>()?]
    };

    let callers = callers_of(binary, &shards.concat());
    let results: Mutex<Vec<(FunctionRecord, Option<String>)>> = Mutex::new(Vec::new());
    for_each(&shards, jobs, |addrs| {
        let (records, mut texts) = run_shard(worker(&options, binary), timeout, addrs, &callers);
        let with_text = records.into_iter().map(|record| {
            let text = texts.iter().position(|text| text.0 == record.addr).map(|index| texts.swap_remove(index).1);
            (record, text)
        });
        results.lock().unwrap().extend(with_text);
    });
    let mut results = results.into_inner().unwrap();
    // In the order asked for, or by address for a full dump.
    let order = |addr: u64| shards[0].iter().position(|&a| a == addr).filter(|_| !all).map_or(addr, |index| index as u64);
    results.sort_by_key(|(record, _)| order(record.addr));
    let mut out = std::io::stdout().lock();
    for (record, text) in &results {
        match text {
            Some(text) => writeln!(out, "// {:#x} ({:.0}ms){text}", record.addr, record.ms)?,
            None => writeln!(out, "// {:#x}: {:?}: {}\n", record.addr, record.status, record.message.as_deref().unwrap_or(""))?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every third function hangs its child. The first four losses are made up for, so what comes
    /// after them is marked no more than what came before. What comes after the fifth is marked.
    #[test]
    fn a_shard_makes_up_for_four_lost_children() {
        let record = serde_json::to_string(&FunctionRecord::failed(0, Status::Ok, String::new(), 0.0)).unwrap();
        // Stands in for the engine: hangs on 2, 5, 8 and so on, and answers any other.
        let script = r#"echo '"Ready"'; while read -r line; do
            addr=${line##*:}; addr=${addr%\}}
            case "$addr" in "") continue ;; esac
            [ $((addr % 3)) -ne 2 ] || exec sleep 600
            printf '{"Done":{"record":%s,"c_text":null}}\n' "$0"; done"#;
        let command = move || {
            let mut command = Command::new("sh");
            command.args(["-c", script, &record]);
            command
        };
        let worker = Worker::new(command, Path::new("none"), &Options { callees_first: false, ..Options::default() });
        let addrs: Vec<u64> = (1..=16).collect();
        let (records, _) = run_shard(worker, Duration::from_secs(1), &addrs, &CallersOf::new());
        let hung: Vec<bool> = records.iter().map(|record| record.status == Status::Timeout).collect();
        assert_eq!(hung, addrs.iter().map(|addr| addr % 3 == 2).collect::<Vec<_>>());
        let marked: Vec<bool> = records.iter().map(|record| record.after_failure).collect();
        assert_eq!(marked, addrs.iter().map(|&addr| addr > 14).collect::<Vec<_>>());
        assert_eq!(records[6].without, [2, 5]);
    }
}
