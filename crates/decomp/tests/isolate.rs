//! Workers as the parent sees them: results, a function that takes too long, a child that dies.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use recore_decomp::isolate::{FunctionRecord, Options, Status, Worker, returning_callers};

/// The runner itself is the binary to decompile, so the tests need no corpus.
const RUNNER: &str = env!("CARGO_BIN_EXE_recore-decompile");

fn entry() -> u64 {
    recore::Image::load(Path::new(RUNNER)).unwrap().entry
}

#[test]
fn returns_c_and_reports_a_timeout() {
    // The first child is ready and then never answers, so the limit is all that ends the wait.
    // Every child after it is a real one.
    let started = AtomicBool::new(false);
    let command = move || {
        if started.swap(true, Ordering::Relaxed) {
            let mut command = Command::new(RUNNER);
            command.arg("worker");
            return command;
        }
        let mut command = Command::new("sh");
        command.args(["-c", r#"echo '"Ready"'; read line; exec sleep 600"#]);
        command
    };
    let options = Options { callees_first: false, ..Options::default() };
    let mut worker = Worker::new(command, Path::new(RUNNER), &options);
    let (record, _) = worker.decompile(entry(), Duration::from_millis(200));
    assert_eq!(record.status, Status::Timeout);

    // The child that ran out of time is replaced.
    let (record, c_text) = worker.decompile(entry(), Duration::from_secs(60));
    assert_eq!(record.status, Status::Ok, "{:?}", record.message);
    assert!(c_text.unwrap().contains('{'));
}

#[test]
fn a_dying_child_is_reported_as_a_crash() {
    // Stands in for the engine faulting: ready, then killed by a signal at the first request.
    let command = || {
        let mut command = Command::new("sh");
        command.args(["-c", r#"echo '"Ready"'; read line; kill -SEGV $$"#]);
        command
    };
    let (record, _) = Worker::new(command, Path::new(RUNNER), &Options::default()).decompile(0x1000, Duration::from_secs(60));
    assert_eq!(record.status, Status::Crash);
    assert!(record.message.unwrap().contains("signal 11"));
    assert_eq!(record.crashed, [0x1000]);
}

/// A function is decompiled knowing what its callees take, so the child that takes over from a lost one
/// learns them again, but not the one that hung. With more time that one gets another chance, in a new
/// child, since what the last one learned may have gone without it.
#[test]
fn a_new_child_learns_the_callees_the_lost_one_knew() {
    let asked = std::env::temp_dir().join(format!("recore-learn-again-{}", std::process::id()));
    std::fs::write(&asked, "").unwrap();
    // Stands in for the engine: notes each request, hangs on function 3, and has 1 call 2, 3 and 4.
    let record = serde_json::to_string(&FunctionRecord::failed(0, Status::Ok, String::new(), 0.0)).unwrap();
    let script = r#"echo start >> "$0"; echo '"Ready"'; while read -r line; do
        [ -n "$line" ] || continue
        echo "$line" >> "$0"
        case "$line" in
            *Callees*) echo '{"Callees":{"wanted":[{"function":2,"depth":0},{"function":3,"depth":0},{"function":4,"depth":0}],"learned":[]}}' ;;
            *:3,*) [ -e "$0.works" ] || exec sleep 600 ;;
        esac
        case "$line" in
            *Callees*) ;;
            *) printf '{"Done":{"record":%s,"c_text":null}}\n' "$1" ;;
        esac; done"#;
    let log = asked.clone();
    let command = move || {
        let mut command = Command::new("sh");
        command.args(["-c", script]).arg(&log).arg(&record);
        command
    };
    let mut worker = Worker::new(command, Path::new(RUNNER), &Options::default());
    let (record, _) = worker.decompile(1, Duration::from_secs(2));
    assert_eq!((record.status, record.without), (Status::Ok, vec![3]));

    let works = asked.with_extension("works");
    std::fs::write(&works, "").unwrap();
    assert_eq!(worker.decompile(1, Duration::from_secs(2)).0.without, [3]);
    assert_eq!(worker.decompile(1, Duration::from_secs(4)).0.without, [0u64; 0]);

    let requests = std::fs::read_to_string(&asked).unwrap();
    std::fs::remove_file(&asked).unwrap();
    std::fs::remove_file(&works).unwrap();
    let learns = |function: u64| format!(r#"{{"Parameters":{{"function":{function},"depth":0}}}}"#);
    let callees = r#"{"Callees":1}"#.to_string();
    let decompile = r#"{"Decompile":1}"#.to_string();
    let (start, short) = ("start".to_string(), [callees.clone(), learns(2), learns(4), decompile.clone()]);
    let expected = [&[start.clone(), callees.clone(), learns(2), learns(3), start.clone()], &short[..], &short, &[callees.clone(), start, callees, learns(2), learns(3), learns(4), decompile]].concat();
    assert_eq!(requests.lines().collect::<Vec<_>>(), expected);
}

/// A new child, which knows no parameters of the callees, can do a function that crashed the last
/// one. It is not asked for one that ran out of time, which would only double the wait.
#[test]
fn a_crash_is_tried_again_and_a_timeout_is_not() {
    let record = serde_json::to_string(&FunctionRecord::failed(0, Status::Ok, String::new(), 0.0)).unwrap();
    let first_try = |goes_wrong: &'static str| {
        let failed = std::env::temp_dir().join(format!("recore-retry-{}", std::process::id()));
        let _ = std::fs::remove_file(&failed);
        // Stands in for the engine: 1 calls one it has learned already, and goes wrong the first time it is asked for.
        let script = r#"echo '"Ready"'; while read -r line; do
            case "$line" in
                "") continue ;;
                *Callees*) echo '{"Callees":{"wanted":[],"learned":[{"function":2,"depth":0}]}}'; continue ;;
                *Decompile*) [ -e "$0" ] || { : > "$0"; eval "$2"; } ;;
            esac
            printf '{"Done":{"record":%s,"c_text":null}}\n' "$1"; done"#;
        let (marker, record) = (failed.clone(), record.clone());
        let command = move || {
            let mut command = Command::new("sh");
            command.args(["-c", script]).arg(&marker).args([&record, goes_wrong]);
            command
        };
        let (record, _) = Worker::new(command, Path::new(RUNNER), &Options::default()).decompile(1, Duration::from_secs(2));
        std::fs::remove_file(&failed).unwrap();
        record.status
    };
    assert_eq!(first_try("kill -SEGV $$"), Status::Ok);
    assert_eq!(first_try("exec sleep 600"), Status::Timeout);
}

/// A child whose parent is killed exits, though its stdin stays open as it does while the
/// child is busy with a function and not reading it.
#[test]
fn a_child_exits_when_its_parent_dies() {
    let options = serde_json::to_string(&Options::default()).unwrap();
    // `sh` is the parent. It hands the worker this test's stdin pipe, which the test holds open,
    // and the worker's "Ready" comes out on this test's stdout pipe once the worker is serving.
    let script = r#"exec 3<&0; "$0" worker "$0" "$1" <&3 2>/dev/null & echo $! >&2; wait"#;
    let mut parent = Command::new("sh")
        .args(["-c", script, RUNNER, &options])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // `wait` would close it.
    let _stdin = parent.stdin.take();
    let mut pid = String::new();
    BufReader::new(parent.stderr.take().unwrap()).read_line(&mut pid).unwrap();
    let child: libc::pid_t = pid.trim().parse().unwrap();
    let mut ready = String::new();
    let mut stdout = BufReader::new(parent.stdout.take().unwrap());
    stdout.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), r#""Ready""#);

    parent.kill().unwrap();
    parent.wait().unwrap();
    let alive = || unsafe { libc::kill(child, 0) } == 0;
    let deadline = Instant::now() + Duration::from_secs(1);
    while alive() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let leaked = alive();
    if leaked {
        unsafe { libc::kill(child, libc::SIGKILL) };
    }
    assert!(!leaked, "worker {child} outlived its parent by a second");
}

/// A child set up for the struct fixture, keeping its edits in a directory of its own.
fn structs_worker() -> Worker {
    let edits = std::env::temp_dir().join(format!("recore-isolate-structs-{}", std::process::id()));
    let command = move || {
        let mut command = Command::new(RUNNER);
        command.arg("worker").env(recore::edits::DIR_VAR, &edits);
        command
    };
    Worker::new(command, &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/structs.elf"), &Options::default())
}

/// Each function of a program gets the same C whatever a worker decompiled before it: on its own, after
/// all those at lower addresses, after all those at higher ones, once more, after the time ran out
/// before what they call was learned, and after each was asked for with too little time.
#[test]
fn the_c_of_a_function_does_not_depend_on_those_decompiled_before_it() {
    let timeout = Duration::from_secs(60);
    for name in ["chain.elf", "structs.elf", "structs.exe", "shadow_stack.elf", "letters.so", "found.elf"] {
        let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name);
        let program = recore::program::Program::load(&binary).unwrap();
        let mut functions: Vec<u64> = program.analysis.functions.iter().filter(|function| function.fragment_of.is_none()).map(|function| function.addr).collect();
        assert!(functions.len() > 1, "{name}");
        let command = || {
            let mut command = Command::new(RUNNER);
            command.arg("worker").env(recore::edits::DIR_VAR, "/nonexistent");
            command
        };
        let start = || Worker::new(command, &binary, &Options::default());
        let c_of = |worker: &mut Worker, function: u64| {
            worker.callers(function, || returning_callers(&program, function));
            worker.decompile(function, timeout).1.unwrap_or_else(|| panic!("{name} {function:#x}"))
        };
        let alone: HashMap<u64, String> = functions.iter().map(|&function| (function, c_of(&mut start(), function))).collect();
        let mut worker = start();
        for _ in 0..2 {
            for &function in &functions {
                assert_eq!(c_of(&mut worker, function), alone[&function], "{name} {function:#x}");
            }
            functions.reverse();
        }
        let mut worker = start();
        functions.reverse();
        for &function in &functions {
            assert_eq!(c_of(&mut worker, function), alone[&function], "{name} {function:#x}, from the last to the first");
        }
        let mut worker = start();
        worker.until(Some(Instant::now()));
        for &function in &functions {
            c_of(&mut worker, function);
        }
        worker.until(None);
        for &function in &functions {
            assert_eq!(c_of(&mut worker, function), alone[&function], "{name} {function:#x}, after the time was over");
        }
        let mut worker = start();
        for &function in &functions {
            // It times out, unless the child is quicker to answer than this is to look.
            worker.decompile(function, Duration::ZERO);
        }
        for &function in &functions {
            assert_eq!(c_of(&mut worker, function), alone[&function], "{name} {function:#x}, after a timeout");
        }
    }
}

/// Naming a recovered struct and its fields reaches the running child; a struct that grows
/// needs a new one, since the engine cannot redefine a type.
#[test]
fn named_structs_and_fields_reach_the_running_child() {
    let mut worker = structs_worker();
    let timeout = Duration::from_secs(60);
    let mut edits = recore::edits::Edits::default();
    edits.adopt(&worker.recovered("S_401000_RDI", timeout).unwrap());
    edits.name_struct("S_401000_RDI", "Connection").unwrap();
    assert!(worker.update(&edits, timeout));
    edits.name_field("Connection", "field_0x8", "session").unwrap();
    assert!(worker.update(&edits, timeout));
    let (_, c_text) = worker.decompile(0x401000, timeout);
    assert!(c_text.as_deref().unwrap().contains("param_1->session->field_0x4 = param_2;"), "{c_text:?}");

    let grown = recore::structs::Layout::new(0x40, edits.structs["Connection"].fields().clone()).unwrap();
    edits.structs.insert("Connection".into(), grown);
    assert!(!worker.update(&edits, timeout));
}

/// In code with the shadow call stack every function that calls another reads `x18`, which is no
/// parameter. Its callers pass what it was found to take, and one that takes a variable number of
/// arguments what each call passes.
#[test]
fn a_call_in_code_with_the_shadow_call_stack_passes_what_its_callee_takes() {
    let command = || {
        let mut command = Command::new(RUNNER);
        command.arg("worker");
        command
    };
    let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/shadow_stack.elf");
    let mut worker = Worker::new(command, &binary, &Options::default());
    let mut c_of = |addr| worker.decompile(addr, Duration::from_secs(60)).1.unwrap();
    let forwards = c_of(0x21019c);
    assert!(forwards.contains("= func_0x00210178(param_1);"), "{forwards}");
    let shows = c_of(0x210298);
    assert!(shows.contains(",0x1000,\"value\",param_1->field_0x4);"), "{shows}");
}
