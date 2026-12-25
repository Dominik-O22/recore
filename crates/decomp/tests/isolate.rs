//! Workers as the parent sees them: results, a function that takes too long, a child that dies.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use recore_decomp::isolate::{FunctionRecord, Options, Status, Worker};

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

/// What a function's C comes to can depend on those its child decompiled before it, so the child
/// that takes over from a lost one is asked for them again, but not for the one that hung.
#[test]
fn a_replay_asks_a_new_child_for_what_the_lost_one_had_done() {
    let asked = std::env::temp_dir().join(format!("recore-replay-{}", std::process::id()));
    std::fs::write(&asked, "").unwrap();
    // Stands in for the engine: notes each request, hangs on function 2 and answers any other.
    let record = serde_json::to_string(&FunctionRecord::failed(0, Status::Ok, String::new(), 0.0)).unwrap();
    let script = r#"echo start >> "$0"; echo '"Ready"'; while read -r line; do
        case "$line" in "") continue ;; *:2}) exec sleep 600 ;; esac
        echo "$line" >> "$0"; printf '{"Done":{"record":%s,"c_text":null}}\n' "$1"; done"#;
    let log = asked.clone();
    let command = move || {
        let mut command = Command::new("sh");
        command.args(["-c", script]).arg(&log).arg(&record);
        command
    };
    let mut worker = Worker::new(command, Path::new(RUNNER), &Options { callees_first: false, ..Options::default() });
    let status = |worker: &mut Worker, addr| {
        let (record, _) = worker.decompile(addr, Duration::from_secs(2));
        (record.status, record.after_failure)
    };
    assert_eq!(status(&mut worker, 1), (Status::Ok, false));
    assert_eq!(status(&mut worker, 2), (Status::Timeout, false));
    assert!(worker.lost());
    worker.replay([1, 2], Duration::from_secs(2));
    assert!(!worker.lost());
    assert_eq!(status(&mut worker, 3), (Status::Ok, false));

    let requests = std::fs::read_to_string(&asked).unwrap();
    std::fs::remove_file(&asked).unwrap();
    assert_eq!(requests.lines().collect::<Vec<_>>(), ["start", r#"{"Decompile":1}"#, "start", r#"{"Decompile":1}"#, r#"{"Decompile":3}"#]);
}

/// A function that hung ahead of its caller can work when it is asked for itself. The child then
/// knows more than its records say, so it is replaced as a lost one is.
#[test]
fn a_child_that_did_a_function_lost_before_is_replaced() {
    let record = serde_json::to_string(&FunctionRecord::failed(0, Status::Ok, String::new(), 0.0)).unwrap();
    // Stands in for the engine: 1 calls 2, which hangs when asked for ahead of a caller.
    let script = r#"echo '"Ready"'; while read -r line; do
        case "$line" in
            "") ;;
            *Callees*:1}) echo '{"Callees":[2]}' ;;
            *Callees*) echo '{"Callees":[]}' ;;
            *Parameters*) exec sleep 600 ;;
            *) printf '{"Done":{"record":%s,"c_text":null}}\n' "$0" ;;
        esac; done"#;
    let command = move || {
        let mut command = Command::new("sh");
        command.args(["-c", script, &record]);
        command
    };
    let timeout = Duration::from_secs(2);
    let mut worker = Worker::new(command, Path::new(RUNNER), &Options::default());
    let (record, _) = worker.decompile(1, timeout);
    assert_eq!((record.status, record.after_failure, record.without), (Status::Ok, true, vec![2]));
    worker.replay([1], timeout);
    assert!(!worker.lost());
    let (record, _) = worker.decompile(2, timeout);
    assert_eq!((record.status, record.after_failure, record.without), (Status::Ok, false, vec![2]));
    assert!(worker.lost());
}

/// A new child, which knows no parameters of the callees, can do a function that crashed the last
/// one. It is not asked for one that ran out of time, which would only double the wait.
#[test]
fn a_crash_is_tried_again_and_a_timeout_is_not() {
    let record = serde_json::to_string(&FunctionRecord::failed(0, Status::Ok, String::new(), 0.0)).unwrap();
    let first_try = |goes_wrong: &'static str| {
        let failed = std::env::temp_dir().join(format!("recore-retry-{}", std::process::id()));
        let _ = std::fs::remove_file(&failed);
        // Stands in for the engine: 1 calls 2, and goes wrong the first time it is asked for.
        let script = r#"echo '"Ready"'; while read -r line; do
            case "$line" in
                "") continue ;;
                *Callees*) echo '{"Callees":[2]}'; continue ;;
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
