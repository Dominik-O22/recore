//! `recore-decompile corpus` and the comparisons check.sh makes of two of its runs, on programs of
//! two functions.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The directories of a run on one binary: `bin`, `debug`, and those its outputs go to.
struct Store {
    dir: PathBuf,
    binary: &'static str,
}

impl Store {
    fn new(binary: &'static str) -> Store {
        let dir = std::env::temp_dir().join(format!("recore-corpus-{binary}-{}", std::process::id()));
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(binary);
        for (into, name) in [("bin", binary.to_string()), ("debug", format!("{binary}.debug"))] {
            std::fs::create_dir_all(dir.join(into)).unwrap();
            std::fs::copy(&fixture, dir.join(into).join(name)).unwrap();
        }
        Store { dir, binary }
    }

    fn report_path(&self, out: &str) -> PathBuf {
        self.dir.join(out).join(format!("{}.json", self.binary))
    }

    /// Exit status and output of `recore-decompile` run in the store, its errors last.
    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_recore-decompile")).args(args).current_dir(&self.dir).output().unwrap();
        (output.status.code(), String::from_utf8([output.stdout, output.stderr].concat()).unwrap())
    }

    /// The report of the run in `out`, with `change` made to it.
    fn report(&self, out: &str, change: impl FnOnce(&mut Vec<serde_json::Value>)) -> Vec<serde_json::Value> {
        let path = self.report_path(out);
        let mut report: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        change(report["functions"].as_array_mut().unwrap());
        std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        report["functions"].as_array().unwrap().clone()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_whole_run_takes_the_split_functions_a_sample_leaves_out() {
    let store = Store::new("split.so");
    for (which, functions) in [(&["--sample", "9"][..], 1), (&["--whole"], 3)] {
        let (status, _) = store.run(&[&["corpus", "bin", "out", "--debug-dir", "debug"], which].concat());
        assert_eq!(status, Some(0));
        assert_eq!(store.report("out", |_| ()).len(), functions, "{which:?}");
    }
}

/// land.sh tells a change that moved nothing by the words `no count changed`, so they are not
/// printed where functions dropped out of the comparison.
#[test]
fn a_comparison_fails_when_functions_drop_out_of_it() {
    let store = Store::new("held.o");
    for out in ["base", "head"] {
        assert_eq!(store.run(&["corpus", "bin", out, "--debug-dir", "debug", "--whole", "--members"]).0, Some(0));
    }
    let same = "\n  no count changed\n";
    let passes = |command: &str| {
        let (status, output) = store.run(&[command, "head", "debug", "--against", "base"]);
        assert!(status == Some(0) && output.contains(same), "{output}");
    };
    let fails = |why: &str| {
        let (status, output) = store.run(&["params", "head", "debug", "--against", "base"]);
        assert!(status == Some(1) && output.contains(why) && !output.contains(same), "{output}");
    };
    passes("params");
    passes("members");

    let kept = store.report("head", |_| ());
    // One hangs that took the base no time.
    store.report("head", |functions| {
        functions[0]["status"] = "timeout".into();
        functions[0]["ms"] = 5000.0.into();
    });
    fails("Worse: ");
    // One comes after the loss of a callee that no report lists.
    store.report("head", |functions| {
        *functions = kept.clone();
        functions[1]["without"] = vec![1].into();
    });
    fails("leaves out too many functions");
    // Of its four accesses this function has some, which are then not compared.
    let compared = |out: &str| store.run(&["members", out, "debug", "--against", "base"]).1.lines().next().unwrap().to_string();
    assert!(compared("base").starts_with("4 accesses") && compared("base").contains(" 0 left out"), "{}", compared("base"));
    assert!(!compared("head").contains(" 0 left out"), "{}", compared("head"));
    // The binary has no report at all.
    std::fs::remove_file(store.report_path("head")).unwrap();
    fails("head has no held.o.json");
}

#[test]
fn a_name_several_functions_share_picks_none_of_them() {
    let named = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/fixtures/named-x86_64");
    let run = |name: &str| Command::new(env!("CARGO_BIN_EXE_recore-decompile")).args(["function", named, name]).output().unwrap();
    assert!(run("second").status.success());
    let refused = run("helper");
    assert!(!refused.status.success() && String::from_utf8_lossy(&refused.stderr).contains("helper names several functions"));
}

/// `fixtures/named.c` has two functions that each count in a static variable called `calls`.
#[test]
fn a_variable_reads_as_the_symbol_table_says() {
    let named = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/fixtures/named-x86_64");
    let run = Command::new(env!("CARGO_BIN_EXE_recore-decompile")).args(["function", named, "0x401000", "0x401077", "0x401087"]).output().unwrap();
    let c_text = String::from_utf8(run.stdout).unwrap();
    // As one byte each, they would read as `_said` and `_counter`.
    assert!(c_text.contains("  said = \"helper\";") && c_text.contains(" + counter;") && !c_text.contains("overlap"), "{c_text}");
    assert!(c_text.contains("calls_00403048 = calls_00403048 + 1;") && c_text.contains("calls_0040304c = calls_0040304c + 1;"), "{c_text}");
}
