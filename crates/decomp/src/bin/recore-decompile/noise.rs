//! Counts what makes the C of a corpus run hard to read.

use std::path::Path;

use anyhow::{Context, Result};
use recore_decomp::isolate::Status;

use crate::report::BinaryReport;

/// The name a mark is reported under, and whether a function's C has it.
type Mark = (&'static str, fn(&str) -> bool);

/// What is looked for in a function's C, by the name it is reported under. Each stands for a
/// value the engine could not explain: a flag kept as a bit of the status register, a wide value
/// seen only as its bytes, or a register a convention does not account for.
const MARKS: [Mark; 8] = [
    ("flag arithmetic", |c| c.lines().any(|line| !declares(line) && words(line).any(is_flag))),
    ("carry call", |c| ["CARRY1(", "SCARRY1(", "SBORROW1("].iter().any(|call| c.contains(call))),
    ("CONCAT", |c| c.contains("CONCAT")),
    ("extraout_", |c| c.contains("extraout_")),
    ("in_ register", |c| words(c).any(|word| word.starts_with("in_"))),
    ("unaff_", |c| c.contains("unaff_")),
    ("bad instruction", |c| c.contains("Bad instruction") || c.contains("bad instruction")),
    ("unreachable block", |c| c.contains("Removing unreachable block")),
];

/// What is looked for in each line of C, by the name it is reported under: spellings that are
/// right and take a reader longer than C's own, and then the sequences that the compiler of a
/// kernel inlines everywhere.
const SPELLINGS: [Mark; 11] = [
    ("unnamed member", names_an_unnamed_member),
    ("part of a variable", |line| line.split("._").skip(1).any(|after| after.trim_start_matches(|c: char| c.is_ascii_digit()).strip_prefix('_').is_some_and(|size| size.starts_with(|c: char| c.is_ascii_digit())))),
    ("CFI stub", |line| words(line).any(|word| word == "cfi_jt")),
    ("atomic retry loop", |line| words(line).any(|word| matches!(word, "ExclusiveMonitorPass" | "ExclusiveMonitorsStatus"))),
    ("prefetch", |line| words(line).any(|word| word == "Hint_Prefetch")),
    ("shadow call stack", |line| words(line).any(|word| matches!(word, "in_x18" | "unaff_x30"))),
    ("sp_el0", |line| words(line).any(|word| word == "sp_el0")),
    ("canary failure", |line| words(line).any(|word| word == "__stack_chk_fail")),
    ("interrupt mask", |line| words(line).any(|word| word == "daif")),
    ("page table switch", |line| words(line).any(|word| matches!(word, "ttbr0_el1" | "ttbr1_el1"))),
    ("barrier", |line| words(line).any(|word| matches!(word, "DataMemoryBarrier" | "DataSynchronizationBarrier" | "InstructionSynchronizationBarrier"))),
];

/// Whether a line goes through an unnamed struct or union to a named member of it, as
/// `(regs->anon_0).user_regs` does, which C writes `regs->user_regs`.
fn names_an_unnamed_member(line: &str) -> bool {
    line.split("anon_").skip(1).any(|after| {
        let after = after.trim_start_matches(|c: char| c.is_ascii_hexdigit()).trim_start_matches(')');
        let member = after.strip_prefix('.').or_else(|| after.strip_prefix("->"));
        member.is_some_and(|member| member.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && !member.starts_with("anon_") && !member.starts_with("field_0x") && !member[1..].starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// Whether a line of C only declares a variable, as `  char extraout_PSW;` does, and is no
/// statement of two words such as `return in_CY;`.
fn declares(line: &str) -> bool {
    let mut words = line.trim().strip_suffix(';').unwrap_or("=").split(' ');
    let statement = words.clone().next().is_some_and(|first| ["return", "goto"].contains(&first));
    !statement && words.clone().count() == 2 && words.all(|word| word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// Whether a word of C names the 8051's status register, or a flag of it that the function
/// did not compute itself: one it was entered with or a call left it.
fn is_flag(word: &str) -> bool {
    let unexplained = ["in_", "extraout_", "unaff_"].iter().find_map(|prefix| word.strip_prefix(prefix));
    word.contains("PSW") || unexplained.is_some_and(|register| ["CY", "AC", "OV", "F0", "F1", "RS0", "RS1"].iter().any(|flag| register.split('_').next() == Some(flag)))
}

/// C without the names the decompiler prints in front of arguments, as in
/// `/*size*/0x168`.
fn without_argument_names(c: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut parts = c.split("/*");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        match part.split_once("*/") {
            Some((name, rest)) if !name.is_empty() && name.chars().all(word) => out += rest,
            _ => out.extend(["/*", part]),
        }
    }
    out
}

fn words(c: &str) -> impl Iterator<Item = &str> {
    c.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|word| !word.is_empty())
}

/// Prints, for the run in `out_dir`, how many functions came back as C, how many of those
/// carry each of [`MARKS`], how many lines have each of [`SPELLINGS`], and how long a function
/// took. With `list`, also the functions that carry the mark of that name, or the lines.
pub fn report(out_dir: &Path, list: Option<&str>) -> Result<()> {
    let (mut functions, mut with_c) = (0, 0);
    let mut marked = [0usize; MARKS.len()];
    let (mut lines, mut spelled) = (0, [0usize; SPELLINGS.len()]);
    let mut times = Vec::new();
    let mut paths: Vec<_> = std::fs::read_dir(out_dir)?.filter_map(|entry| Some(entry.ok()?.path())).filter(|path| path.extension().is_some_and(|e| e == "c")).collect();
    paths.sort();
    for path in paths {
        let report: BinaryReport = serde_json::from_slice(&std::fs::read(path.with_extension("json"))?).with_context(|| format!("reading the report beside {path:?}"))?;
        functions += report.functions.len();
        with_c += report.functions.iter().filter(|record| record.status == Status::Ok && record.c_len > 0).count();
        times.extend(report.functions.iter().map(|record| record.ms));
        // `run::finish` puts `// <address>` before each function.
        let text = std::fs::read_to_string(&path)?;
        for function in text.split("\n// 0x").filter(|function| !function.trim().is_empty()) {
            // The name of a parameter is no register or variable of the function's.
            let function = &without_argument_names(function);
            for line in function.lines().skip(1).filter(|line| !line.trim().is_empty()) {
                lines += 1;
                for (count, (name, found)) in spelled.iter_mut().zip(SPELLINGS) {
                    if found(line) {
                        *count += 1;
                        if list == Some(name) {
                            println!("{} {}", report.name, line.trim());
                        }
                    }
                }
            }
            for (count, (name, found)) in marked.iter_mut().zip(MARKS) {
                if found(function) {
                    *count += 1;
                    if list == Some(name) {
                        println!("{} 0x{}", report.name, function.trim_start_matches("// 0x").lines().next().unwrap_or_default());
                    }
                }
            }
        }
    }
    times.sort_by(f64::total_cmp);
    let p99 = times.get((times.len().max(1) - 1) * 99 / 100).copied().unwrap_or(0.0);
    println!("{:<20}{functions:>7}", "functions");
    println!("{:<20}{with_c:>7}", "returning C");
    for (count, (name, _)) in marked.iter().zip(MARKS) {
        println!("{name:<20}{count:>7}{:>7.1}%", 100.0 * *count as f64 / with_c.max(1) as f64);
    }
    println!("{:<20}{lines:>7}", "lines of C");
    for (count, (name, _)) in spelled.iter().zip(SPELLINGS) {
        println!("{name:<20}{count:>7}{:>7.1}%", 100.0 * *count as f64 / lines.max(1) as f64);
    }
    println!("{:<20}{:>10.3}", "mean ms", times.iter().sum::<f64>() / times.len().max(1) as f64);
    println!("{:<20}{p99:>10.3}", "p99 ms");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flag_counts_where_it_is_computed_with_not_where_it_is_declared() {
        let found = MARKS[0].1;
        assert!(!found("  char extraout_PSW;\n  uint1 in_PSW;\n"));
        assert!(found("  uVar1 = in_PSW & 0x7f | 0x80;\n"));
        assert!(found("  if (-1 < extraout_PSW) break;\n"));
        assert!(found("  if (extraout_CY_00 != '\\0') {\n"));
        assert!(!found("  bool in_CY;\n  if (param_1 < 3) {\n"));
        assert!(found("  bool in_CY;\n  return in_CY;\n"));
    }

    #[test]
    fn an_unnamed_member_counts_where_c_leaves_it_out() {
        let found = SPELLINGS[0].1;
        assert!(found("  iVar1 = (regs->anon_0).user_regs.regs[5];"));
        assert!(found("  val = (lock->lock).anon_0.rlock.raw_lock.locked;"));
        // At the end of a path it is the member meant, and what has no name is told by its place.
        assert!(!found("  paVar20 = &ppVar11->anon_8;"));
        assert!(!found("  fStack_108.addrs.anon_0._16_4_ = 0;"));
        assert!(!found("  regs->anon_0.field_0xc = 0;"));
    }

    #[test]
    fn a_part_of_a_variable_is_its_offset_and_size() {
        let found = SPELLINGS[1].1;
        assert!(found("  wStack_90._0_8_ = 0;"));
        assert!(!found("  p->_0x8 = q->_mapcount;"));
    }

    #[test]
    fn an_input_register_is_a_word_of_its_own() {
        let found = MARKS[4].1;
        assert!(found("  return in_DPL;\n"));
        assert!(!found("  main_loop();\n"));
    }
}
