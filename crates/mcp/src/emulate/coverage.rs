//! What a run of a function or of the whole binary would stop on, found without running it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use anyhow::{Context, Result, ensure};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
use recore::FxHashMap;
use recore::image::Machine;
use recore::report::CallTarget;
use recore_lift::pcode::{Op, Spaces, Userop, parse_op};
use recore_machine::ops::Code;
use recore_machine::x87;

use super::{UNIMPLEMENTED, abi, import_stop, runs_wide, too_wide, userop_stop};
use crate::binary::Binary;
use crate::tools::resolve_place;

/// Why a run that reaches `op` stops there, if it does, as the run says it.
fn stops_on(op: &Op) -> Option<String> {
    match (op.code, &op.userop) {
        (Code::CallOther, Userop::Other(name)) => Some(userop_stop(name)),
        (Code::CallOther, Userop::Vex(_)) if op.widest() <= 64 => None,
        // A harmless operation reads none of its operands.
        (Code::CallOther, Userop::Harmless) => None,
        (Code::Unimplemented, _) => Some(UNIMPLEMENTED.into()),
        _ if op.widest() > 16 && !runs_wide(op) => Some(too_wide(op.widest())),
        _ => None,
    }
}

/// Instructions that are the same but for their displacement and their wide immediate, which the
/// processor specification decodes to the same operations.
struct Encoding {
    len: u64,
    mnemonic: String,
    /// Why a run stops there, if it does.
    why: Option<String>,
    count: usize,
    first: u64,
}

/// The encodings a binary uses, each lifted once. Most instructions of a large program repeat one
/// that came before.
struct Encodings {
    bits: u32,
    spaces: Spaces,
    found: Vec<Encoding>,
    by_bytes: FxHashMap<u128, usize>,
}

impl Encodings {
    fn new(machine: Machine) -> Encodings {
        Encodings { bits: 8 * machine.pointer_size() as u32, spaces: Spaces::new(), found: Vec::new(), by_bytes: FxHashMap::default() }
    }

    /// Counts the instructions of `[start, end)`, and gives how many there are.
    fn count(&mut self, binary: &mut Binary, start: u64, end: u64) -> Result<usize> {
        let (mut addr, mut instructions) = (start, 0);
        while addr < end {
            let known = binary.program.image.bytes_from(addr).and_then(|bytes| encoding(bytes, self.bits));
            let index = match known.and_then(|(key, _)| self.by_bytes.get(&key)) {
                Some(&index) => index,
                None => {
                    let encoding = self.lift(binary, addr)?;
                    self.found.push(encoding);
                    let index = self.found.len() - 1;
                    // Where the two decoders disagree on the length, the key may miss bytes that matter.
                    if let Some((key, _)) = known.filter(|&(_, len)| len == self.found[index].len) {
                        self.by_bytes.insert(key, index);
                    }
                    index
                }
            };
            let encoding = &mut self.found[index];
            encoding.count += 1;
            addr += encoding.len;
            instructions += 1;
        }
        Ok(instructions)
    }

    fn lift(&mut self, binary: &mut Binary, addr: u64) -> Result<Encoding> {
        let lifted = binary.lift(addr, addr + 1)?;
        let instruction = lifted.first().with_context(|| format!("nothing was lifted at {addr:#x}"))?;
        let mnemonic = instruction.text.split(' ').next().unwrap_or_default();
        let why = if instruction.text == "(bad)" {
            Some("no instruction decodes here".to_string())
        } else if x87::Instruction::parse(mnemonic).is_some() {
            None
        } else {
            instruction.pcode.iter().find_map(|line| match parse_op(&mut self.spaces, line) {
                Ok(op) => stops_on(&op),
                Err(error) => Some(format!("{error:#}")),
            })
        };
        Ok(Encoding { len: instruction.len, mnemonic: mnemonic.to_string(), why, count: 0, first: addr })
    }

    /// Mnemonic and why, to how many instructions a run stops on and the first of them.
    fn stopping(self) -> BTreeMap<(String, String), (usize, u64)> {
        let mut stopping = BTreeMap::new();
        for encoding in self.found {
            let Some(why) = encoding.why else { continue };
            let (count, first) = stopping.entry((encoding.mnemonic, why)).or_insert((0, encoding.first));
            *count += encoding.count;
            *first = encoding.first.min(*first);
        }
        stopping
    }
}

/// The instruction that starts `bytes`, without its displacement and any immediate wider than a
/// byte, and its length. A byte can choose the operation, as the last of a 3DNow! instruction does.
/// None for a `WAIT`, which the specification takes as one with some x87 instructions after it.
fn encoding(bytes: &[u8], bits: u32) -> Option<(u128, u64)> {
    let mut decoder = Decoder::new(bits, bytes, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() || instruction.mnemonic() == Mnemonic::Wait {
        return None;
    }
    let len = instruction.len();
    // An instruction has at most 15 bytes, so its length fits above them.
    let mut key = [0; 16];
    key[..len].copy_from_slice(&bytes[..len]);
    key[15] = len as u8;
    let constants = decoder.get_constant_offsets(&instruction);
    let branch = instruction.op0_kind() == OpKind::NearBranch64 || instruction.op0_kind() == OpKind::NearBranch32;
    key[constants.displacement_offset()..][..constants.displacement_size()].fill(0);
    if constants.immediate_size() > 1 || branch {
        key[constants.immediate_offset()..][..constants.immediate_size()].fill(0);
    }
    Some((u128::from_le_bytes(key), len as u64))
}

/// Lines of each part of a `coverage` answer, the most frequent first.
const COVERAGE_LINES: usize = 40;

/// What a run of `function` would stop on, in it and in every function it calls, or in the whole
/// binary without one: the instructions it cannot run and the imports it has no stand-in for.
/// No instruction is run, so a path that never reaches one of them
/// still runs. Calls through pointers are not followed, and `skip`, `ticks` and `args` are not
/// read. Only x86 code is read: decoding a function's whole span on ARM decodes its literal pools
/// too, which can switch the decoder between ARM and Thumb for the rest of the session.
pub(super) fn coverage(binary: &mut Binary, function: Option<&str>) -> Result<String> {
    let program = &binary.program;
    ensure!(matches!(program.image.machine, Machine::X86 | Machine::X86_64), "`coverage` reads x86 and x86-64 code only");
    let mut functions: BTreeSet<u64> = BTreeSet::new();
    let ranges: Vec<(u64, u64)> = match function {
        Some(function) => {
            let addr = resolve_place(binary, function)?;
            let mut queue = program.owners(addr);
            if queue.is_empty() {
                queue.push(addr);
            }
            let mut ranges = Vec::new();
            while let Some(entry) = queue.pop() {
                if !functions.insert(entry) {
                    continue;
                }
                // The body holds the pieces a compiler split off, such as a `.cold` part.
                for (start, end) in program.body(entry) {
                    ranges.push((start, end));
                    let calls = &program.analysis.calls[program.analysis.calls.partition_point(|call| call.at < start)..program.analysis.calls.partition_point(|call| call.at < end)];
                    queue.extend(calls.iter().filter_map(|call| match call.target {
                        CallTarget::Function(target) => Some(target),
                        CallTarget::Import(_) => None,
                    }));
                }
            }
            ranges
        }
        None => {
            functions.extend(program.functions().map(|function| function.addr));
            program.analysis.functions.iter().flat_map(|function| function.ranges.iter().copied()).collect()
        }
    };
    // Functions share exits, so their ranges are merged where they overlap. Ranges that only
    // touch stay apart, so that no one lift covers the whole of the code.
    let mut sorted = ranges;
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in sorted {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    // What a call stops on, from the merged ranges so that a shared exit counts once.
    let windows = abi(&program.image)?.windows;
    let mut imports: BTreeMap<(String, String), (usize, u64)> = BTreeMap::new();
    for &(start, end) in &merged {
        for call in &program.analysis.calls[program.analysis.calls.partition_point(|call| call.at < start)..program.analysis.calls.partition_point(|call| call.at < end)] {
            let CallTarget::Import(slot) = call.target else { continue };
            let Some(name) = program.image.import_slots.get(&slot) else { continue };
            if let Some(why) = import_stop(name, windows, false) {
                imports.entry((name.clone(), why)).or_insert((0, call.at)).0 += 1;
            }
        }
    }
    let mut encodings = Encodings::new(program.image.machine);
    let mut lifted = 0usize;
    let ranges = merged.len();
    let mut unread = 0;
    for (index, (start, end)) in merged.into_iter().enumerate() {
        if binary.out_of_time() {
            unread = ranges - index;
            break;
        }
        lifted += encodings.count(binary, start, end)?;
    }
    let instructions = encodings.stopping();
    let scope = match function {
        Some(name) if functions.len() == 1 => name.to_string(),
        Some(name) => format!("{name} and the functions it reaches, {} in all", functions.len()),
        None => format!("the {} functions of the binary", functions.len()),
    };
    let mut out = String::new();
    if unread > 0 {
        writeln!(out, "the request ran out of time with {unread} of {ranges} stretches of code unread, so the instructions below are of the others; a longer `timeout` reads more, and `function` reads less")?;
    }
    if instructions.is_empty() && imports.is_empty() {
        writeln!(out, "run executes all {lifted} instructions of {scope}, and every import they call has a stand-in")?;
        return Ok(out);
    }
    // An instruction's line starts with its mnemonic; what a call stops on names the import.
    let part = |out: &mut String, found: BTreeMap<(String, String), (usize, u64)>, head: String, named: bool| -> Result<()> {
        if found.is_empty() {
            return Ok(());
        }
        writeln!(out, "{head}")?;
        let mut found: Vec<_> = found.into_iter().collect();
        found.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
        for ((what, why), (count, first)) in found.iter().take(COVERAGE_LINES) {
            let what = if named { String::new() } else { format!("{what}: ") };
            writeln!(out, "  {what}{why}, {count} at {first:#x}{}", if *count > 1 { " and elsewhere" } else { "" })?;
        }
        if found.len() > COVERAGE_LINES {
            writeln!(out, "  and {} more", found.len() - COVERAGE_LINES)?;
        }
        Ok(())
    };
    let stopping: usize = instructions.values().map(|&(count, _)| count).sum();
    let calls: usize = imports.values().map(|&(count, _)| count).sum();
    let calls = if calls == 1 { "1 call".to_string() } else { format!("{calls} calls") };
    let imports_head = if instructions.is_empty() { format!("a run of the {lifted} instructions of {scope} stops on {calls} to imports, if it reaches them:") } else { format!("and on {calls} to imports, if it reaches them:") };
    part(&mut out, instructions, format!("a run stops on {stopping} of the {lifted} instructions of {scope}, if it reaches them:"), false)?;
    part(&mut out, imports, imports_head, true)?;
    Ok(out)
}
