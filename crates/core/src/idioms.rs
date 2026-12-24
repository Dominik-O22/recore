//! The sequences an arm64 kernel's compiler inlines everywhere, and what to read in their place.
//!
//! An atomic operation is a loop that tries a store until it succeeds, opening user memory
//! switches two page tables with interrupts masked, and a function saves its return address and
//! checks a canary. Each takes several lines of C, and none of them is about what the function
//! does. A sequence that is not matched whole is left as it is.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::arm64::Insn;
use crate::image::{Image, Machine};

/// What stands in for one instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fold {
    /// This instruction.
    Reads(u32),
    /// The load it is, of a value that another processor may have changed since it was last read.
    AtomicLoad,
    /// This store, which is part of an atomic operation.
    AtomicStore(u32),
    /// This instruction, which is part of the stack protector: a store of zero into the slot of
    /// the canary, which holds its place in the frame, or nothing.
    Canary(u32),
    /// Where that slot is, from the stack pointer that the function was entered with.
    CanarySlot(i32),
    /// Nothing, but that this register, which passes arguments and results, no longer holds one.
    LeftOver(u32),
    /// The same, where the stack protector used the register.
    CanaryLeftOver(u32),
    /// Nothing, but that the kernel can reach user memory from here on: `uaccess_ttbr0_enable`.
    OpensUserAccess,
    /// Nothing, but that the kernel can no longer reach user memory: `uaccess_ttbr0_disable`.
    ClosesUserAccess,
}

const NOP: u32 = 0xD503_201F;
const ISB: u32 = 0xD503_3FDF;
/// `mov w0, #0`.
const MOVE_ZERO: u32 = 0x5280_0000;
/// `mov x0, #0`.
const CLEAR: u32 = 0xD280_0000;
/// `msr DAIFSet, #3` and `#0xf`.
const MASK_INTERRUPTS: [u32; 2] = [0xD503_43DF, 0xD503_4FDF];
/// The system registers of `mrs` and `msr`, with the register moved in bits 0 to 4 left 0.
const READ_DAIF: u32 = 0xD53B_4220;
const WRITE_DAIF: u32 = 0xD51B_4220;
const READ_SP_EL0: u32 = 0xD538_4100;
const READ_TTBR1: u32 = 0xD538_2020;
const WRITE_TTBR0: u32 = 0xD518_2000;
const WRITE_TTBR1: u32 = 0xD518_2020;
/// `str x30, [x18], #8` and `ldr x30, [x18, #-8]!`.
const SHADOW_STACK: [u32; 2] = [0xF800_865E, 0xF85F_8E5E];

/// The bit of the condition flags in a mask of registers, where register 31 has none.
const FLAGS: u32 = 1 << 31;

/// The longest switch of the page tables, in instructions.
const LONGEST_SWITCH: usize = 24;
/// How far ahead a register is followed to see that nothing reads it, in instructions.
const LONGEST_LOOK: usize = 400;
/// How far back a value of the canary check is looked for, in instructions.
const LONGEST_CHECK: usize = 64;

/// The instructions of the function at `entry` whose code `body` gives that read as others, by
/// address. A call at an address `fails` accepts is one to `__stack_chk_fail`.
pub fn folds(image: &Image, entry: u64, body: impl FnOnce() -> Vec<(u64, u64)>, fails: &dyn Fn(u64) -> bool) -> Vec<(u64, Fold)> {
    if image.machine != Machine::Aarch64 {
        return Vec::new();
    }
    let code: Vec<Vec<Insn>> = body()
        .into_iter()
        .map(|(start, end)| {
            let bytes = image.bytes_from(start).unwrap_or(&[]);
            let words = bytes.as_chunks().0.iter().map(|&word| u32::from_le_bytes(word));
            words.zip((start..end).step_by(4)).map(|(word, addr)| Insn { word, addr }).collect()
        })
        .collect();
    let mut found = Vec::new();
    // The first instruction of each switch of the page tables by the address after its last.
    let mut switches = FxHashMap::default();
    for insns in &code {
        for (at, insn) in insns.iter().enumerate() {
            if SHADOW_STACK.contains(&insn.word) {
                found.push((insn.addr, Fold::Reads(NOP)));
            }
            found.extend(atomic(insns, at).into_iter().flatten());
            if let Some(folds) = user_access(insns, at) {
                switches.extend(folds.last().map(|&(end, _)| (end + 4, insn.addr)));
                found.extend(folds);
            }
        }
    }
    if !switches.is_empty() {
        found.extend(code.iter().flat_map(|insns| (0..insns.len()).filter_map(|at| guard(image, insns, at, &switches))));
    }
    found.extend(canary(&code, entry, fails).into_iter().flatten());
    found
}

fn low(insn: Insn) -> u32 {
    insn.word & 31
}

fn base(insn: Insn) -> u32 {
    insn.word >> 5 & 31
}

/// Whether the instruction computes on registers and does nothing else.
fn computes(insn: Insn) -> bool {
    matches!(insn.word >> 25 & 0xF, 0b0101 | 0b1000 | 0b1001 | 0b1101)
}

/// `br`, `blr`, `ret` and their like.
fn branches_through_register(insn: Insn) -> bool {
    insn.word & 0xFE00_0000 == 0xD600_0000
}

fn returns(insn: Insn) -> bool {
    branches_through_register(insn) && insn.word >> 21 & 7 == 2
}

/// `bl` and `blr`.
fn calls(insn: Insn) -> bool {
    insn.direct().is_some_and(|(calls, _)| calls) || branches_through_register(insn) && insn.word >> 21 & 7 == 1
}

/// What the instruction reads and writes, the condition flags included.
fn uses(insn: Insn) -> (u32, u32) {
    let registers = insn.registers();
    let word = insn.word;
    // `b.cond`, the conditional selects and compares, and `adc` and `sbc`.
    let reads = word & 0xFF00_0000 == 0x5400_0000 || matches!(word & 0x1FE0_0000, 0x1A00_0000 | 0x1A40_0000 | 0x1A80_0000);
    // `adds`, `subs` and `ands` in their forms, and the conditional compares.
    let sets = word & 0x3F00_0000 == 0x3100_0000
        || word & 0x7F80_0000 == 0x7200_0000
        || word & 0x3F00_0000 == 0x2B00_0000
        || word & 0x7F00_0000 == 0x6A00_0000
        || word & 0x1FE0_0000 == 0x1A40_0000;
    (registers.read | if reads { FLAGS } else { 0 }, registers.written | if sets { FLAGS } else { 0 })
}

/// The store at `at` as one that succeeds, where it is an exclusive one that is tried until it
/// does: `ldxr`, what is stored worked out, `stxr`, and a `cbnz` of its status back to the `ldxr`.
fn atomic(insns: &[Insn], at: usize) -> Option<Vec<(u64, Fold)>> {
    let store = insns[at];
    let pair = store.word >> 21 & 1 == 1;
    if store.word & 0x3FC0_0000 != 0x0800_0000 || (pair && store.word >> 31 == 0) {
        return None;
    }
    let status = store.word >> 16 & 31;
    let retry = *insns.get(at + 1)?;
    if retry.word & 0xFF00_0000 != 0x3500_0000 || low(retry) != status {
        return None;
    }
    let target = retry.conditional()?;
    let start = insns.partition_point(|insn| insn.addr < target);
    let load = *insns.get(start).filter(|load| load.addr == target && start < at)?;
    // The same access but for the bit that says it loads, the registers and the ordering.
    if (load.word ^ store.word) & 0xFFE0_03E0 != 0x0040_0000 {
        return None;
    }
    // Trying again has to do the same again, so no value that an earlier try left is read.
    let (mut read, mut written) = (0, 0);
    for &insn in &insns[start..=at] {
        let leaves = |target: u64| target < load.addr || target > retry.addr;
        if !(insn.addr == load.addr || insn.addr == store.addr || computes(insn) || insn.conditional().is_some_and(leaves)) {
            return None;
        }
        let (reads, writes) = uses(insn);
        read |= reads & !written;
        written |= writes;
    }
    if read & written != 0 {
        return None;
    }
    let (value, second, address) = (low(store), store.word >> 10 & 31, base(store));
    let plain = if pair { (store.word & 0x4000_0000) << 1 | 0x2900_0000 | second << 10 } else { store.word & 0xC000_0000 | 0x3900_0000 } | address << 5 | value;
    let after = match is_unread(insns, at + 2, status, &calls) {
        true if status < 8 => Fold::LeftOver(status),
        true => Fold::Reads(NOP),
        false => Fold::Reads(MOVE_ZERO | status),
    };
    let mut found = vec![(load.addr, Fold::AtomicLoad), (store.addr, Fold::AtomicStore(plain)), (retry.addr, after)];
    // `prfm pstl1strm, [xn]`.
    if let Some(prefetch) = start.checked_sub(1).map(|before| insns[before]).filter(|prefetch| prefetch.word == 0xF980_0011 | address << 5) {
        found.push((prefetch.addr, Fold::Reads(NOP)));
    }
    Some(found)
}

/// The switch of the page tables that starts at `at` by saving the interrupt mask: the kernel's
/// `__uaccess_ttbr0_enable`, or its `__uaccess_ttbr0_disable`. The last fold is of its last
/// instruction.
fn user_access(insns: &[Insn], at: usize) -> Option<Vec<(u64, Fold)>> {
    let saved = low(insns[at]);
    if insns[at].word & !31 != READ_DAIF {
        return None;
    }
    let end = at + insns[at..].iter().take(LONGEST_SWITCH).position(|insn| insn.word == WRITE_DAIF | saved)?;
    let restore = insns[end];
    let mut tables = [None; 2];
    // Where the setting of the mask is skipped, which is where it is set already.
    let mut skipped = 0..0;
    let mut written = 1 << saved;
    for (index, &insn) in insns.iter().enumerate().take(end).skip(at + 1) {
        match insn.word & !31 {
            WRITE_TTBR0 | WRITE_TTBR1 => {
                if tables[usize::from(insn.word & !31 == WRITE_TTBR1)].replace(index).is_some() {
                    return None;
                }
                continue;
            }
            READ_TTBR1 => {}
            _ if [NOP, ISB].contains(&insn.word) || MASK_INTERRUPTS.contains(&insn.word) => continue,
            _ if computes(insn) => {}
            // `ldr` and `ldar`.
            _ if insn.word & 0xFFC0_0000 == 0xF940_0000 || insn.word & 0xFFFF_FC00 == 0xC8DF_FC00 => {}
            _ => {
                let past = insn.conditional().filter(|&target| target > insn.addr && target <= restore.addr)?;
                if !skipped.is_empty() {
                    return None;
                }
                skipped = index..insns.partition_point(|insn| insn.addr < past);
                continue;
            }
        }
        if insn.registers().written >> saved & 1 == 1 {
            return None;
        }
        written |= insn.registers().written;
    }
    // The task's own table is loaded. The empty one lies next to the kernel's, which `ttbr1_el1` holds.
    let [Some(user), Some(kernel)] = tables else { return None };
    if skipped.contains(&user) || skipped.contains(&kernel) {
        return None;
    }
    let mut register = low(insns[user]);
    let source = insns[at..user].iter().rev().find(|insn| {
        let registers = insn.registers();
        let sets = registers.written >> register & 1 == 1;
        let follows = sets && computes(**insn) && registers.read.count_ones() == 1;
        if follows {
            register = registers.read.trailing_zeros();
        }
        sets && !follows
    })?;
    let last = match source.word & !31 {
        READ_TTBR1 => Fold::ClosesUserAccess,
        _ if computes(*source) || source.word & !31 == READ_DAIF => return None,
        _ => Fold::OpensUserAccess,
    };
    // What it computes is left out too, but for a value that is read later: a register that is
    // set and never read would pass for an argument of the next call.
    let mut live = (0..31).filter(|&register| written >> register & 1 == 1 && !is_unread(insns, end + 1, register, &|_| false)).fold(0, |live, register| live | 1 << register);
    let mut found = Vec::new();
    for (index, insn) in insns.iter().enumerate().take(end).skip(at).rev() {
        let (read, written) = uses(*insn);
        // Flags may be read past the end, where nothing looked for that.
        if written & (live | FLAGS) == 0 {
            found.push((insn.addr, Fold::Reads(NOP)));
        } else if skipped.contains(&index) {
            return None;
        } else {
            live = live & !written | read;
        }
    }
    found.push((restore.addr, last));
    Some(found)
}

/// Whether nothing reads `register` from the instruction at `at` on, wherever the function goes,
/// as far as [`LONGEST_LOOK`] instructions show it. A register that a call does not keep is dead
/// past an instruction that `ends` accepts.
fn is_unread(insns: &[Insn], at: usize, register: u32, ends: &dyn Fn(Insn) -> bool) -> bool {
    let mut seen = FxHashSet::default();
    let mut pending = vec![at];
    while let Some(at) = pending.pop() {
        if !seen.insert(at) {
            continue;
        }
        let Some(&insn) = insns.get(at).filter(|_| seen.len() < LONGEST_LOOK) else { return false };
        let registers = insn.registers();
        if registers.read >> register & 1 == 1 {
            return false;
        }
        if registers.written >> register & 1 == 1 || register < 18 && ends(insn) {
            continue;
        }
        let jumps = insn.direct().filter(|(calls, _)| !calls);
        let through_register = branches_through_register(insn);
        // Neither handed to a function nor kept across it, and no part of a result.
        if calls(insn) && (8..18).contains(&register) || returns(insn) && (2..18).contains(&register) {
            continue;
        }
        // `svc`, `hvc` and `smc` read what the other side takes.
        if through_register || insn.word & 0xFFE0_001C == 0xD400_0000 {
            return false;
        }
        if let Some(target) = jumps.map(|(_, target)| target).or(insn.conditional()) {
            let Ok(index) = insns.binary_search_by_key(&target, |insn| insn.addr) else { return false };
            pending.push(index);
        }
        if jumps.is_none() {
            pending.push(at + 1);
        }
    }
    true
}

/// The branch at `at` past a switch of the page tables where the processor needs none, which
/// `cpu_hwcaps` says: both of the kernel's functions start by asking that. `switches` has the start
/// of each switch by the address after it.
fn guard(image: &Image, insns: &[Insn], at: usize, switches: &FxHashMap<u64, u64>) -> Option<(u64, Fold)> {
    let branch = insns[at];
    // `tbnz`.
    if branch.word & 0x7F00_0000 != 0x3700_0000 {
        return None;
    }
    let start = *switches.get(&branch.conditional()?)?;
    let leads = |insn: &Insn| insn.word == NOP || insn.addr == start;
    let next = *insns.get(at + 1)?;
    let onward = if let Some((false, target)) = next.direct() { insns.partition_point(|insn| insn.addr < target) } else { at + 1 };
    if insns[onward..].iter().take_while(|insn| leads(insn)).all(|insn| insn.addr != start) {
        return None;
    }
    let none = FxHashSet::default();
    let load_at = setter(insns, &none, at, low(branch))?;
    let load = insns[load_at];
    let page = insns[setter(insns, &none, load_at, base(load))?].pc_relative().filter(|(is_page, _)| *is_page)?.1;
    let scale = load.word >> 30;
    if load.word & 0xBFC0_0000 != 0xB940_0000 || image.symbol_names.get(&(page + (u64::from(load.word >> 10 & 0xFFF) << scale)))? != "cpu_hwcaps" {
        return None;
    }
    Some((branch.addr, Fold::Reads(NOP)))
}

/// Where in the frame a 64-bit load or store with an offset goes: the stack or frame pointer,
/// and the offset in bytes.
fn frame_slot(insn: Insn) -> Option<(u32, i64)> {
    let offset = match insn.word & 0xFFA0_0C00 {
        _ if insn.word & 0xFF80_0000 == 0xF900_0000 => i64::from(insn.word >> 10 & 0xFFF) * 8,
        0xF800_0000 => i64::from((insn.word << 11) as i32 >> 23),
        _ => return None,
    };
    matches!(base(insn), 29 | 31).then_some((base(insn), offset))
}

/// Where `slot` is from the stack pointer at the function's entry, by what the prologue before
/// the instruction at `at` does to the stack and frame pointers.
fn from_entry(insns: &[Insn], entry: u64, at: usize, (register, offset): (u32, i64)) -> Option<i32> {
    let start = insns.partition_point(|insn| insn.addr < entry);
    let (mut stack, mut frame) = (0, None);
    for insn in insns.get(start..at).filter(|insns| insns.first().is_some_and(|insn| insn.addr == entry))? {
        let word = insn.word;
        let immediate = i64::from(word >> 10 & 0xFFF) << (12 * (word >> 22 & 1));
        match word {
            // `sub sp, sp, #imm`.
            _ if word & 0xFF80_03FF == 0xD100_03FF => stack -= immediate,
            // `add x29, sp, #imm`, which `mov x29, sp` is too.
            _ if word & 0xFF80_03FF == 0x9100_03FD => frame = Some(stack + immediate),
            // `stp xn, xm, [sp, #imm]!` and `str xn, [sp, #imm]!`.
            _ if word & 0xFFC0_03E0 == 0xA980_03E0 => stack += i64::from((word << 10) as i32 >> 25) * 8,
            _ if word & 0xFFE0_0FE0 == 0xF800_0FE0 => stack += i64::from((word << 11) as i32 >> 23),
            // Anything else that sets the stack pointer: `add` and `sub`, and loads and stores
            // that move it.
            _ if low(*insn) == 31 && (word & 0x7F00_0000 == 0x1100_0000 || word & 0x7F00_0000 == 0x5100_0000 || word & 0x3FE0_0000 == 0x0B20_0000) => return None,
            _ if base(*insn) == 31 && (word & 0x3A80_0000 == 0x2880_0000 || word & 0x3B20_0400 == 0x3800_0400) => return None,
            // A loop, which may move it many times.
            _ if insn.conditional().is_some_and(|target| target <= insn.addr) => return None,
            _ if insn.registers().written >> 29 & 1 == 1 => frame = None,
            _ => {}
        }
    }
    i32::try_from(offset + if register == 31 { stack } else { frame? }).ok()
}

fn is_load(insn: Insn) -> bool {
    insn.word >> 22 & 1 == 1
}

/// The index of the instruction before `at` that gives `register` its value there, if the code
/// runs straight from the one to the other.
fn setter(insns: &[Insn], landings: &FxHashSet<u64>, at: usize, register: u32) -> Option<usize> {
    for index in (at.saturating_sub(LONGEST_CHECK)..at).rev() {
        let insn = insns[index];
        if landings.contains(&insns[index + 1].addr) || insn.conditional().is_some() || insn.direct().is_some() || branches_through_register(insn) {
            return None;
        }
        if insn.registers().written >> register & 1 == 1 {
            return Some(index);
        }
    }
    None
}

/// Whether the instruction at `reader` is the only one to read what the one at `setter` gave
/// `register`, where nothing reads it past an instruction that `ends` accepts.
fn only_reader(insns: &[Insn], setter: usize, reader: usize, register: u32, ends: &dyn Fn(Insn) -> bool) -> bool {
    insns[setter + 1..reader].iter().all(|insn| insn.registers().read >> register & 1 == 0)
        && (insns[reader].registers().written >> register & 1 == 1 || is_unread(insns, reader + 1, register, ends))
}

/// The offset at which a load finds the canary, in the task or in the kernel's one variable.
fn canary_offset(load: Insn) -> Option<u32> {
    (load.word & 0xFFC0_0000 == 0xF940_0000 && !matches!(base(load), 29 | 31)).then_some(load.word >> 10 & 0xFFF)
}

/// Whether the code at `target` calls `__stack_chk_fail`, by [`folds`]' `fails`. GCC saves the
/// registers there that the function has not saved yet, for the call's sake.
fn leads_to_failure(insns: &[Insn], target: u64, fails: &dyn Fn(u64) -> bool) -> bool {
    // `str` and `stp` of 64-bit registers at an offset from `sp`.
    let saves = |insn: &&Insn| matches!(insn.word & 0xFFC0_0000, 0xF900_0000 | 0xA900_0000) && base(**insn) == 31;
    let block = &insns[insns.partition_point(|insn| insn.addr < target)..];
    fails(target) || block.iter().find(|insn| !saves(insn)).is_some_and(|insn| fails(insn.addr))
}

/// What an instruction of the stack protector that sets `register` reads as.
fn leaves(register: u32) -> Fold {
    if register < 8 { Fold::CanaryLeftOver(register) } else { Fold::Canary(NOP) }
}

/// The load of the canary at `load`, which the instruction at `reader` alone reads, as nothing,
/// and with it what finds the task or the variable that holds the canary, if that serves nothing
/// else. They are the stack protector's own, so past an instruction that `ends` accepts nothing
/// takes what they leave.
fn canary_load(insns: &[Insn], landings: &FxHashSet<u64>, load: usize, reader: usize, ends: &dyn Fn(Insn) -> bool) -> Option<Vec<(u64, Fold)>> {
    let (value, place) = (low(insns[load]), base(insns[load]));
    if !only_reader(insns, load, reader, value, ends) {
        return None;
    }
    let mut found = vec![(insns[load].addr, leaves(value))];
    let mut next = Some((place, load));
    while let Some((register, reader)) = next {
        let Some(index) = setter(insns, landings, reader, register).filter(|&index| only_reader(insns, index, reader, register, ends)) else { break };
        let insn = insns[index];
        next = match insn.word {
            word if word == READ_SP_EL0 | register => None,
            // `adrp`, and `ldr` from a literal.
            _ if insn.pc_relative().is_some_and(|(is_page, _)| is_page) || insn.word & 0xFF00_0000 == 0x5800_0000 => None,
            // `mov xd, xm`.
            _ if insn.word & 0xFFE0_FFE0 == 0xAA00_03E0 => Some((insn.word >> 16 & 31, index)),
            // `ldr` from the global offset table.
            _ if canary_offset(insn).is_some() => Some((base(insn), index)),
            _ => break,
        };
        found.push((insn.addr, leaves(register)));
    }
    // What is left in a register that passes results would seem to be one.
    (place >= 8 || found.len() > 1).then_some(found)
}

/// The instruction at `at` as nothing, where it is `mov register, #0` and nothing reads the zero.
/// GCC knows that it is there, and returns it or passes it on where a function has use for one.
fn clear(insns: &[Insn], at: usize, register: u32, ends: &dyn Fn(Insn) -> bool) -> Option<(u64, Fold)> {
    insns.get(at).filter(|insn| insn.word == CLEAR | register && is_unread(insns, at + 1, register, ends)).map(|insn| (insn.addr, Fold::Canary(NOP)))
}

/// The stack protector: the store of the canary into the frame, and each comparison of the two
/// that leads to a call at an address `fails` accepts.
fn canary(code: &[Vec<Insn>], entry: u64, fails: &dyn Fn(u64) -> bool) -> Option<Vec<(u64, Fold)>> {
    let mut landings: Option<FxHashSet<u64>> = None;
    // GCC's sequence compares with `subs`, and clears the register of the canary at its end.
    let mut by_gcc = false;
    let ends = |insn: Insn| fails(insn.addr) || calls(insn) || returns(insn);
    // The slot of the canary and where it is loaded from, the same at every check.
    let mut place = None;
    let mut checks = 0;
    let mut found = Vec::new();
    for insns in code {
        for (at, &branch) in insns.iter().enumerate() {
            // `b.ne` to the failure, or `b.eq` past it.
            let passes = match (branch.word & 0xFF00_001F, branch.conditional()) {
                (0x5400_0001, Some(target)) if leads_to_failure(insns, target, fails) => NOP,
                (0x5400_0000, Some(target)) if leads_to_failure(insns, branch.addr + 4, fails) => 0x1400_0000 | (target.wrapping_sub(branch.addr) >> 2) as u32 & 0x03FF_FFFF,
                _ => continue,
            };
            let landings = landings.get_or_insert_with(|| code.iter().flatten().filter_map(|insn| insn.conditional().or_else(|| Some(insn.direct()?.1))).collect());
            // `cmp xn, xm` or `subs`.
            let compare = (at.saturating_sub(4)..at).rev().find(|&index| uses(insns[index]).1 & FLAGS != 0).filter(|&index| insns[index].word & 0xFFE0_FC00 == 0xEB00_0000)?;
            let difference = low(insns[compare]);
            by_gcc = difference != 31;
            if by_gcc && !is_unread(insns, compare + 1, difference, &ends) {
                return None;
            }
            let load = |register| setter(insns, landings, compare, register);
            let loads = [load(base(insns[compare]))?, load(insns[compare].word >> 16 & 31)?];
            let slot = loads.iter().find_map(|&load| frame_slot(insns[load]).filter(|_| is_load(insns[load])))?;
            let (canary, offset) = loads.iter().find_map(|&load| Some((load, canary_offset(insns[load])?)))?;
            if *place.get_or_insert((slot, offset)) != (slot, offset) {
                return None;
            }
            found.extend(canary_load(insns, landings, canary, compare, &ends)?);
            found.push((branch.addr, Fold::Canary(passes)));
            checks += 1;
            found.extend(clear(insns, compare + 1, low(insns[canary]), &ends).filter(|_| by_gcc));
        }
    }
    let (slot, offset) = place?;
    let landings = landings?;
    // A check that was not matched, or something else, reads the slot.
    if code.iter().flatten().filter(|insn| is_load(**insn) && frame_slot(**insn) == Some(slot)).count() != checks {
        return None;
    }
    let mut stores = code.iter().flat_map(|insns| (0..insns.len()).map(move |at| (insns, at))).filter(|&(insns, at)| !is_load(insns[at]) && frame_slot(insns[at]) == Some(slot));
    let (insns, at) = stores.next()?;
    let load = setter(insns, &landings, at, low(insns[at]))?;
    if stores.next().is_some() || canary_offset(insns[load])? != offset {
        return None;
    }
    found.extend(canary_load(insns, &landings, load, at, &ends)?);
    found.extend(clear(insns, at + 1, low(insns[at]), &|_| false).filter(|_| by_gcc));
    found.push((insns[at].addr, Fold::Canary(insns[at].word | 31)));
    found.push((insns[at].addr, Fold::CanarySlot(from_entry(insns, entry, at, slot)?)));
    Some(found)
}
