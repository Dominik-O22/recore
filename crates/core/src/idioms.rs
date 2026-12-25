//! The sequences an arm64 kernel's compiler inlines everywhere, and what to read in their place.
//!
//! An atomic operation is a loop that tries a store until it succeeds, opening user memory
//! switches two page tables with interrupts masked, and a function saves its return address on
//! a second stack and checks a canary before it returns. Each takes several lines of C, and none
//! of them is about what the function does. A sequence that is not matched whole is left as it is.
//! A trap reads as the name it has in the source, such as `BUG()`, or as Clang's name for it.

use std::cell::OnceCell;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::arm64::Insn;
use crate::image::{Bug, Image, Machine};

/// What stands in for one instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fold {
    /// This instruction.
    Reads(u32),
    /// The load it is, of a value that another processor may have changed since it was last read.
    AtomicLoad,
    /// This store, which is part of an atomic operation.
    AtomicStore(u32),
    /// Nothing, but that this register, which passes arguments and results, no longer holds one.
    LeftOver(u32),
    /// The load it is, of the canary of the stack protector into this register.
    StackCanary(u32),
    /// The check of what this register holds of the canary, `__stack_chk_fail` included.
    StackCanaryCheck(u32),
    /// `BUG()`, which never goes on, or `WARN()`, which does.
    Bug(Bug),
    /// What kCFI's check of a call does where the function called is not of the type it expects. A
    /// permissive kernel then calls it all the same.
    CfiFailure,
    /// Clang's `__builtin_trap()`, which never goes on.
    Trap,
    /// Clang's `__builtin_ubsantrap()` of this kind, which never goes on.
    UbsanTrap(u32),
    /// Nothing, but that the kernel can reach user memory from here on: `uaccess_ttbr0_enable`.
    OpensUserAccess,
    /// Nothing, but that the kernel can no longer reach user memory: `uaccess_ttbr0_disable`.
    ClosesUserAccess,
}

const NOP: u32 = 0xD503_201F;
const ISB: u32 = 0xD503_3FDF;
/// `mov w0, #0`.
const MOVE_ZERO: u32 = 0x5280_0000;
/// `mov xd, xm`, with both registers left 0.
const MOVE: u32 = 0xAA00_03E0;
/// The system registers of `mrs` and `msr`, with the register moved in bits 0 to 4 left 0.
const READ_DAIF: u32 = 0xD53B_4220;
const WRITE_DAIF: u32 = 0xD51B_4220;
const READ_SP_EL0: u32 = 0xD538_4100;
const READ_TPIDR_EL0: u32 = 0xD53B_D040;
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
/// How far back what sets a register is looked for, in instructions.
const LONGEST_SEARCH: usize = 64;
/// How many steps lead back to where a value comes from.
const LONGEST_TRAIL: usize = 8;

/// How a kernel switches the page tables.
struct Layout {
    /// `msr DAIFSet` of the interrupts it masks.
    mask: u32,
    /// Where a task has its table: `ttbr0` in `thread_info`.
    table: u64,
    /// `ARM64_HAS_PAN`, the bit of `cpu_hwcaps` that says the processor needs no switch.
    has_pan: u32,
}

/// Those of Android's kernels from 5.15 on, and of 4.19 to 5.10. The bit is 5.15's and 5.10's:
/// later ones patch the code instead.
const LAYOUTS: [Layout; 2] = [Layout { mask: 0xD503_43DF, table: 8, has_pan: 24 }, Layout { mask: 0xD503_42DF, table: 16, has_pan: 4 }];

/// The instructions of the function at `entry` whose code `body` gives that read as others, by
/// address. A call at an address `fails` accepts is one to `__stack_chk_fail`, and one at an
/// address `ends` accepts never returns.
pub fn folds(image: &Image, entry: u64, body: impl FnOnce() -> Vec<(u64, u64)>, fails: &dyn Fn(u64) -> bool, ends: &dyn Fn(u64) -> bool) -> Vec<(u64, Fold)> {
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
    let flow = &Flow { code: &code, jumps: OnceCell::new(), entry, ends };
    // A function that never returns takes nothing back.
    let [push, pop] = SHADOW_STACK.map(|word| code.iter().flatten().any(|insn| insn.word == word));
    let saves_return_address = push && (pop || !code.iter().flatten().any(|&insn| returns(insn)));
    let mut found = Vec::new();
    // The first instruction of each switch of the page tables, and the bit that says there is no
    // need for it, by the address after its last.
    let mut switches = FxHashMap::default();
    for insns in &code {
        for (at, insn) in insns.iter().enumerate() {
            if saves_return_address && SHADOW_STACK.contains(&insn.word) {
                found.push((insn.addr, Fold::Reads(NOP)));
            }
            found.extend(atomic(insns, at).into_iter().flatten());
            found.extend(trap(image, insns, at).map(|fold| (insn.addr, fold)));
            if let Some((folds, has_pan)) = user_access(flow, insns, at) {
                switches.extend(folds.last().map(|&(end, _)| (end + 4, (insn.addr, has_pan))));
                found.extend(folds);
            }
        }
    }
    if !switches.is_empty() {
        found.extend(code.iter().flat_map(|insns| (0..insns.len()).filter_map(|at| guard(image, flow, insns, at, &switches))));
    }
    if !switches.is_empty() {
        found.extend(code.iter().flat_map(|insns| unread_tasks(insns, &found)).collect::<Vec<_>>());
    }
    found.extend(canary(flow, fails));
    found
}

/// The trap at `at` by the name it has in the source, or by Clang's name for one it adds.
fn trap(image: &Image, insns: &[Insn], at: usize) -> Option<Fold> {
    let word = insns[at].word;
    if word & 0xFFE0_001F != 0xD420_0000 {
        return None;
    }
    if let Some(bug) = image.bug_trap(insns[at].addr) {
        return Some(Fold::Bug(bug));
    }
    let near = |offset: isize| at.checked_add_signed(offset).and_then(|index| insns.get(index)).map_or(0, |insn| insn.word);
    // The check stands right before the call: `b.eq 1f; brk; 1: blr xN`, with N in the trap. The
    // call can also be `br`.
    let checks_call = near(-1) == 0x5400_0040 && near(1) & 0xFFDF_FFFF == 0xD61F_0000 | (word >> 5 & 31) << 5;
    match word >> 5 & 0xFFFF {
        1 => Some(Fold::Trap),
        kind @ 0x5500..=0x55FF => Some(Fold::UbsanTrap(kind & 0xFF)),
        0x8000.. if checks_call => Some(Fold::CfiFailure),
        _ => None,
    }
}

/// The reads of `sp_el0` whose value nothing reads once `found` is folded: a switch of the page
/// tables finds the task by one that can lie before it.
fn unread_tasks(insns: &[Insn], found: &[(u64, Fold)]) -> Vec<(u64, Fold)> {
    let reads: Vec<usize> = (0..insns.len()).filter(|&at| insns[at].word & !31 == READ_SP_EL0 && low(insns[at]) >= 8).collect();
    if reads.is_empty() {
        return Vec::new();
    }
    let mut after = insns.to_vec();
    for &(addr, fold) in found {
        let index = after.partition_point(|insn| insn.addr < addr);
        if let (Some(insn), Fold::Reads(NOP) | Fold::OpensUserAccess) = (after.get_mut(index).filter(|insn| insn.addr == addr), fold) {
            insn.word = NOP;
        }
    }
    reads.into_iter().filter(|&at| after[at].word != NOP && is_unread(&after, at + 1, low(insns[at]), &|_| false)).map(|at| (insns[at].addr, Fold::Reads(NOP))).collect()
}

/// The code of a function, and how it gets from one instruction to another.
struct Flow<'a> {
    code: &'a [Vec<Insn>],
    /// Each jump in the function by where it goes, in that order.
    jumps: OnceCell<Vec<(u64, u64)>>,
    entry: u64,
    /// Whether the call at an address never returns.
    ends: &'a dyn Fn(u64) -> bool,
}

impl Flow<'_> {
    /// The instruction at `addr`, with the piece of the function it is in and its index there.
    fn at(&self, addr: u64) -> Option<(&[Insn], usize)> {
        self.code.iter().find_map(|insns| Some((&insns[..], insns.binary_search_by_key(&addr, |insn| insn.addr).ok()?)))
    }

    /// The addresses of the instructions that jump to `addr`.
    fn jumps_to(&self, addr: u64) -> impl Iterator<Item = u64> {
        let jumps = self.jumps.get_or_init(|| {
            let mut jumps: Vec<(u64, u64)> = self.code.iter().flatten().filter_map(|insn| Some((jump(*insn)?, insn.addr))).collect();
            jumps.sort_unstable();
            jumps
        });
        let first = jumps.partition_point(|&(target, _)| target < addr);
        jumps[first..].iter().take_while(move |&&(target, _)| target == addr).map(|&(_, source)| source)
    }

    /// Whether `accepts` says yes on every way back from the instruction at `addr`, where it says
    /// yes or no of an instruction, or `None` to go on to those before it, and `at_entry` of the
    /// function's entry.
    fn all_before(&self, addr: u64, at_entry: bool, accepts: &mut dyn FnMut(Insn) -> Option<bool>) -> bool {
        let mut seen = FxHashSet::default();
        let mut pending = vec![addr];
        while let Some(addr) = pending.pop() {
            if !seen.insert(addr) {
                continue;
            }
            if addr == self.entry {
                if at_entry {
                    continue;
                }
                return false;
            }
            let falls = addr.wrapping_sub(4);
            let before: Vec<Insn> = self.jumps_to(addr).chain([falls]).filter_map(|before| self.at(before).map(|(insns, at)| insns[at])).filter(|&insn| insn.addr != falls || jump(insn) == Some(addr) || !leaves_line(insn) && !(self.ends)(falls)).collect();
            // Nothing leads here but a jump through a register, or one that a kernel patches in,
            // which is no part of the code as it is.
            if seen.len() > LONGEST_LOOK || before.is_empty() && self.code.iter().flatten().any(|&insn| jumps_through_register(insn)) {
                return false;
            }
            for insn in before {
                match accepts(insn) {
                    Some(true) => {}
                    Some(false) => return false,
                    None => pending.push(insn.addr),
                }
            }
        }
        true
    }
}

/// Where the instruction jumps, unless through a register.
fn jump(insn: Insn) -> Option<u64> {
    insn.conditional().or_else(|| insn.direct().filter(|(calls, _)| !calls).map(|(_, target)| target))
}

/// Whether what comes next is never what lies after the instruction.
fn leaves_line(insn: Insn) -> bool {
    insn.direct().is_some_and(|(calls, _)| !calls) || branches_through_register(insn) && !calls(insn)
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

/// `br`.
fn jumps_through_register(insn: Insn) -> bool {
    branches_through_register(insn) && insn.word >> 21 & 7 == 0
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

/// Where a value comes from: a number, a system register, or what another place holds, and what
/// is added to that.
#[derive(Clone, PartialEq, Eq)]
struct Value {
    root: Root,
    offset: u64,
}

#[derive(Clone, PartialEq, Eq)]
enum Root {
    Number,
    System(u32),
    Loaded(Box<Value>),
}

/// What `register` holds before the instruction at `at`, where every way there gives it the same.
fn value(flow: &Flow, insns: &[Insn], at: usize, register: u32, trail: usize) -> Option<Value> {
    if trail == LONGEST_TRAIL || register == 31 {
        return None;
    }
    let sets = |insn: &Insn| insn.registers().written >> register & 1 == 1;
    let mut setters = Vec::new();
    if let Some(index) = setter(flow, insns, at, register) {
        setters.push(insns[index]);
    } else if (19..29).contains(&register) {
        // One that calls keep: whatever the function gives it, but for what it gives back at the
        // end, and for a step on the way to the next value.
        for insns in flow.code {
            setters.extend((0..insns.len()).filter(|&at| sets(&insns[at]) && !gives_back(insns, at, register) && !is_step(insns, at, register)).map(|at| insns[at]));
        }
    } else {
        let reaches = flow.all_before(insns[at].addr, false, &mut |insn| {
            if sets(&insn) {
                setters.push(insn);
            }
            if calls(insn) { Some(false) } else { sets(&insn).then_some(true) }
        });
        if !reaches {
            return None;
        }
    }
    let mut values = setters.iter().map(|insn| {
        let (insns, at) = flow.at(insn.addr)?;
        let of = |register| value(flow, insns, at, register, trail + 1);
        let loaded = |value: Option<Value>, offset: u32| value.map(|value| Value { offset: value.offset + u64::from(offset), ..value }).map(|place| Value { root: Root::Loaded(Box::new(place)), offset: 0 });
        match insn.word {
            word if matches!(word & !31, READ_SP_EL0 | READ_TPIDR_EL0) => Some(Value { root: Root::System(word & !31), offset: 0 }),
            // `mov xd, xm`.
            word if word & 0xFFE0_FFE0 == MOVE => of(word >> 16 & 31),
            // `add xd, xn, #imm`.
            word if word & 0xFF80_0000 == 0x9100_0000 => of(base(*insn)).map(|value| Value { offset: value.offset + (u64::from(word >> 10 & 0xFFF) << (12 * (word >> 22 & 1))), ..value }),
            // `ldr` from a literal.
            word if word & 0xFF00_0000 == 0x5800_0000 => {
                let literal = insn.addr.wrapping_add_signed(i64::from((word << 8) as i32 >> 13) * 4);
                loaded(Some(Value { root: Root::Number, offset: literal }), 0)
            }
            _ if load_offset(*insn).is_some() => loaded(of(base(*insn)), load_offset(*insn)? * 8),
            _ => insn.pc_relative().map(|(_, offset)| Value { root: Root::Number, offset }),
        }
    });
    let first = values.next()??;
    values.all(|value| value.as_ref() == Some(&first)).then_some(first)
}

/// Whether the load at `at` gives a caller its `register` back: the function returns right after.
fn gives_back(insns: &[Insn], at: usize, register: u32) -> bool {
    is_load(insns[at]) && base(insns[at]) == 31 && insns[at + 1..].iter().take(LONGEST_LOOK).find(|insn| insn.registers().read >> register & 1 == 1 || insn.conditional().is_some() || calls(**insn) || leaves_line(**insn)).is_some_and(|&insn| returns(insn))
}

/// Whether what the instruction at `at` gives `register` serves only to work out its next value.
fn is_step(insns: &[Insn], at: usize, register: u32) -> bool {
    let touches = |insn: &&Insn| (insn.registers().read | insn.registers().written) >> register & 1 == 1 || jump(**insn).is_some() || branches_through_register(**insn);
    insns[at + 1..].iter().find(touches).is_some_and(|insn| insn.registers().written >> register & 1 == 1)
}

/// What a register holds within a switch of the page tables.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Other,
    /// The interrupt mask.
    Mask,
    /// `ttbr1_el1`, and the kernel's table in it without the number of the task's address space.
    Kernel,
    KernelTable,
    /// The empty table, which lies a page before the kernel's.
    Empty,
    /// The running task's table, and the kernel's with the number of the task's address space.
    Task,
    KernelForTask,
}

/// The switch of the page tables that starts at `at` by saving the interrupt mask: the kernel's
/// `__uaccess_ttbr0_enable`, or its `__uaccess_ttbr0_disable`. The last fold is of its last
/// instruction, and with the folds comes the bit of `cpu_hwcaps` that says there is no need for it.
fn user_access(flow: &Flow, insns: &[Insn], at: usize) -> Option<(Vec<(u64, Fold)>, u32)> {
    let saved = low(insns[at]);
    if insns[at].word & !31 != READ_DAIF {
        return None;
    }
    let end = at + insns[at..].iter().take(LONGEST_SWITCH).position(|insn| insn.word == WRITE_DAIF | saved)?;
    let restore = insns[end];
    let masked = at + insns[at..end].iter().position(|insn| LAYOUTS.iter().any(|layout| layout.mask == insn.word))?;
    let layout = LAYOUTS.iter().find(|layout| layout.mask == insns[masked].word)?;
    let mut held = [Held::Other; 32];
    held[saved as usize] = Held::Mask;
    let mut tables = [None; 2];
    // Where the setting of the mask is skipped, which is where it is set already.
    let mut skipped = 0..0;
    let mut written = 1 << saved;
    // The instructions that are part of the switch: what they compute can be left out.
    let mut parts = vec![at, masked];
    for (index, &insn) in insns.iter().enumerate().take(end).skip(at + 1) {
        if [NOP, ISB, layout.mask].contains(&insn.word) {
            parts.push(index);
            continue;
        }
        let from = held[base(insn) as usize];
        let value = match insn.word {
            word if matches!(word & !31, WRITE_TTBR0 | WRITE_TTBR1) => {
                if index < masked || !skipped.is_empty() && skipped.contains(&index) || tables[usize::from(word & !31 == WRITE_TTBR1)].replace(held[low(insn) as usize]).is_some() {
                    return None;
                }
                parts.push(index);
                continue;
            }
            // `cbnz` past the mask.
            word if word & 0x7F00_0000 == 0x3500_0000 => {
                let past = insn.conditional().filter(|&target| target > insn.addr && target <= restore.addr)?;
                if held[low(insn) as usize] != Held::Mask || !skipped.is_empty() {
                    return None;
                }
                skipped = index..insns.partition_point(|insn| insn.addr < past);
                parts.push(index);
                continue;
            }
            word if word & !31 == READ_TTBR1 => Held::Kernel,
            // `and wd, wn, #0x80`, the bit of interrupts in the mask.
            word if word & !0x3FF == 0x1219_0000 && from == Held::Mask => Held::Mask,
            // `and xd, xn, #0xffffffffffff`, `sub xd, xn, #1, lsl #12` and `mov`.
            word if word & !0x3FF == 0x9240_BC00 && from == Held::Kernel => Held::KernelTable,
            word if word & !0x3FF == 0xD140_0400 && from == Held::KernelTable => Held::Empty,
            word if word & 0xFFE0_FFE0 == MOVE => held[(word >> 16 & 31) as usize],
            // `bfxil xd, xn, #0, #48`.
            word if word & !0x3FF == 0xB340_BC00 && from == Held::Kernel && held[low(insn) as usize] == Held::Task => Held::KernelForTask,
            // `ldr` and `ldar`.
            word if load_offset(insn).is_some() || word & 0xFFFF_FC00 == 0xC8DF_FC00 => {
                let offset = load_offset(insn).unwrap_or(0) * 8;
                if value(flow, insns, index, base(insn), 0).is_some_and(|task| task.root == Root::System(READ_SP_EL0) && task.offset + u64::from(offset) == layout.table) {
                    // The `add` that works out the address.
                    parts.extend(setter(flow, insns, index, base(insn)).filter(|&step| step > at));
                    Held::Task
                } else {
                    Held::Other
                }
            }
            word if computes(insn) || is_load(insn) && word & 0x3B00_0000 == 0x3900_0000 || word & !31 == READ_SP_EL0 => Held::Other,
            _ => return None,
        };
        if insn.registers().written >> saved & 1 == 1 {
            return None;
        }
        written |= insn.registers().written;
        held[low(insn) as usize] = value;
        if value != Held::Other || insn.registers().read == 0 {
            parts.push(index);
        }
    }
    let last = match tables {
        [Some(Held::Task), Some(Held::KernelForTask)] => Fold::OpensUserAccess,
        [Some(Held::Empty), Some(Held::KernelTable)] => Fold::ClosesUserAccess,
        _ => return None,
    };
    // What it computes is left out too, but for a value that is read later: a register that is
    // set and never read would pass for an argument of the next call.
    let mut live = (0..31).filter(|&register| written >> register & 1 == 1 && !is_unread(insns, end + 1, register, &|_| false)).fold(0, |live, register| live | 1 << register);
    let mut found = Vec::new();
    for (index, insn) in insns.iter().enumerate().take(end).skip(at).rev() {
        let (read, written) = uses(*insn);
        // Flags may be read past the end, where nothing looked for that.
        if written & (live | FLAGS) == 0 && parts.contains(&index) {
            found.push((insn.addr, Fold::Reads(NOP)));
        } else if skipped.contains(&index) || written == 0 {
            return None;
        } else {
            live = live & !written | read;
        }
    }
    found.push((restore.addr, last));
    Some((found, layout.has_pan))
}

/// Whether nothing reads `register` from the instruction at `at` on, wherever the function goes,
/// as far as [`LONGEST_LOOK`] instructions show it. A register that a call does not keep is dead
/// past an instruction that `ends` accepts, and so are the flags, as register 31.
fn is_unread(insns: &[Insn], at: usize, register: u32, ends: &dyn Fn(Insn) -> bool) -> bool {
    let mut seen = FxHashSet::default();
    let mut pending = vec![at];
    while let Some(at) = pending.pop() {
        if !seen.insert(at) {
            continue;
        }
        let Some(&insn) = insns.get(at).filter(|_| seen.len() < LONGEST_LOOK) else { return false };
        let (read, written) = uses(insn);
        if read >> register & 1 == 1 {
            return false;
        }
        if written >> register & 1 == 1 || !(18..31).contains(&register) && ends(insn) {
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
fn guard(image: &Image, flow: &Flow, insns: &[Insn], at: usize, switches: &FxHashMap<u64, (u64, u32)>) -> Option<(u64, Fold)> {
    let branch = insns[at];
    // `tbnz`.
    if branch.word & 0xFF00_0000 != 0x3700_0000 {
        return None;
    }
    let (start, has_pan) = *switches.get(&branch.conditional()?)?;
    if branch.word >> 19 & 31 != has_pan {
        return None;
    }
    let leads = |insn: &Insn| insn.word == NOP || insn.addr == start;
    let next = *insns.get(at + 1)?;
    let onward = if let Some((false, target)) = next.direct() { insns.partition_point(|insn| insn.addr < target) } else { at + 1 };
    if insns[onward..].iter().take_while(|insn| leads(insn)).all(|insn| insn.addr != start) {
        return None;
    }
    let load_at = setter(flow, insns, at, low(branch))?;
    let load = insns[load_at];
    let page = insns[setter(flow, insns, load_at, base(load))?].pc_relative().filter(|(is_page, _)| *is_page)?.1;
    let scale = load.word >> 30;
    if load.word & 0xBFC0_0000 != 0xB940_0000 || image.symbol_names.get(&(page + (u64::from(load.word >> 10 & 0xFFF) << scale)))? != "cpu_hwcaps" {
        return None;
    }
    Some((branch.addr, Fold::Reads(NOP)))
}

fn is_load(insn: Insn) -> bool {
    insn.word >> 22 & 1 == 1
}

/// The index of the instruction before `at` that gives `register` its value there, if the code
/// runs straight from the one to the other.
fn setter(flow: &Flow, insns: &[Insn], at: usize, register: u32) -> Option<usize> {
    for index in (at.saturating_sub(LONGEST_SEARCH)..at).rev() {
        let insn = insns[index];
        if insn.conditional().is_some() || insn.direct().is_some() || branches_through_register(insn) || flow.jumps_to(insns[index + 1].addr).next().is_some() {
            return None;
        }
        if insn.registers().written >> register & 1 == 1 {
            return Some(index);
        }
    }
    None
}

/// The offset of a 64-bit load, in its size, that is not from the frame.
fn load_offset(load: Insn) -> Option<u32> {
    (load.word & 0xFFC0_0000 == 0xF940_0000 && !matches!(base(load), 29 | 31)).then_some(load.word >> 10 & 0xFFF)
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

/// Whether the instruction at `reader` is the only one to read what the one at `setter` gave
/// `register`, where nothing reads it past an instruction that `ends` accepts.
fn only_reader(insns: &[Insn], setter: usize, reader: usize, register: u32, ends: &dyn Fn(Insn) -> bool) -> bool {
    insns[setter + 1..reader].iter().all(|insn| insn.registers().read >> register & 1 == 0)
        && (insns[reader].registers().written >> register & 1 == 1 || is_unread(insns, reader + 1, register, ends))
}

/// Whether the code at `target` calls `__stack_chk_fail`, by [`folds`]' `fails`. GCC saves the
/// registers there that the function has not saved yet, for the call's sake.
fn leads_to_failure(insns: &[Insn], target: u64, fails: &dyn Fn(u64) -> bool) -> bool {
    // `str` and `stp` of 64-bit registers at an offset from `sp`.
    let saves = |insn: &&Insn| matches!(insn.word & 0xFFC0_0000, 0xF900_0000 | 0xA900_0000) && base(**insn) == 31;
    let block = &insns[insns.partition_point(|insn| insn.addr < target)..];
    fails(target) || block.iter().find(|insn| !saves(insn)).is_some_and(|insn| fails(insn.addr))
}

/// What finds the canary that the instruction at `load` loads, as nothing, where it serves nothing
/// else: past an instruction that `ends` accepts nothing takes what it leaves.
fn canary_place(flow: &Flow, insns: &[Insn], load: usize, ends: &dyn Fn(Insn) -> bool) -> Vec<(u64, Fold)> {
    let mut found = Vec::new();
    let mut next = Some((base(insns[load]), load));
    while let Some((register, reader)) = next {
        let Some(index) = setter(flow, insns, reader, register).filter(|&index| only_reader(insns, index, reader, register, ends)) else { break };
        let insn = insns[index];
        next = match insn.word {
            word if word == READ_SP_EL0 | register => None,
            // `adrp`, and `ldr` from a literal.
            _ if insn.pc_relative().is_some_and(|(is_page, _)| is_page) || insn.word & 0xFF00_0000 == 0x5800_0000 => None,
            // `mov xd, xm`.
            _ if insn.word & 0xFFE0_FFE0 == MOVE => Some((insn.word >> 16 & 31, index)),
            // `ldr` from the global offset table.
            _ if load_offset(insn).is_some() => Some((base(insn), index)),
            _ => break,
        };
        found.push((insn.addr, leaves(register)));
    }
    found
}

/// What an instruction whose only purpose was to give `register` a value reads as.
fn leaves(register: u32) -> Fold {
    if register < 8 { Fold::LeftOver(register) } else { Fold::Reads(NOP) }
}

/// The stack protector: each check of a canary in the frame that leads to `__stack_chk_fail` as
/// one operation on what is there, and the load of the canary that the function stored.
fn canary(flow: &Flow, fails: &dyn Fn(u64) -> bool) -> Vec<(u64, Fold)> {
    // Where the function ends with a jump to another, it may return what that one does, and then
    // what is left in `x0` elsewhere is a result too.
    let hands_on = flow.code.iter().flatten().any(|insn| insn.direct().is_some_and(|(is_call, target)| !is_call && flow.at(target).is_none()) || insn.word & 0xFFFF_FC1F == 0xD61F_0000);
    let ends = |insn: Insn| fails(insn.addr) || calls(insn) || returns(insn) && !hands_on;
    let lines = || flow.code.iter().flat_map(|insns| (0..insns.len()).map(move |at| (&insns[..], at)));
    let checks: Vec<_> = lines().filter_map(|(insns, at)| canary_check(flow, insns, at, fails, &ends)).collect();
    if checks.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut stored = Vec::new();
    for (insns, at) in lines().filter(|&(insns, at)| !is_load(insns[at]) && frame_slot(insns[at]).is_some()) {
        let register = low(insns[at]);
        let load = setter(flow, insns, at, register).and_then(|load| Some((load, canary_source(flow, insns, load)?)));
        if let Some((load, source)) = load.filter(|(_, source)| checks.iter().any(|(checked, _)| checked == source)) {
            found.extend(canary_place(flow, insns, load, &ends));
            found.push((insns[load].addr, Fold::StackCanary(register)));
            stored.push(source);
        }
    }
    found.extend(checks.into_iter().filter(|(source, _)| stored.contains(source)).flat_map(|(_, folds)| folds));
    found
}

/// The check of the canary that ends with the branch at `at`, and where it finds the canary.
fn canary_check(flow: &Flow, insns: &[Insn], at: usize, fails: &dyn Fn(u64) -> bool, ends: &dyn Fn(Insn) -> bool) -> Option<(Value, Vec<(u64, Fold)>)> {
    let branch = insns[at];
    // `b.ne` to the failure, or `b.eq` past it.
    let passes = match (branch.word & 0xFF00_001F, branch.conditional()?) {
        (0x5400_0001, target) if leads_to_failure(insns, target, fails) => NOP,
        (0x5400_0000, target) if leads_to_failure(insns, branch.addr + 4, fails) => 0x1400_0000 | (target.wrapping_sub(branch.addr) >> 2) as u32 & 0x03FF_FFFF,
        _ => return None,
    };
    // `cmp xn, xm`, or GCC's `subs`.
    let compare = (at.saturating_sub(4)..at).rev().find(|&index| uses(insns[index]).1 & FLAGS != 0).filter(|&index| insns[index].word & 0xFFE0_FC00 == 0xEB00_0000)?;
    // Another comparison may lead to the branch.
    if insns[compare + 1..=at].iter().any(|insn| flow.jumps_to(insn.addr).next().is_some()) || insns[compare + 1..at].iter().any(|&insn| jump(insn).is_some() || calls(insn) || branches_through_register(insn)) {
        return None;
    }
    let operands = [base(insns[compare]), insns[compare].word >> 16 & 31];
    let load = |register| Some((register, setter(flow, insns, compare, register)?));
    let loads = [load(operands[0])?, load(operands[1])?];
    let (stored, _) = *loads.iter().find(|&&(_, load)| is_load(insns[load]) && frame_slot(insns[load]).is_some())?;
    let (register, canary) = *loads.iter().find(|&&(_, load)| load_offset(insns[load]).is_some())?;
    // Nothing else may read the canary, the difference or what the slot held.
    let difference = low(insns[compare]);
    if difference != 31 && !(operands.contains(&difference) && is_unread(insns, compare + 1, difference, ends)) || !only_reader(insns, canary, compare, register, ends) {
        return None;
    }
    // Nor the flags but the branch, or what the slot held in a register that arguments are passed in.
    let reads_flags = insns[compare + 1..at].iter().any(|&insn| uses(insn).0 & FLAGS != 0) || !is_unread(insns, at + 1, FLAGS.trailing_zeros(), &|insn| ends(insn) || returns(insn));
    if reads_flags || stored < 8 && !is_unread(insns, compare + 1, stored, ends) {
        return None;
    }
    let source = canary_source(flow, insns, canary)?;
    let mut found = canary_place(flow, insns, canary, ends);
    found.extend([(insns[canary].addr, leaves(register)), (insns[compare].addr, Fold::StackCanaryCheck(stored)), (branch.addr, Fold::Reads(passes))]);
    Some((source, found))
}

/// Where the canary that the instruction at `load` loads is.
fn canary_source(flow: &Flow, insns: &[Insn], load: usize) -> Option<Value> {
    let offset = load_offset(insns[load])? * 8;
    value(flow, insns, load, base(insns[load]), 0).map(|value| Value { offset: value.offset + u64::from(offset), ..value })
}
