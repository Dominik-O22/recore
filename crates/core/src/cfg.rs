//! The control-flow graph of one function: its basic blocks and where each can go next.

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;

use crate::arch::{Arch, FieldUse, Flow};
use crate::image::{Image, Machine};
use crate::report::{Analysis, CallTarget};
use crate::x86::X86;

/// A run of instructions entered only at its first and left only at its last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub start: u64,
    /// Address just past the last instruction.
    pub end: u64,
    /// Starts of the blocks of this function that control can pass to, sorted.
    pub successors: Vec<u64>,
    /// How control leaves the function from here, if it does.
    pub exit: Option<Exit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Return,
    /// A jump to another function or to an import.
    TailCall,
    /// A call that never returns, or a trap.
    NoReturn,
    /// A jump through a pointer whose targets are not known.
    Unresolved,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cfg {
    /// Sorted by start.
    pub blocks: Vec<Block>,
    /// Calls through a register or a pointer whose target the analysis does not know.
    pub unresolved_calls: Vec<u64>,
    /// Start of every instruction, sorted.
    pub instructions: Vec<u64>,
}

/// The instructions in `body`, as `[start, end)` ranges, that reach memory at `offset` from a
/// register: the uses of a structure's field at that offset, whatever the structure. The larger
/// the offset, the fewer structures have a field there.
pub fn field_uses(image: &Image, body: &[(u64, u64)], offset: u64) -> Vec<(u64, FieldUse)> {
    fn with<A: Arch>(image: &Image, body: &[(u64, u64)], offset: u64) -> Vec<(u64, FieldUse)> {
        let mut found = Vec::new();
        for &(start, end) in body {
            let Some(bytes) = image.bytes_from(start) else { continue };
            let bytes = &bytes[..bytes.len().min((end - start) as usize)];
            found.extend(A::decode(image, bytes, start).filter_map(|decoded| Some((decoded.addr, A::field_use(&decoded.insn?).filter(|used| used.0 == offset)?.1))));
        }
        found
    }
    match image.machine {
        Machine::X86_64 => with::<X86<64, false>>(image, body, offset),
        Machine::X86 => with::<X86<32, false>>(image, body, offset),
        Machine::Aarch64 => with::<crate::arm64::Arm64>(image, body, offset),
        Machine::I8051 => with::<crate::i8051::I8051>(image, body, offset),
        Machine::Thumb => with::<crate::thumb::Thumb>(image, body, offset),
        Machine::Arm => with::<crate::arm::Arm>(image, body, offset),
    }
}

/// The instructions in `body`, as `[start, end)` ranges, that load data covering `addr` from a
/// literal pool, each with the `[start, end)` it loads.
pub fn literal_loads(image: &Image, body: &[(u64, u64)], addr: u64) -> Vec<(u64, (u64, u64))> {
    fn with<A: Arch>(image: &Image, body: &[(u64, u64)], addr: u64) -> Vec<(u64, (u64, u64))> {
        let mut found = Vec::new();
        for &(start, end) in body {
            let Some(bytes) = image.bytes_from(start) else { continue };
            let bytes = &bytes[..bytes.len().min((end - start) as usize)];
            let mut state = A::State::default();
            for decoded in A::decode(image, bytes, start) {
                let Some(insn) = decoded.insn else { continue };
                found.extend(A::literal(&insn, &state).filter(|&(from, to)| (from..to).contains(&addr)).map(|literal| (decoded.addr, literal)));
                match A::flow(&insn, &state, image) {
                    Some(Flow::Jump(_) | Flow::JumpIndirect(_) | Flow::Return | Flow::Halt) => state = A::State::default(),
                    _ => A::step(&mut state, &insn),
                }
            }
        }
        found
    }
    match image.machine {
        Machine::Thumb => with::<crate::thumb::Thumb>(image, body, addr),
        Machine::Arm => with::<crate::arm::Arm>(image, body, addr),
        Machine::X86 | Machine::X86_64 | Machine::Aarch64 | Machine::I8051 => Vec::new(),
    }
}

/// For each of `calls`, sorted addresses of call instructions in `body`: the first argument,
/// by position, whose register was given a fixed address that `is_text` accepts, by an
/// instruction that leads straight to the call. That is how a format string reaches a call, and
/// its position says how many parameters stand before it. Returned as `(call, position,
/// address)`.
pub fn text_arguments(image: &Image, body: &[(u64, u64)], calls: &[u64], is_text: &dyn Fn(u64) -> bool) -> Vec<(u64, usize, u64)> {
    fn with<A: Arch>(image: &Image, body: &[(u64, u64)], calls: &[u64], is_text: &dyn Fn(u64) -> bool) -> Vec<(u64, usize, u64)> {
        let state = A::State::default();
        // Decoded on past the end of the range and stopped there, so that an instruction sees
        // the literal it loads from after the code.
        let decoded = |&(start, end): &(u64, u64)| {
            let bytes = image.bytes_from(start).unwrap_or(&[]);
            A::decode(image, bytes, start).take_while(move |decoded| decoded.addr < end).filter_map(|decoded| Some((decoded.addr, decoded.insn?)))
        };
        // Where a jump lands, what the registers hold depends on where it came from.
        let landings: BTreeSet<u64> = body.iter().flat_map(decoded).filter_map(|(_, insn)| match A::flow(&insn, &state, image)? {
            Flow::Jump(target) | Flow::Branch(target) => Some(target),
            _ => None,
        }).collect();
        let mut found = Vec::new();
        for range in body {
            let (mut held, mut registers) = ([None; 8], A::State::default());
            for (addr, insn) in decoded(range) {
                if landings.contains(&addr) {
                    (held, registers) = ([None; 8], A::State::default());
                }
                if calls.binary_search(&addr).is_ok() {
                    found.extend(held.iter().enumerate().find_map(|(position, held)| Some((addr, position, held.filter(|&text| is_text(text))?))));
                }
                match (A::flow(&insn, &state, image), A::argument_write(&insn, &registers)) {
                    (Some(_), _) => (held, registers) = ([None; 8], A::State::default()),
                    (None, Some((position, address))) => held[position] = address,
                    (None, None) => {}
                }
                A::step(&mut registers, &insn);
            }
        }
        found
    }
    match (image.machine, image.format == crate::image::Format::Pe) {
        (Machine::X86_64, true) => with::<X86<64, true>>(image, body, calls, is_text),
        (Machine::X86_64, false) => with::<X86<64, false>>(image, body, calls, is_text),
        (Machine::Thumb, _) => with::<crate::thumb::Thumb>(image, body, calls, is_text),
        (Machine::X86 | Machine::Aarch64 | Machine::I8051 | Machine::Arm, _) => Vec::new(),
    }
}

/// Where the direct jumps and branches in `body`, as `[start, end)` ranges, lead outside it, sorted.
pub fn jumps_out(image: &Image, body: &[(u64, u64)]) -> Vec<u64> {
    fn with<A: Arch>(image: &Image, body: &[(u64, u64)]) -> Vec<u64> {
        let state = A::State::default();
        let mut found: Vec<u64> = body
            .iter()
            .flat_map(|&(start, end)| A::decode(image, image.bytes_from(start).unwrap_or(&[]), start).take_while(move |decoded| decoded.addr < end))
            .filter_map(|decoded| match A::flow(&decoded.insn?, &state, image)? {
                Flow::Jump(target) | Flow::Branch(target) => Some(target),
                _ => None,
            })
            .filter(|target| !body.iter().any(|(start, end)| (start..end).contains(&target)))
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }
    match image.machine {
        Machine::X86_64 => with::<X86<64, false>>(image, body),
        Machine::X86 => with::<X86<32, false>>(image, body),
        Machine::Aarch64 => with::<crate::arm64::Arm64>(image, body),
        Machine::I8051 => with::<crate::i8051::I8051>(image, body),
        Machine::Thumb => with::<crate::thumb::Thumb>(image, body),
        Machine::Arm => with::<crate::arm::Arm>(image, body),
    }
}

/// Whether the function in `[start, end)` begins as one that takes a variable number of
/// arguments does, by saving the registers they arrive in.
pub fn takes_variable_arguments(image: &Image, start: u64, end: u64) -> bool {
    /// Instructions looked at: the saving is done before anything else. arm64 code shows it by the
    /// address it takes, which can come a little later.
    const OPENING: usize = 40;
    const OPENING_ARM64: usize = 64;
    fn with<A: Arch>(image: &Image, start: u64, end: u64, opening: usize) -> bool {
        let Some(bytes) = image.bytes_from(start) else { return false };
        let bytes = &bytes[..bytes.len().min((end - start) as usize)];
        let insns: Vec<A::Insn> = A::decode(image, bytes, start).take(opening).map_while(|decoded| decoded.insn).collect();
        A::takes_variable_arguments(&insns)
    }
    match image.machine {
        Machine::X86_64 => with::<X86<64, false>>(image, start, end, OPENING),
        Machine::X86 | Machine::I8051 => false,
        Machine::Thumb => with::<crate::thumb::Thumb>(image, start, end, OPENING),
        Machine::Aarch64 => with::<crate::arm64::Arm64>(image, start, end, OPENING_ARM64),
        Machine::Arm => with::<crate::arm::Arm>(image, start, end, OPENING),
    }
}

/// The bytes of arguments each 32-bit x86 function pops off the stack as it returns, as
/// `(entry, bytes)` sorted by entry: the `n` of `RET n`, where every return reachable from the
/// entry, in the function or its fragments, has the same nonzero `n`. A callee-cleanup
/// convention (stdcall, thiscall, fastcall) returns so, and pops every argument the caller
/// pushed, whether the function reads it or not.
pub fn stack_purges(image: &Image, analysis: &Analysis) -> Vec<(u64, u16)> {
    if image.machine != Machine::X86 {
        return Vec::new();
    }
    let mut bodies: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for function in &analysis.functions {
        bodies.entry(function.fragment_of.unwrap_or(function.addr)).or_default().extend(&function.ranges);
    }
    let bodies: Vec<(u64, Vec<(u64, u64)>)> = bodies.into_iter().collect();
    bodies
        .into_par_iter()
        .filter_map(|(entry, mut body)| {
            body.sort_unstable();
            Some((entry, stack_purge(image, analysis, &body, entry)?))
        })
        .collect()
}

/// What [`stack_purges`] says of the function at `entry` whose sorted body is `body`.
fn stack_purge(image: &Image, analysis: &Analysis, body: &[(u64, u64)], entry: u64) -> Option<u16> {
    let cfg = cfg(image, analysis, body);
    let mut purge = None;
    let mut seen = BTreeSet::new();
    let mut pending = vec![entry];
    while let Some(start) = pending.pop() {
        let Ok(index) = cfg.blocks.binary_search_by_key(&start, |block| block.start) else { continue };
        if !seen.insert(start) {
            continue;
        }
        let block = &cfg.blocks[index];
        pending.extend(&block.successors);
        if block.exit != Some(Exit::Return) {
            continue;
        }
        let last = cfg.instructions[..cfg.instructions.partition_point(|&addr| addr < block.end)].last()?;
        let popped = match image.bytes_from(*last)? {
            [0xc2, low, high, ..] => u16::from_le_bytes([*low, *high]),
            [0xc3, ..] | [0xf3, 0xc3, ..] => 0,
            // A far return, or an interrupt's.
            _ => return None,
        };
        if purge.replace(popped).is_some_and(|other| other != popped) {
            return None;
        }
    }
    purge.filter(|&popped| popped > 0)
}

/// The control-flow graph of the function whose body is `body`, as `[start, end)` ranges.
pub fn cfg(image: &Image, analysis: &Analysis, body: &[(u64, u64)]) -> Cfg {
    match image.machine {
        Machine::X86_64 => cfg_with::<X86<64, false>>(image, analysis, body),
        Machine::X86 => cfg_with::<X86<32, false>>(image, analysis, body),
        Machine::Aarch64 => cfg_with::<crate::arm64::Arm64>(image, analysis, body),
        Machine::I8051 => cfg_with::<crate::i8051::I8051>(image, analysis, body),
        Machine::Thumb => cfg_with::<crate::thumb::Thumb>(image, analysis, body),
        Machine::Arm => cfg_with::<crate::arm::Arm>(image, analysis, body),
    }
}

fn cfg_with<A: Arch>(image: &Image, analysis: &Analysis, body: &[(u64, u64)]) -> Cfg {
    let inside = |addr: u64| body.iter().any(|&(start, end)| addr >= start && addr < end);
    let state = A::State::default();
    // Each instruction with what it does to control flow and where the next one starts.
    let mut instructions: Vec<(u64, u64, Option<Flow>)> = Vec::new();
    for &(start, end) in body {
        let Some(bytes) = image.bytes_from(start) else { continue };
        let bytes = &bytes[..bytes.len().min((end - start) as usize)];
        instructions.extend(A::decode(image, bytes, start).map(|decoded| (decoded.addr, decoded.next_addr(), decoded.insn.and_then(|insn| match A::flow(&insn, &state, image) {
            Some(Flow::Jump(target)) => Some(image.patched_jump(decoded.addr, target).map_or(Flow::Jump(target), Flow::Branch)),
            None if A::is_padding(&insn) => image.jump_label(decoded.addr).map(Flow::Branch),
            flow => flow,
        }))));
    }
    let table = |jump: u64| analysis.jump_tables.iter().find(|table| table.jump == jump).map(|table| &table.targets);
    let call = |at: u64| analysis.calls.binary_search_by_key(&at, |call| call.at).ok().map(|index| &analysis.calls[index]);
    let noreturn = |at: u64| call(at).is_some_and(|call| call.noreturn) || analysis.noreturn_calls.contains(&at);

    // Where each instruction can pass control inside the function, and how it leaves otherwise.
    let leaves = |&(addr, next, flow): &(u64, u64, Option<Flow>)| -> (Vec<u64>, Option<Exit>, bool) {
        let tail = call(addr).is_some_and(|call| call.tail);
        match flow {
            Some(Flow::Jump(target)) if inside(target) && !tail => (vec![target], None, true),
            Some(Flow::Jump(_)) => (Vec::new(), Some(Exit::TailCall), true),
            Some(Flow::Branch(target)) if inside(target) && !tail => (vec![target, next], None, true),
            // A conditional tail call: taken, it leaves; otherwise execution carries on.
            Some(Flow::Branch(_)) => (vec![next], Some(Exit::TailCall), true),
            Some(Flow::JumpIndirect(_)) => match (table(addr), tail) {
                (Some(targets), _) => (targets.iter().copied().filter(|&target| inside(target)).collect(), None, true),
                (None, true) => (Vec::new(), Some(Exit::TailCall), true),
                (None, false) => (Vec::new(), Some(Exit::Unresolved), true),
            },
            Some(Flow::Return) => (Vec::new(), Some(Exit::Return), true),
            Some(Flow::Halt) => (Vec::new(), Some(Exit::NoReturn), true),
            Some(Flow::Call(_) | Flow::CallIndirect(_)) if noreturn(addr) => (Vec::new(), Some(Exit::NoReturn), true),
            Some(Flow::Call(_) | Flow::CallIndirect(_)) | None => (vec![next], None, false),
        }
    };

    let mut leaders: BTreeSet<u64> = body.iter().map(|&(start, _)| start).collect();
    for instruction in &instructions {
        let (targets, _, ends_block) = leaves(instruction);
        if ends_block {
            leaders.extend(targets);
            leaders.insert(instruction.1);
        }
    }

    let mut cfg = Cfg { instructions: instructions.iter().map(|instruction| instruction.0).collect(), ..Cfg::default() };
    let mut current: Option<Block> = None;
    for (index, instruction) in instructions.iter().enumerate() {
        let &(addr, next, flow) = instruction;
        if matches!(flow, Some(Flow::CallIndirect(_))) && !matches!(call(addr).map(|call| call.target), Some(CallTarget::Function(_) | CallTarget::Import(_))) {
            cfg.unresolved_calls.push(addr);
        }
        let block = current.get_or_insert(Block { start: addr, end: next, successors: Vec::new(), exit: None });
        block.end = next;
        let (mut targets, exit, ends_block) = leaves(instruction);
        // The next instruction starts a block of its own, or lies past a gap in the body.
        let last = ends_block || leaders.contains(&next) || instructions.get(index + 1).is_none_or(|following| following.0 != next);
        if last {
            targets.retain(|&target| inside(target));
            targets.sort_unstable();
            targets.dedup();
            block.successors = targets;
            block.exit = exit;
            cfg.blocks.extend(current.take());
        }
    }
    cfg.blocks.sort_by_key(|block| block.start);
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Format, Section};

    fn image(code: &[u8]) -> Image {
        let section = Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
        Image::bare("test".into(), Format::Elf, Machine::X86_64, 0x1000, vec![section])
    }

    #[test]
    fn splits_a_function_at_its_branch_and_join() {
        // 0x1000: test edi, edi; 0x1002: je 0x1009; 0x1004: mov eax, 1; 0x1009: ret
        let code = [0x85, 0xff, 0x74, 0x05, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        let analysis = Analysis { name: "test".into(), functions: Vec::new(), noreturn_calls: Vec::new(), instructions: 0, jump_tables: Vec::new(), calls: Vec::new(), imports: Vec::new(), data_refs: Vec::new(), strings: Vec::new(), classes: Vec::new(), sends: Vec::new(), types: Vec::new() };
        let cfg = cfg(&image(&code), &analysis, &[(0x1000, 0x100a)]);
        let block = |start, end, successors: &[u64], exit| Block { start, end, successors: successors.to_vec(), exit };
        assert_eq!(cfg.blocks, [block(0x1000, 0x1004, &[0x1004, 0x1009], None), block(0x1004, 0x1009, &[0x1009], None), block(0x1009, 0x100a, &[], Some(Exit::Return))]);
        assert_eq!(cfg.instructions, [0x1000, 0x1002, 0x1004, 0x1009]);
    }
}
