//! What arm64 code does with argument registers: which ones a function reads before it writes
//! them, which it hands on untouched to the functions it calls, and which a caller sets for a
//! call. A compiler that drops an argument of a function leaves no other mark of it.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::arch::{Arch, Flow};
use crate::arm64::{Arm64, Insn, State};
use crate::image::Image;
use crate::report::Analysis;

/// Argument registers, `x0` in bit 0 to `x7` in bit 7.
pub type Registers = u8;

/// What a function does with what its argument registers hold when it is entered.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Arguments {
    /// The registers whose value the function's own code reads.
    pub read: Registers,
    /// Those of them it reads all 64 bits of. The upper half of a 32-bit argument is anything.
    pub wide: Registers,
    /// Those of them it loads from or stores to.
    pub address: Registers,
    /// Whether it returns with what it came with in `x0`, so that a function that returns a value
    /// returns its first argument.
    pub returned: bool,
    /// Its calls and jumps to other functions while registers still hold what they came with.
    pub handed_on: Vec<HandedOn>,
}

/// A call or jump to another function with registers that still hold what they came with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedOn {
    /// Where the call is.
    pub site: u64,
    pub callee: u64,
    pub registers: Registers,
}

/// The instruction at `addr`.
fn instruction(image: &Image, addr: u64) -> Option<Insn> {
    let word = image.bytes_from(addr)?.first_chunk::<4>()?;
    Some(Insn { word: u32::from_le_bytes(*word), addr })
}

/// The [`Arguments`] of the function at `entry` whose code is `body`, followed along every path.
pub fn arguments(image: &Image, analysis: &Analysis, entry: u64, body: &[(u64, u64)]) -> Arguments {
    let mut found = Arguments::default();
    // For each instruction, the registers that hold what they came with on some path to it.
    let mut held_at: FxHashMap<u64, Registers> = FxHashMap::default();
    let mut paths = vec![(entry, Registers::MAX)];
    let inside = |addr: u64| body.iter().any(|&(start, end)| (start..end).contains(&addr));
    while let Some((mut addr, mut held)) = paths.pop() {
        while held != 0 {
            let before = held_at.entry(addr).or_default();
            if *before | held == *before {
                break;
            }
            *before |= held;
            let Some(insn) = instruction(image, addr) else { break };
            let used = insn.registers();
            found.read |= used.read as Registers & held;
            found.wide |= used.wide as Registers & held;
            found.address |= used.address as Registers & held;
            let mut leave = |target: u64, paths: &mut Vec<(u64, Registers)>| if inside(target) { paths.push((target, held)) } else { found.handed_on.push(HandedOn { site: addr, callee: target, registers: held }) };
            match Arm64::flow(&insn, &State::default(), image) {
                // A call may change every argument register.
                Some(Flow::Call(target)) => {
                    found.handed_on.push(HandedOn { site: addr, callee: target, registers: held });
                    break;
                }
                Some(Flow::Branch(target)) => leave(target, &mut paths),
                Some(Flow::Jump(target)) => {
                    leave(target, &mut paths);
                    break;
                }
                Some(Flow::JumpIndirect(_)) => {
                    if let Ok(table) = analysis.jump_tables.binary_search_by_key(&addr, |table| table.jump) {
                        paths.extend(analysis.jump_tables[table].targets.iter().map(|&target| (target, held)));
                    }
                    break;
                }
                Some(Flow::Return) => {
                    found.returned |= held & 1 == 1;
                    break;
                }
                Some(Flow::CallIndirect(_) | Flow::Halt) => break,
                None => {}
            }
            held &= !(used.written as Registers);
            addr += 4;
            if !inside(addr) {
                break;
            }
        }
    }
    found
}

/// A load or store at an offset from what a function is passed in a register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    /// The register's number, 0 to 7.
    pub argument: u8,
    pub offset: i64,
    pub size: u64,
}

/// The loads and stores of the function at `entry` whose code is `body` through its arguments and
/// the registers it copies them to. Some are missed: each instruction is seen on one path to it, and
/// [`Insn::offsets`] leaves out some forms.
pub fn accesses(image: &Image, analysis: &Analysis, entry: u64, body: &[(u64, u64)]) -> Vec<Access> {
    /// The registers a call leaves as they were, `x19` to `x29`.
    const KEPT: std::ops::Range<usize> = 19..30;
    let mut found = Vec::new();
    let mut seen = FxHashSet::default();
    // The argument each register holds.
    let mut start = [None; 32];
    (0..8).for_each(|argument| start[usize::from(argument)] = Some(argument));
    let mut paths = vec![(entry, start)];
    let inside = |addr: u64| body.iter().any(|&(start, end)| (start..end).contains(&addr));
    while let Some((mut addr, mut held)) = paths.pop() {
        while inside(addr) && held.iter().any(Option::is_some) && seen.insert(addr) {
            let Some(insn) = instruction(image, addr) else { break };
            let used = insn.registers();
            if used.address != 0
                && let Some(argument) = held[used.address.trailing_zeros() as usize]
            {
                found.extend(insn.offsets().map(|(offset, size)| Access { argument, offset, size }));
            }
            match Arm64::flow(&insn, &State::default(), image) {
                Some(Flow::Call(_) | Flow::CallIndirect(_)) if analysis.noreturn_calls.binary_search(&addr).is_ok() => break,
                Some(Flow::Call(_) | Flow::CallIndirect(_)) => (0..32).filter(|register| !KEPT.contains(register)).for_each(|register| held[register] = None),
                Some(Flow::Branch(target)) => paths.push((target, held)),
                Some(Flow::Jump(target)) => {
                    paths.push((target, held));
                    break;
                }
                Some(Flow::JumpIndirect(_)) => {
                    if let Ok(table) = analysis.jump_tables.binary_search_by_key(&addr, |table| table.jump) {
                        paths.extend(analysis.jump_tables[table].targets.iter().map(|&target| (target, held)));
                    }
                    break;
                }
                Some(Flow::Return | Flow::Halt) => break,
                None => {}
            }
            let copied = insn.register_move().filter(|_| insn.word >> 31 == 1).and_then(|from| held[from]);
            (0..31).filter(|register| used.written >> register & 1 == 1).for_each(|register| held[register] = copied);
            addr += 4;
        }
    }
    found
}

/// The argument registers that the code leading straight to the call at `site` writes after any
/// call before it.
pub fn set_before(image: &Image, site: u64) -> Registers {
    /// The most instructions looked at.
    const REACH: u64 = 40;
    let mut set = 0;
    for back in 1..=REACH {
        let Some(insn) = site.checked_sub(4 * back).and_then(|addr| instruction(image, addr)) else { break };
        match Arm64::flow(&insn, &State::default(), image) {
            None => set |= insn.registers().written as Registers,
            Some(Flow::Branch(_)) => {}
            Some(_) => break,
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Format, Machine, Section};

    const BASE: u64 = 0x1000;

    fn image(words: &[u32]) -> Image {
        let data = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        Image::bare("a".into(), Format::Raw, Machine::Aarch64, BASE, vec![Section { name: ".text".into(), addr: BASE, data, file_offset: None, executable: true, writable: false }])
    }

    #[test]
    fn an_argument_counts_as_read_only_while_its_register_holds_it() {
        let image = image(&[
            0xb400_0060, // cbz x0, +12
            0x2a01_03e8, // mov w8, w1
            0xaa1f_03e2, // mov x2, xzr
            0xf900_0062, // str x2, [x3]
            0xd53b_00e4, // mrs x4, dczid_el0
            0x9400_0010, // bl +64
            0xaa05_03e0, // mov x0, x5
            0xd65f_03c0, // ret
        ]);
        let analysis = crate::analyze(&image);
        let found = arguments(&image, &analysis, BASE, &[(BASE, BASE + 32)]);
        // x2 is read on the path of the `cbz` taken alone, x4 is written by the `mrs`, and x5 is
        // read only after a call.
        assert_eq!((found.read, found.wide), (0b1111, 0b1101));
        assert_eq!(found.handed_on.iter().fold(0, |held, call| held | call.registers), 0b1110_1111);
        assert!(found.handed_on.iter().all(|call| (call.site, call.callee) == (BASE + 20, BASE + 20 + 64)));
    }

    #[test]
    fn an_access_through_a_copy_of_an_argument_is_one_through_the_argument() {
        let image = image(&[
            0xaa01_03f3, // mov x19, x1
            0xa940_8c02, // ldp x2, x3, [x0, #8]
            0xb900_0440, // str w0, [x2, #4]
            0x9400_0010, // bl +64
            0x3940_0660, // ldrb w0, [x19, #1]
            0xf940_0022, // ldr x2, [x1]
            0xd65f_03c0, // ret
        ]);
        let access = |argument, offset, size| Access { argument, offset, size };
        // `x2` holds something else by the time it is an address, and `x1` may after the call.
        assert_eq!(accesses(&image, &crate::analyze(&image), BASE, &[(BASE, BASE + 28)]), [access(0, 8, 8), access(0, 16, 8), access(1, 1, 1)]);
    }

    #[test]
    fn what_follows_a_call_that_never_returns_is_no_access_of_the_function() {
        let image = image(&[
            0xaa00_03f3, // mov x19, x0
            0x9400_0002, // bl +8
            0xf940_0660, // ldr x0, [x19, #8]
            0x1400_0000, // b +0
        ]);
        assert_eq!(accesses(&image, &crate::analyze(&image), BASE, &[(BASE, BASE + 12)]), []);
    }

    #[test]
    fn what_a_hypervisor_call_returns_is_no_argument() {
        // hvc #0; str x2, [x4]; ret
        let image = image(&[0xd400_0002, 0xf900_0082, 0xd65f_03c0]);
        assert_eq!(arguments(&image, &crate::analyze(&image), BASE, &[(BASE, BASE + 12)]).read, 0b1_0000);
    }

    #[test]
    fn a_call_is_passed_what_is_written_after_the_call_before_it() {
        let image = image(&[
            0xaa1f_03e3, // mov x3, xzr
            0x9400_0010, // bl
            0xa940_0660, // ldp x0, x1, [x19]
            0x5280_0022, // mov w2, #1
            0x9400_0010, // bl
        ]);
        assert_eq!(set_before(&image, BASE + 16), 0b111);
    }
}
