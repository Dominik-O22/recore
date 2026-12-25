//! The tables a Linux kernel or module keeps of the code it patches at boot or while it runs,
//! and what each says about that code. Each is a section the kernel's build names, which a
//! stripped file keeps, and [`crate::relocatable::link`] keeps a module's.
//! - `__jump_table` lists each jump label: an instruction the kernel turns from a `nop` into a
//!   jump or back, and where it then jumps. Built for arm64 before 5.10, an entry holds absolute
//!   pointers, which relocations make pointers into code, each inside a function.
//! - `.altinstructions` lists each alternative: instructions the kernel overwrites with others
//!   on a CPU that has some feature. Among the first are `nop`s that leave room for longer ones,
//!   and jumps that a `nop` takes the place of. arm64 since 5.10 assembles the others into the code
//!   section, after the function, where they never run.
//! - `__bug_table` lists the trap of each `BUG()` and `WARN()`, which the source wrote and not the
//!   compiler.
//!
//! Built with Clang's kCFI, a kernel or module also puts the hash of a function's type in the
//! word before each function whose address it takes, where a call through a pointer checks it.
//! A module's `$d` mapping symbols mark each as data. Where nothing marks them, as in a stripped
//! `vmlinux` or a raw `Image`, [`kcfi_hashes`] finds them.

use std::collections::{HashMap, HashSet};

use rustc_hash::FxHashSet;

use crate::analysis::merge;
use crate::arch::{Arch, Flow};
use crate::arm64::{Arm64, Insn, State};
use crate::image::{Bug, Image, Machine, Section};

/// `struct jump_entry` with absolute pointers: the label's instruction, where it jumps, its key.
const JUMP_ENTRY: u64 = 24;

/// `struct jump_entry` with relative pointers, 32 bits each for the first two.
const RELATIVE_JUMP_ENTRY: usize = 16;

/// arm64's `struct alt_instr`: the offsets of the original and of the replacement from their
/// fields, the CPU feature, then the length of each in bytes.
const ALT_INSTR: usize = 12;

/// The sizes of `struct bug_entry` with relative pointers, as arm64 and x86-64 build it. Each
/// opens with the offset of the trap from the entry, and has flags of 16 bits at the offset given
/// here; built with `CONFIG_DEBUG_BUGVERBOSE`, the file name's offset and the line come between.
const BUG_ENTRIES: [(usize, usize); 2] = [(12, 10), (8, 4)];
/// `BUGFLAG_WARNING`, the flag of a `WARN()`, after whose trap the kernel goes on.
const WARNING: u8 = 1;

/// Reads the tables an ELF or raw `image` has into what the analysis reads: drops the pointers
/// `__jump_table` relocates from `relative_targets`, and sets `jump_labels`, `patched_code`,
/// `replacement_code` and `bug_traps`. A table whose layout the reader cannot establish is left unread. It says
/// whether an arm64 image is a kernel's, `kernel_image`, and where no mapping symbol marks data
/// among such a kernel's code, the kCFI hashes become `marked_data`.
pub(crate) fn read(image: &mut Image) {
    if !matches!(image.machine, Machine::Aarch64 | Machine::X86_64) {
        return;
    }
    if let Some((labels, slots)) = jump_labels(image) {
        image.jump_labels = labels;
        image.relative_targets.retain(|(slot, _)| !slots.contains(slot));
    }
    if image.machine == Machine::Aarch64 {
        (image.patched_code, image.replacement_code) = alternatives(image);
        image.kernel_image = is_kernel(image);
        if image.kernel_image && image.marked_data.is_empty() {
            image.marked_data = kcfi_hashes(image);
        }
    }
    image.bug_traps = bug_traps(image);
}

fn section<'a>(image: &'a Image, name: &str) -> Option<&'a Section> {
    image.sections.iter().find(|s| s.name == name)
}

/// Each jump label's instruction and where it jumps.
type JumpLabels = Vec<(u64, u64)>;

/// Each jump label `__jump_table` lists, as its instruction and where that jumps, sorted, and the
/// slots of the table that hold either as an absolute pointer. A layout holds when the table is
/// whole entries and both of those are in code in each.
fn jump_labels(image: &Image) -> Option<(JumpLabels, HashSet<u64>)> {
    let table = section(image, "__jump_table").filter(|s| !s.data.is_empty())?;
    let sorted = |mut labels: JumpLabels| {
        labels.sort_unstable();
        labels
    };
    let into_code = |&(label, target): &(u64, u64)| image.is_code(label) && image.is_code(target);
    let absolute = || {
        // Whole entries first: an entry's two slots then lie inside the table, whatever its address.
        let entries = (table.data.len() as u64).is_multiple_of(JUMP_ENTRY).then(|| (table.addr..table.end()).step_by(JUMP_ENTRY as usize))?;
        let pointers: HashMap<u64, u64> = image.relative_targets.iter().copied().filter(|&(slot, _)| table.contains(slot)).collect();
        let labels: JumpLabels = entries.clone().map(|entry| Some((*pointers.get(&entry)?, *pointers.get(&(entry + 8))?)).filter(into_code)).collect::<Option<_>>()?;
        Some((sorted(labels), entries.flat_map(|entry| [entry, entry + 8]).collect()))
    };
    let relative = || {
        let (entries, []) = table.data.as_chunks::<RELATIVE_JUMP_ENTRY>() else { return None };
        let labels = (table.addr..).step_by(RELATIVE_JUMP_ENTRY).zip(entries);
        let labels: JumpLabels = labels.map(|(at, entry)| Some((pointer(at, &entry[..4]), pointer(at + 4, &entry[4..8]))).filter(into_code)).collect::<Option<_>>()?;
        Some((sorted(labels), HashSet::new()))
    };
    absolute().or_else(relative)
}

/// Where the offset the tables store at `place`, 32 bits from that place, points.
fn pointer(place: u64, offset: &[u8]) -> u64 {
    place.wrapping_add_signed(i64::from(i32::from_le_bytes(offset[..4].try_into().unwrap())))
}

/// Stretches of code, `[start, end)`.
type Ranges = Vec<(u64, u64)>;

/// `[start, end)` of each original arm64's `.altinstructions` lists, and of each replacement it
/// places in code, both sorted. The layout holds when every original is a word of code and every
/// replacement as long as its original, as the build makes it, or empty, where a function of the
/// kernel writes the code. A replacement elsewhere, as before 5.10 in a section of its own that is
/// not code, is left alone.
fn alternatives(image: &Image) -> (Ranges, Ranges) {
    let Some(table) = section(image, ".altinstructions").filter(|s| s.data.len().is_multiple_of(ALT_INSTR)) else { return Default::default() };
    let (mut originals, mut replacements) = (Vec::new(), Vec::new());
    for (index, entry) in table.data.as_chunks::<ALT_INSTR>().0.iter().enumerate() {
        let at = table.addr + (index * ALT_INSTR) as u64;
        let (original, replacement, length) = (pointer(at, &entry[..4]), pointer(at + 4, &entry[4..8]), u64::from(entry[11]));
        if !original.is_multiple_of(4) || !image.is_code(original) || !length.is_multiple_of(4) || (length > 0 && entry[10] != entry[11]) {
            return Default::default();
        }
        originals.push((original, original.saturating_add(u64::from(entry[10]))));
        if length > 0 && image.section_at(replacement).is_some_and(|s| s.executable && s.contains(replacement.saturating_add(length - 1))) {
            replacements.push((replacement, replacement + length));
        }
    }
    replacements.sort_unstable();
    // One alternative can lie inside another.
    (merge(originals), replacements)
}

/// The traps `__bug_table` lists and what wrote each, sorted. Of the layouts, the one where every
/// entry finds a trap is the table's.
fn bug_traps(image: &Image) -> Vec<(u64, Bug)> {
    let Some(table) = section(image, "__bug_table") else { return Vec::new() };
    let is_trap = |addr: u64| {
        let bytes = image.bytes_from(addr).unwrap_or_default();
        match image.machine {
            // `brk`
            Machine::Aarch64 => bytes.get(..4).is_some_and(|word| u32::from_le_bytes(word.try_into().unwrap()) & 0xFFE0_001F == 0xD420_0000),
            // `ud2`
            Machine::X86_64 => bytes.starts_with(&[0x0f, 0x0b]),
            _ => false,
        }
    };
    let read = |(size, flags): (usize, usize)| -> Option<Vec<(u64, Bug)>> {
        if !table.data.len().is_multiple_of(size) {
            return None;
        }
        let entries = table.data.chunks_exact(size).enumerate();
        entries
            .map(|(index, entry)| {
                let trap = pointer(table.addr + (index * size) as u64, entry);
                is_trap(trap).then_some((trap, if entry[flags] & WARNING != 0 { Bug::Warn } else { Bug::Bug }))
            })
            .collect()
    };
    let mut traps = BUG_ENTRIES.into_iter().find_map(read).unwrap_or_default();
    traps.sort_unstable();
    traps
}

/// What arm64's Linux image header holds at 0x38: `ARM\x64`.
const IMAGE_MAGIC: [u8; 4] = *b"ARMd";

/// Whether `data` is an arm64 Linux kernel's raw `Image`, as a boot partition holds it: the image
/// header and no ELF around it.
pub fn is_raw_image(data: &[u8]) -> bool {
    data.get(0x38..0x3c) == Some(&IMAGE_MAGIC[..]) && !data.starts_with(b"\x7fELF")
}

/// Whether `image` is an arm64 Linux kernel's, whose `.head.text`, and the raw `Image` made from
/// it, open with the image header. Only a kernel has kCFI hashes that nothing marks, so only it
/// pays to look for them, and only in it does a `nop` after a hash open a function.
fn is_kernel(image: &Image) -> bool {
    image.sections.iter().any(|section| section.data.get(0x38..0x3c) == Some(&IMAGE_MAGIC[..]))
}

/// kCFI's trap on arm64: `brk` with 0x8000 and up, the register that holds the hash the call
/// expects at bit 5 and the one that holds the target at bit 0.
const KCFI_TRAP: u32 = 0xD430_0000;
const KCFI_TRAP_MASK: u32 = 0xFFFF_801F;

/// `movk wN, #imm` and `movk wN, #imm, lsl #16`, without their operands.
const MOVK_LOW: u32 = 0x7280_0000;
const MOVK_HIGH: u32 = 0x72A0_0000;
const MOVK_MASK: u32 = 0xFFE0_001F;

/// The hashes kCFI's checks in arm64 code expect. Before a call through a pointer, Clang loads
/// the hash before the target, the one the call expects, compares them, and traps if they differ:
///
/// ```text
/// ldur wA, [xN, #-4]
/// movk wB, #low
/// movk wB, #high, lsl #16
/// cmp  wA, wB
/// b.eq 1f
/// brk  #(0x8000 | B << 5 | N)
/// ```
fn checked_hashes(image: &Image) -> FxHashSet<u32> {
    let mut hashes = FxHashSet::default();
    for section in image.sections.iter().filter(|s| s.executable && s.addr.is_multiple_of(4)) {
        let words = section.data.as_chunks::<4>().0;
        let word = |index: usize| words.get(index).map(|bytes| u32::from_le_bytes(*bytes));
        for at in memchr::memmem::find_iter(&section.data, &KCFI_TRAP.to_le_bytes()[2..]).filter(|at| at % 4 == 2) {
            let index = at / 4;
            let Some(trap) = word(index).filter(|trap| trap & KCFI_TRAP_MASK == KCFI_TRAP) else { continue };
            let register = trap >> 10 & 31;
            let (Some(low), Some(high)) = (index.checked_sub(4).and_then(word), index.checked_sub(3).and_then(word)) else { continue };
            if low & MOVK_MASK == MOVK_LOW | register && high & MOVK_MASK == MOVK_HIGH | register {
                hashes.insert(low >> 5 & 0xFFFF | (high >> 5 & 0xFFFF) << 16);
            }
        }
    }
    hashes
}

/// How far forward a function that tests an argument before `paciasp` jumps at most: in GKI
/// 6.12, as far as 108 of 115 such tests, and 48 of 1,223 hashes read as a conditional branch.
const ARGUMENT_TEST_REACH: u64 = 4096;

/// `[start, end)` of each kCFI hash in arm64 code, sorted, for code no mapping symbol marks. Empty
/// for code without kCFI's checks.
///
/// A word that holds a hash a check expects is one. A function that no call through a pointer
/// in the image reaches has a hash no check expects, as an exported function only modules call
/// does: there, a word that follows code that ends and comes before an entry marker such as
/// `paciasp` is one, unless it may be code. Code that ends is a jump, a return, a trap, a call
/// that may not return, or the replacement code of an alternative, which never runs where it
/// lies. A word before the marker may be the end of such code, or the first instruction of a
/// function that tests an argument before it saves its return address: a conditional branch a
/// short way forward, past the marker. A hash read as a branch goes anywhere.
fn kcfi_hashes(image: &Image) -> Vec<(u64, u64)> {
    let checked = checked_hashes(image);
    if checked.is_empty() {
        return Vec::new();
    }
    let state = State::default();
    let flow = |insn: &Insn| Arm64::flow(insn, &state, image);
    let may_be_code = |insn: &Insn| match flow(insn) {
        None => false,
        Some(Flow::Branch(target)) => target > insn.addr && target - insn.addr <= ARGUMENT_TEST_REACH,
        Some(_) => true,
    };
    let mut replacements = image.replacement_code.iter().peekable();
    let mut hashes = Vec::new();
    for section in image.sections.iter().filter(|s| s.executable && s.addr.is_multiple_of(4)) {
        let words = section.data.as_chunks::<4>().0;
        let insn = |index: usize, addr: u64| words.get(index).map(|bytes| Insn { word: u32::from_le_bytes(*bytes), addr });
        // Whether what came last, padding aside, ends code.
        let mut after_break = false;
        for index in 0..words.len() {
            let addr = section.addr.saturating_add(4 * index as u64);
            while replacements.next_if(|&&(_, end)| end <= addr).is_some() {}
            if replacements.peek().is_some_and(|&&(start, _)| start <= addr) {
                after_break = true;
                continue;
            }
            let Some(word) = insn(index, addr).filter(|word| !Arm64::is_padding(word)) else { continue };
            let before_entry = || insn(index + 1, addr.saturating_add(4)).is_some_and(|next| Arm64::is_entry_marker(&next));
            if checked.contains(&word.word) || after_break && !may_be_code(&word) && before_entry() {
                hashes.push((addr, addr.saturating_add(4)));
                after_break = false;
            } else {
                after_break = flow(&word).is_some_and(|flow| !matches!(flow, Flow::Branch(_)));
            }
        }
    }
    hashes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::Format;

    const TEXT: u64 = 0x1000;
    const TABLE: u64 = 0x2000;
    const DATA: u64 = 0x3000;
    const NOP: u32 = 0xd503_201f;
    const RET: u32 = 0xd65f_03c0;
    const MOV_X0_0: u32 = 0xd280_0000;
    const MOV_X0_1: u32 = 0xd280_0020;
    const BRK_0X800: u32 = 0xd421_0000;
    const BR_X16: u32 = 0xd61f_0200;
    const PACIASP: u32 = 0xd503_233f;
    const AUTIASP: u32 = 0xd503_23bf;

    fn bl(from: u64, to: u64) -> u32 {
        0x9400_0000 | (to.wrapping_sub(from) >> 2) as u32 & 0x03ff_ffff
    }

    /// An arm64 module of `code` from [`TEXT`], entered there, with `table` at [`TABLE`] in a
    /// section named `name`, and 8 bytes of data at [`DATA`], read as [`Image::parse`] reads one.
    fn module(code: &[u32], name: &str, table: Vec<u8>, relative_targets: Vec<(u64, u64)>) -> Image {
        let section = |name: &str, addr: u64, data: Vec<u8>, executable: bool| Section {
            name: name.into(),
            addr,
            data,
            file_offset: None,
            executable,
            writable: !executable,
        };
        let text = section(".text", TEXT, code.iter().flat_map(|word| word.to_le_bytes()).collect(), true);
        let sections = vec![text, section(name, TABLE, table, false), section(".data", DATA, vec![0; 8], false)];
        let mut image = Image { relative_targets, ..Image::bare("module".into(), Format::Elf, Machine::Aarch64, TEXT, sections) };
        read(&mut image);
        image
    }

    /// The entry at `at` of `.altinstructions` for `length` bytes at `original`.
    fn alternative(at: u64, original: u64, replacement: u64, length: u8) -> [u8; ALT_INSTR] {
        let mut entry = [0; ALT_INSTR];
        entry[..4].copy_from_slice(&(original.wrapping_sub(at) as i32).to_le_bytes());
        entry[4..8].copy_from_slice(&(replacement.wrapping_sub(at + 4) as i32).to_le_bytes());
        entry[10..].fill(length);
        entry
    }

    fn starts(image: &Image) -> Vec<u64> {
        crate::analyze(image).functions.iter().map(|f| f.addr).collect()
    }

    /// An absolute `jump_entry` points at a jump label's `nop` and at where it jumps, both inside
    /// one function, and at its key, which is data.
    #[test]
    fn a_jump_label_starts_no_function() {
        let code = [NOP, MOV_X0_0, RET, MOV_X0_1, RET];
        let entry = [TEXT, TEXT + 12, DATA];
        let table = entry.iter().flat_map(|pointer| pointer.to_le_bytes()).collect();
        let image = module(&code, "__jump_table", table, vec![(TABLE, TEXT), (TABLE + 8, TEXT + 12), (TABLE + 16, DATA)]);
        assert_eq!(starts(&image), vec![TEXT]);
        assert_eq!(image.relative_targets, vec![(TABLE + 16, DATA)]);
        // A section of that name whose entries are not of this layout keeps its pointers.
        let pointers = vec![(TABLE, TEXT), (TABLE + 8, DATA), (TABLE + 16, TEXT + 12)];
        assert_eq!(module(&code, "__jump_table", vec![0; 24], pointers.clone()).relative_targets, pointers);
        // So does one that is not whole entries, at the last address there is.
        let section = Section { name: "__jump_table".into(), addr: u64::MAX - 1, data: vec![0], file_offset: None, executable: false, writable: true };
        let mut image = Image::bare("module".into(), Format::Elf, Machine::Aarch64, 0, vec![section]);
        read(&mut image);
        assert!(image.relative_targets.is_empty());
    }

    /// One function with a label's `nop` after a call that returns, which returns only from a cold
    /// part past the other functions that only the label reaches, and one that opens with a label
    /// that jumps to a trap.
    #[test]
    fn code_goes_on_past_a_jump_label_and_where_it_jumps() {
        let [calls, jumps, returns, cold] = [12, 28, 44, 52].map(|offset| TEXT + offset);
        let b = |from: u64, to: u64| 0x1400_0000 | bl(from, to) & 0x03ff_ffff;
        let code = [
            &[bl(TEXT, calls), bl(TEXT + 4, jumps), RET][..],
            &[bl(calls, returns), NOP, MOV_X0_1, BRK_0X800],
            &[b(jumps, jumps + 12), MOV_X0_1, RET, BRK_0X800],
            &[MOV_X0_1, RET],
            &[MOV_X0_0, RET],
        ]
        .concat();
        let labels = [(calls + 4, cold), (jumps, jumps + 12)];
        // The entries of 5.10 and later: two offsets from their own fields, and the key.
        let entry = |(at, (label, target)): (u64, (u64, u64))| [(label.wrapping_sub(at) as i32).to_le_bytes(), (target.wrapping_sub(at + 4) as i32).to_le_bytes(), [0; 4], [0; 4]].concat();
        let table = (TABLE..).step_by(RELATIVE_JUMP_ENTRY).zip(labels).flat_map(entry).collect();
        let image = module(&code, "__jump_table", table, Vec::new());
        let analysis = crate::analyze(&image);
        let functions: Vec<(u64, bool)> = analysis.functions.iter().map(|f| (f.addr, f.noreturn)).collect();
        assert_eq!(functions, [TEXT, calls, jumps, returns].map(|addr| (addr, false)));
        assert_eq!(crate::cfg::cfg(&image, &analysis, &[(jumps, returns)]).blocks[0].successors, [jumps + 4, jumps + 12]);
        assert_eq!(crate::cfg::cfg(&image, &analysis, &[(calls, jumps), (cold, cold + 8)]).blocks[0].successors, [calls + 8, cold]);
        // Without the table the same words end the code before them.
        assert_eq!(starts(&module(&code, "__jump_table", Vec::new(), Vec::new())), [TEXT, calls, calls + 8, jumps, jumps + 12, returns]);
    }

    /// The replacement for the first function's two words sits after it, and the function after
    /// that is found only where the code before it ends.
    #[test]
    fn an_alternatives_replacement_is_not_code() {
        let (first, replacement, second) = (TEXT + 8, TEXT + 16, TEXT + 24);
        let code = [bl(TEXT, first), RET, MOV_X0_0, RET, MOV_X0_1, NOP, PACIASP, MOV_X0_1, AUTIASP, RET];
        let image = module(&code, ".altinstructions", alternative(TABLE, first, replacement, 8).to_vec(), Vec::new());
        assert_eq!(image.replacement_code, vec![(replacement, replacement + 8)]);
        assert_eq!(starts(&image), vec![TEXT, first, second]);
    }

    /// Three functions with a word an alternative overwrites: a `nop` after a call that returns, a
    /// jump to a trap, as `alternative_has_cap_unlikely` compiles to, and a `nop` after a jump
    /// nothing resolves. The code after each is its function's.
    #[test]
    fn code_goes_on_where_an_alternative_overwrites_it() {
        let [calls, jumps, skips, returns] = [16, 32, 48, 64].map(|offset| TEXT + offset);
        let b = |from: u64, to: u64| 0x1400_0000 | bl(from, to) & 0x03ff_ffff;
        let code = [
            &[bl(TEXT, calls), bl(TEXT + 4, jumps), bl(TEXT + 8, skips), RET][..],
            &[bl(calls, returns), NOP, MOV_X0_1, RET],
            &[b(jumps, jumps + 12), MOV_X0_1, RET, BRK_0X800],
            &[MOV_X0_0, BR_X16, NOP, RET],
            &[MOV_X0_1, RET],
        ]
        .concat();
        // The third lies inside the second, before the jump.
        let patched = [(calls + 4, 4), (jumps - 8, 12), (jumps - 4, 4), (skips + 8, 4)];
        let table: Vec<u8> = (TABLE..).step_by(ALT_INSTR).zip(patched).flat_map(|(at, (original, length))| alternative(at, original, DATA, length)).collect();
        let image = module(&code, ".altinstructions", table, Vec::new());
        let analysis = crate::analyze(&image);
        let functions: Vec<(u64, bool)> = analysis.functions.iter().map(|f| (f.addr, f.noreturn)).collect();
        assert_eq!(functions, [TEXT, calls, jumps, skips, returns].map(|addr| (addr, false)));
        assert_eq!(crate::cfg::cfg(&image, &analysis, &[(jumps, skips)]).blocks[0].successors, [jumps + 4, jumps + 12]);
        // Without the table the same words end the code before them.
        assert_eq!(starts(&module(&code, ".altinstructions", Vec::new(), Vec::new())), [TEXT, calls, calls + 8, jumps, jumps + 12, skips, skips + 12, returns]);
    }

    /// A function that calls through a pointer checks the hash before the target, then a function
    /// that opens with a `nop`, as a patch site does, then the hash a function no check expects,
    /// then a function that opens with `paciasp`. Nothing calls either function, and neither hash
    /// marks itself. Then a function without a hash that tests an argument before `paciasp`, one
    /// without a hash or an entry marker, and an alternative's replacement for the check's first
    /// word, after which another unchecked hash opens a function. A section opens with the image
    /// header, as a kernel's does.
    #[test]
    fn kcfi_hashes_are_data_and_start_the_function_after_them() {
        let (checked, unchecked, after_replacement) = (0x77bf_192du32, 0x5e0f_3a91u32, 0x3c7a_e5d1u32);
        let movk = |base: u32, half: u32| base | (half & 0xFFFF) << 5 | 17;
        let check = [
            0xb85f_c030, // ldur w16, [x1, #-4]
            movk(MOVK_LOW, checked),
            movk(MOVK_HIGH, checked >> 16),
            0x6b11_021f, // cmp w16, w17
            0x5400_0040, // b.eq +8
            0xd430_4420, // brk #0x8221
            0xd63f_0020, // blr x1
            RET,
        ];
        let (first, second, replacement, third) = (TEXT + 36, TEXT + 52, TEXT + 96, TEXT + 104);
        let functions = [checked, NOP, MOV_X0_1, RET, unchecked, PACIASP, MOV_X0_0, AUTIASP, RET];
        let tests_argument = [0xb400_0081 /* cbz x1, +16 */, PACIASP, MOV_X0_1, AUTIASP, RET];
        let unmarked = [MOV_X0_1, RET];
        let replaced = [MOV_X0_0, after_replacement, PACIASP, MOV_X0_0, AUTIASP, RET];
        let code: Vec<u32> = [&check[..], &functions, &tests_argument, &unmarked, &replaced].concat();
        // The alternative: the original at the check's first word, the replacement one word long.
        let alternative = alternative(DATA, TEXT, replacement, 4).to_vec();
        let kernel = |code: &[u32], header: bool| {
            let section = |name: &str, addr: u64, data: Vec<u8>, executable: bool| Section { name: name.into(), addr, data, file_offset: None, executable, writable: false };
            let mut head = vec![0; 0x40];
            head[0x38..0x3c].copy_from_slice(if header { &IMAGE_MAGIC } else { b"ELF!" });
            let text = section(".text", TEXT, code.iter().flat_map(|word| word.to_le_bytes()).collect(), true);
            let sections = vec![text, section(".head", TABLE, head, false), section(".altinstructions", DATA, alternative.clone(), false)];
            let mut image = Image::bare("vmlinux".into(), Format::Elf, Machine::Aarch64, TEXT, sections);
            read(&mut image);
            image
        };
        let image = kernel(&code, true);
        assert_eq!(image.replacement_code, vec![(replacement, replacement + 4)]);
        assert_eq!(image.marked_data, vec![(first - 4, first), (second - 4, second), (third - 4, third)]);
        assert_eq!(starts(&image), vec![TEXT, first, second, third]);
        // Without a check, or in a file that is no kernel, nothing is taken for a hash.
        let mut unchecked_code = code.clone();
        unchecked_code[5] = NOP;
        assert!(kernel(&unchecked_code, true).marked_data.is_empty());
        assert!(kernel(&code, false).marked_data.is_empty());
    }

    /// A module marks its hashes with `$d`, and other data too: here an undefined instruction
    /// that straight-line code runs into, after which no function starts. After the hash, which
    /// follows a `ret`, ftrace's `nop` comes before the function.
    #[test]
    fn a_modules_mark_inside_a_function_starts_nothing() {
        let (undefined, hash) = (TEXT + 4, TEXT + 16);
        let code = [MOV_X0_0, 0xe7f0_01f2, MOV_X0_1, RET, 0x5e0f_3a91, NOP, MOV_X0_0, RET];
        let text = Section { name: ".text".into(), addr: TEXT, data: code.iter().flat_map(|word| word.to_le_bytes()).collect(), file_offset: None, executable: true, writable: false };
        let mut image = Image::bare("module".into(), Format::Elf, Machine::Aarch64, TEXT, vec![text]);
        (image.kernel_module, image.marked_data) = (true, vec![(undefined, undefined + 4), (hash, hash + 4)]);
        assert_eq!(starts(&image), vec![TEXT, hash + 8]);
    }

    /// Outside a kernel a marked word is not a hash for sure: here a literal, with the `nop` after
    /// it that aligns the next function, which starts past that `nop`.
    #[test]
    fn a_literal_before_padding_starts_nothing_at_the_padding() {
        // ldr w0, the literal; ret; the literal; nop; mov x0, #1; ret.
        let code = [0x1800_0040, RET, 0x0000_002a, NOP, MOV_X0_1, RET];
        let text = Section { name: ".text".into(), addr: TEXT, data: code.iter().flat_map(|word| word.to_le_bytes()).collect(), file_offset: None, executable: true, writable: false };
        let mut image = Image::bare("program".into(), Format::Elf, Machine::Aarch64, TEXT, vec![text]);
        image.marked_data = vec![(TEXT + 8, TEXT + 12)];
        assert_eq!(starts(&image), vec![TEXT, TEXT + 16]);
        image.kernel_image = true;
        assert_eq!(starts(&image), vec![TEXT, TEXT + 12]);
    }

    /// Three functions each call one that returns, then trap: a `WARN()`, a `BUG()`, and a trap no
    /// table lists, which the compiler added. Only the last says that the call never returns.
    #[test]
    fn a_trap_the_bug_table_lists_says_nothing_of_the_call_before_it() {
        let [warns, bugs, traps, warned, failed, fatal] = [16, 28, 40, 52, 60, 68].map(|offset| TEXT + offset);
        let calls = |from: u64, to: u64| [bl(from, to), BRK_0X800, RET];
        let entered = [bl(TEXT, warns), bl(TEXT + 4, bugs), bl(TEXT + 8, traps), RET];
        let returns = [MOV_X0_1, RET, MOV_X0_0, RET, MOV_X0_1, RET];
        let code = [&entered[..], &calls(warns, warned), &calls(bugs, failed), &calls(traps, fatal), &returns].concat();
        let entry = |trap: u64, at: u64, flags: u16| [&(trap.wrapping_sub(at) as i32).to_le_bytes()[..], &[0; 6], &flags.to_le_bytes()].concat();
        let table = [entry(warns + 4, TABLE, 1), entry(bugs + 4, TABLE + 12, 0)].concat();
        let image = module(&code, "__bug_table", table, Vec::new());
        assert_eq!(image.bug_traps, vec![(warns + 4, Bug::Warn), (bugs + 4, Bug::Bug)]);
        let noreturn: Vec<u64> = crate::analyze(&image).functions.iter().filter(|f| f.noreturn && [warned, failed, fatal].contains(&f.addr)).map(|f| f.addr).collect();
        assert_eq!(noreturn, vec![fatal]);
    }
}
