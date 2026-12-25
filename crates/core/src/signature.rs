//! Position-independent fingerprints of function bodies, for recognising library code.
//!
//! A statically linked C runtime puts the same compiled functions into many binaries. The bytes
//! differ only where they hold addresses, so hashing the instructions with those fields blanked
//! gives a fingerprint that matches across binaries built with the same compiler and library.

use rustc_hash::{FxHashMap, FxHashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use crate::arch::Decoded;
use crate::arm::{self, A32, Operand, Reach};
use crate::image::{Format, Image, InstructionSet, Machine, Section};
use crate::thumb::{self, Transfer, sign_extend};

/// Functions shorter than this are too alike to tell apart: many are a move and a return.
const MIN_INSTRUCTIONS: usize = 10;
const MIN_BYTES: u64 = 32;

/// The same bound for AArch64. It is higher because short functions there are more often one
/// body under several names: with each corpus project held out in turn, the names given to
/// functions of 10 to 15 instructions were wrong 14 times in 417, and 15 times in 3,738 above.
const MIN_WORDS: usize = 16;

/// FNV-1a over the bytes fed to it.
struct Hash(u64);

impl Hash {
    fn new() -> Hash {
        Hash(SEED)
    }
    fn feed(&mut self, byte: u8) {
        self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
}

/// What shows of the function occupying `[start, end)` without decoding it, and is the same
/// wherever the function is linked: its length, and the leading byte of its first instruction
/// less any bits of an address. Functions with one fingerprint have one outline, so a table
/// that lists the outlines of its functions rules most others out for the cost of a search.
/// `None` when the function is too small to be distinctive.
pub fn outline(image: &Image, start: u64, end: u64) -> Option<u32> {
    let length = end.checked_sub(start).filter(|length| (MIN_BYTES..1 << 24).contains(length))?;
    let lead = match (image.machine, image.bytes_from(start)?) {
        (Machine::X86 | Machine::X86_64, &[opcode, ..]) => opcode,
        // The top byte holds offset bits in `b` and `bl`, and in `adr` and `adrp`.
        (Machine::Aarch64, &[_, _, _, top, ..]) if top & 0x7C == 0x14 => top & 0xFC,
        (Machine::Aarch64, &[_, _, _, top, ..]) if top & 0x1F == 0x10 => top & 0x9F,
        (Machine::Aarch64, &[_, _, _, top, ..]) => top,
        _ => return None,
    };
    Some((length as u32) << 8 | u32::from(lead))
}

/// The fingerprint of the function occupying `[start, end)`, or `None` when it is too small to
/// be distinctive.
pub fn fingerprint(image: &Image, pointer_slots: &FxHashMap<u64, u64>, start: u64, end: u64) -> Option<u64> {
    if end.checked_sub(start)? < MIN_BYTES {
        return None;
    }
    let bytes = image.bytes_from(start)?;
    let bytes = bytes.get(..(end - start) as usize)?;
    match image.machine {
        Machine::X86 | Machine::X86_64 => x86(image, bytes, pointer_slots, start, end, Some(MIN_INSTRUCTIONS), None).map(|(body, _)| body),
        Machine::Aarch64 => aarch64(bytes, start, end, Some(MIN_WORDS), None).map(|(body, _)| body),
        Machine::I8051 | Machine::Thumb | Machine::Arm => None,
    }
}

/// Hashes the code `bytes` holds from `start` to `end`, with its numbers and without them.
type RangeHash<'a> = dyn Fn(&[u8], u64, u64) -> Option<(u64, u64)> + 'a;

/// Two fingerprints of the code of a function's `body`, its ranges in order, however short it
/// is. The first, of its body, is equal for two builds of one function that differ only in
/// where they and what they refer to were linked, and in the padding that aligns their loops.
/// The second, of its shape, leaves out every number in the code as well: the constants, and
/// the offsets of the fields and stack slots it reaches. Two builds with a shape in common and
/// not a body are the same instructions over different numbers, as when a structure the
/// function uses gained a field. Short functions share theirs, so neither identifies anything
/// by itself. `None` where the code cannot be read or its machine is not hashed, which is the
/// 8051's.
pub fn hashes(image: &Image, pointer_slots: &FxHashMap<u64, u64>, body: &[(u64, u64)]) -> Option<(u64, u64)> {
    let range: &RangeHash = match image.machine {
        Machine::X86 | Machine::X86_64 => &|bytes, start, end| x86(image, bytes, pointer_slots, start, end, None, None),
        Machine::Aarch64 => &|bytes, start, end| aarch64(bytes, start, end, None, None),
        // As one, since a `MOVW` and its `MOVT` may lie on either side of a jump table that
        // splits the body. The numbers and the shape are all the body holds, so two that share a
        // shape and not a body differ in a number that [`numbers`] gives.
        Machine::Arm | Machine::Thumb => {
            let mut hash = SEED;
            let shape = arm(image, pointer_slots, body, &mut |number| feed(&mut hash, number.map_or(1 << 63, |number| number as u64)))?;
            feed(&mut hash, shape);
            return Some((hash, shape));
        }
        // Not hashed yet: nothing says which of its bytes are addresses.
        Machine::I8051 => return None,
    };
    body.iter().try_fold((0, 0), |(body, shape): (u64, u64), &(start, end)| {
        let (bytes, ..) = range_bytes(image, &(start, end))?;
        let (range_body, range_shape) = range(bytes, start, end)?;
        Some((body.rotate_left(17) ^ range_body, shape.rotate_left(17) ^ range_shape))
    })
}

/// The bytes of a range of code, with where it starts and ends, if the image has them.
fn range_bytes<'a>(image: &'a Image, &(start, end): &(u64, u64)) -> Option<(&'a [u8], u64, u64)> {
    Some((image.bytes_from(start)?.get(..end.checked_sub(start)? as usize)?, start, end))
}

/// The numbers in the code of a function's `body` that the shape of [`hashes`] leaves out and
/// the body keeps, in the order of the instructions: where two builds share a shape and not a
/// body, these say what differs. One an instruction takes away, as in a load below the frame
/// pointer, is negative. `None` stands for an address where another build may have a number: a
/// word of a literal pool, a `MOVW` and `MOVT` pair, or any address in x86 code. Empty for the
/// 8051.
pub fn numbers(image: &Image, pointer_slots: &FxHashMap<u64, u64>, body: &[(u64, u64)]) -> Vec<Option<i128>> {
    let mut found = Vec::new();
    let mut keep = |number| found.push(number);
    let range = |range| range_bytes(image, range);
    match image.machine {
        Machine::X86 | Machine::X86_64 => {
            for (bytes, start, end) in body.iter().filter_map(range) {
                x86(image, bytes, pointer_slots, start, end, None, Some(&mut keep));
            }
        }
        Machine::Aarch64 => {
            for (bytes, start, end) in body.iter().filter_map(range) {
                aarch64(bytes, start, end, None, Some(&mut |number| keep(Some(number))));
            }
        }
        Machine::Arm | Machine::Thumb => drop(arm(image, pointer_slots, body, &mut keep)),
        Machine::I8051 => {}
    }
    found
}

/// What a hash starts as, the offset basis of FNV-1a. A hash of zero stays zero when [`feed`] takes
/// in a zero, so code would hash as the same with one `add [rax], al` more, two zero bytes. From
/// zero that holds for the code's start, and from a small number for what follows an instruction of
/// a few bytes. AArch64 starts at zero all the same: the tables of library functions were built so,
/// and its zero word is no instruction a function starts with.
const SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// Takes one more value into a hash: one multiplication, and a rotation that carries high bits
/// back into the low ones.
fn feed(hash: &mut u64, value: u64) {
    *hash = (hash.rotate_left(5) ^ value).wrapping_mul(0x517c_c1b7_2722_0a95);
}

/// A constant in the bytes of an x86 instruction.
struct Constant {
    at: usize,
    size: usize,
    kind: Kind,
}

enum Kind {
    /// Changes with where the code is linked: relative to the instruction pointer and out of the
    /// function, or relocated by the loader.
    Address,
    Number,
    /// The offset of a branch that stays inside the function, and where it goes.
    Inside(u64),
}

/// Whether an x86 instruction is a call, a jump or a conditional jump to a fixed place.
fn is_near_branch(instr: &Instruction) -> bool {
    matches!(instr.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
}

/// The displacement and the immediate of the x86 instruction `decoder` decoded last, in the
/// function `[start, end)`.
fn x86_constants(decoder: &Decoder, instr: &Instruction, pointer_slots: &FxHashMap<u64, u64>, start: u64, end: u64) -> [Option<Constant>; 2] {
    let offsets = decoder.get_constant_offsets(instr);
    let relocated = |at: usize| pointer_slots.contains_key(&(instr.ip() + at as u64));
    let displacement = offsets.has_displacement().then(|| {
        let at = offsets.displacement_offset();
        let kind = if instr.is_ip_rel_memory_operand() || relocated(at) { Kind::Address } else { Kind::Number };
        Constant { at, size: offsets.displacement_size(), kind }
    });
    let immediate = offsets.has_immediate().then(|| {
        let at = offsets.immediate_offset();
        let is_branch = is_near_branch(instr);
        let kind = if is_branch && instr.flow_control() != FlowControl::Call && (start..end).contains(&instr.near_branch_target()) {
            Kind::Inside(instr.near_branch_target())
        } else if is_branch || relocated(at) {
            Kind::Address
        } else {
            Kind::Number
        };
        Constant { at, size: offsets.immediate_size(), kind }
    });
    [displacement, immediate]
}

/// Where position-independent 32-bit x86 code has the address of the global offset table, which
/// it reaches data from: `lea eax, [ebx - 0x4a3c]`. The code is followed in address order.
struct OffsetTable {
    at: u64,
    /// Bit `n` is set while general register `n` holds the address of the table.
    held: u8,
    /// Bit `n` is set where a pop took the address from general register `n` and the code has not
    /// branched since.
    popped: u8,
    /// `ebp` points to the stack frame.
    framed: bool,
    /// Where the last call returns to, whose address code adds an offset to for the table's.
    returned: u64,
    info: InstructionInfoFactory,
}

impl OffsetTable {
    fn new(at: u64) -> OffsetTable {
        OffsetTable { at, held: 0, popped: 0, framed: false, returned: 0, info: InstructionInfoFactory::new() }
    }

    fn holds(&self, register: Register) -> bool {
        register.is_gpr32() && self.held >> register.number() & 1 == 1
    }

    /// Marks the offsets from the table among the `constants` of an instruction as addresses,
    /// and follows the registers over it.
    fn step(&mut self, image: &Image, instr: &Instruction, constants: &mut [Option<Constant>; 2]) {
        /// `eax`, `ecx` and `edx`, which a call may change.
        const CALLER_SAVED: u8 = 0b111;
        /// Below any field, any local, and the start of an array from its end.
        const FAR: i32 = -0x1000;
        let [displacement, immediate] = constants;
        if let Some(Constant { kind: kind @ Kind::Number, .. }) = displacement {
            let offset = instr.memory_displacement32() as i32;
            // Code that got the table back from the stack, where it is not followed, still shows it
            // by an offset that little else has: a local of a large frame, which goes by `esp` or
            // `ebp`, or an array indexed from far below its start.
            let lands = |addr: u64| image.section_at(addr).is_some() || image.is_zero_filled(addr);
            let local = |register| register == Register::ESP || register == Register::EBP && self.framed;
            let far_below = offset < FAR && instr.memory_base() != Register::None && !local(instr.memory_base()) && !local(instr.memory_index()) && lands(self.at.wrapping_add_signed(offset.into()));
            if self.holds(instr.memory_base()) || self.holds(instr.memory_index()) || far_below {
                *kind = Kind::Address;
            }
        }
        let register = instr.op0_register();
        let (adds, moves) = (instr.mnemonic() == Mnemonic::Add, instr.mnemonic() == Mnemonic::Mov);
        let forms = adds && instr.op1_kind() == OpKind::Immediate32 && self.returned as u32 == (self.at as u32).wrapping_sub(instr.immediate32());
        if let Some(Constant { kind: kind @ Kind::Number, .. }) = immediate
            && (forms || adds && self.holds(register))
        {
            *kind = Kind::Address;
        }
        let copies = moves && instr.op1_kind() == OpKind::Register && self.holds(instr.op1_register());
        if register == Register::EBP && moves {
            self.framed = instr.op1_register() == Register::ESP;
        }
        match instr.flow_control() {
            FlowControl::Next => {}
            // What the function pops before it leaves it gives back to its caller, and the code
            // after that still has the table.
            FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => self.held |= std::mem::take(&mut self.popped),
            _ => self.popped = 0,
        }
        if instr.mnemonic() == Mnemonic::Pop && self.holds(register) {
            self.held &= !(1 << register.number());
            self.popped |= 1 << register.number();
        } else if matches!(instr.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            self.returned = instr.next_ip();
            self.held &= !CALLER_SAVED;
        } else if self.held != 0 {
            for used in self.info.info(instr).used_registers().iter().filter(|used| used.register().is_gpr() && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess | OpAccess::None)) {
                self.held &= !(1 << used.register().full_register32().number());
            }
        }
        if (forms || copies) && register.is_gpr32() {
            self.held |= 1 << register.number();
        }
    }
}

/// The addresses that the 32-bit x86 code of a function's `body` forms or reaches by offsets from
/// the global offset table, in the order of the code: the analysis does not follow those.
pub(crate) fn reached_from_offset_table(image: &Image, body: &[(u64, u64)]) -> Vec<u64> {
    let Some(at) = image.got.filter(|_| image.machine == Machine::X86 && image.position_independent) else { return Vec::new() };
    let mut found = Vec::new();
    for (bytes, start, end) in body.iter().filter_map(|range| range_bytes(image, range)) {
        let (mut decoder, mut table, mut instr) = (Decoder::with_ip(32, bytes, start, DecoderOptions::NONE), OffsetTable::new(at), Instruction::default());
        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            let mut constants = x86_constants(&decoder, &instr, &FxHashMap::default(), start, end);
            table.step(image, &instr, &mut constants);
            if let [Some(Constant { kind: Kind::Address, .. }), _] = constants {
                found.push(at.wrapping_add_signed((instr.memory_displacement32() as i32).into()));
            }
        }
    }
    found
}

/// An x86 function: the hash with its numbers and the one without them, which go to `found`.
/// Addresses are blanked in both, and padding is left out. With a least number of instructions,
/// as the tables of library functions were built, only the first is made, and the padding and
/// the offsets of branches inside the function count.
fn x86(image: &Image, bytes: &[u8], pointer_slots: &FxHashMap<u64, u64>, start: u64, end: u64, min_instructions: Option<usize>, mut found: Option<&mut dyn FnMut(Option<i128>)>) -> Option<(u64, u64)> {
    let bits = if image.machine == Machine::X86 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bits, bytes, start, DecoderOptions::NONE);
    let mut table = Hash::new();
    let mut instructions = 0;
    let (mut body, mut shape) = (SEED, SEED);
    // A branch inside the function is told by which instruction it goes to, counted without the
    // padding, since padding moves everything after it. Hashed last, once all are counted.
    let (mut unpadded, mut targets) = (Vec::new(), Vec::new());
    let mut offset_table = image.got.filter(|_| image.position_independent && min_instructions.is_none()).map(OffsetTable::new);
    let mut instr = Instruction::default();
    while decoder.can_decode() {
        let offset = decoder.position();
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            return None;
        }
        if min_instructions.is_none() && crate::x86::is_padding(&instr) {
            continue;
        }
        instructions += 1;
        let length = instr.len();
        let mut raw: [u8; 16] = bytes[offset..].first_chunk().copied().unwrap_or_else(|| std::array::from_fn(|index| bytes.get(offset + index).copied().unwrap_or(0)));
        // An address takes four bytes, so an instruction of four holds one only in a branch.
        let may_hold_address = length > 4 || is_near_branch(&instr);
        let mut constants = if min_instructions.is_none() || may_hold_address { x86_constants(&decoder, &instr, pointer_slots, start, end) } else { [None, None] };
        if min_instructions.is_some() {
            for constant in constants.iter().flatten() {
                if let Kind::Address = constant.kind {
                    raw[constant.at..constant.at + constant.size].fill(0);
                }
            }
            raw[..length].iter().for_each(|&byte| table.feed(byte));
            continue;
        }
        if let Some(table) = &mut offset_table {
            table.step(image, &instr, &mut constants);
        }
        unpadded.push(instr.ip());
        let whole = u128::from_le_bytes(raw) & ((1 << (length * 8)) - 1);
        let (mut in_body, mut in_shape) = (whole, whole);
        for &Constant { at, size, ref kind } in constants.iter().flatten() {
            let field = ((1 << (size * 8)) - 1) << (at * 8);
            in_shape &= !field;
            if !matches!(kind, Kind::Number) {
                in_body &= !field;
            }
            if let &Kind::Inside(target) = kind {
                targets.push(target);
            } else if let Some(found) = found.as_deref_mut() {
                found(matches!(kind, Kind::Number).then_some(((whole & field) >> (at * 8)) as i128));
            }
        }
        for (hash, kept) in [(&mut body, in_body), (&mut shape, in_shape)] {
            feed(hash, kept as u64);
            if length > 8 {
                feed(hash, (kept >> 64) as u64);
            }
        }
    }
    if let Some(least) = min_instructions {
        return (instructions >= least).then_some((table.0, 0));
    }
    for target in targets {
        let ordinal = unpadded.partition_point(|&ip| ip < target) as u64;
        feed(&mut body, ordinal);
        feed(&mut shape, ordinal);
    }
    Some((body, shape))
}

/// An AArch64 function, a word at a time. Blanked are the offsets of calls and of branches and
/// literal loads that leave the function, the address `adr` or `adrp` forms, and the low twelve
/// bits an `add`, load or store then adds to a page. Which registers hold a page is followed
/// along the instructions in address order, which is all the pairing compilers emit needs.
/// Gives the hash with the numbers and the one without them, which go to `found`. With a least
/// number of words, as the tables of library functions were built, only the first is made.
fn aarch64(bytes: &[u8], start: u64, end: u64, min_words: Option<usize>, mut found: Option<&mut dyn FnMut(i128)>) -> Option<(u64, u64)> {
    const OFFSET_26: u32 = 0x03FF_FFFF;
    const OFFSET_19: u32 = 0x00FF_FFE0;
    const OFFSET_14: u32 = 0x0007_FFE0;
    const PC_RELATIVE: u32 = 0x60FF_FFE0;
    const LOW_12: u32 = 0x003F_FC00;
    /// The registers a call may change: `x0` to `x18` and the link register.
    const CALLER_SAVED: u32 = 0x4007_FFFF;

    if bytes.len() / 4 < min_words.unwrap_or(0) {
        return None;
    }
    const NOP: u32 = 0xD503_201F;
    let words = || bytes.as_chunks::<4>().0.iter().map(|chunk| u32::from_le_bytes(*chunk));
    // Without padding, a branch inside the function is told by which instruction it goes to,
    // counted without the padding, since padding moves everything after it: for each word,
    // how many before it are not padding.
    let unpadded: Vec<u32> = match min_words {
        Some(_) => Vec::new(),
        None => words().scan(0, |count, word| Some(std::mem::replace(count, *count + u32::from(word != NOP)))).collect(),
    };
    let (mut body, mut shape) = (0, 0);
    // Bit `n` is set while register `n` holds a page address.
    let mut pages: u32 = 0;
    for (index, word) in words().enumerate() {
        if min_words.is_none() && word == NOP {
            continue;
        }
        // Where a branch inside the function goes, once its offset is blanked.
        let mut inside = None;
        let (rd, rn) = (word & 31, word >> 5 & 31);
        // Whether the branch offset in the bits of `field`, counted in words, leaves the function.
        let mut leaves = |field: u32| {
            let unused = 64 - field.count_ones();
            let offset = (i64::from((word & field) >> field.trailing_zeros()) << unused >> unused) * 4;
            let target = (start + index as u64 * 4).wrapping_add_signed(offset);
            let leaves = target < start || target >= end;
            if let (false, Some(&ordinal)) = (leaves, unpadded.get(((target.wrapping_sub(start)) / 4) as usize)) {
                inside = Some((field, ordinal));
            }
            leaves
        };
        let blank_if = |condition: bool, field: u32| if condition { field } else { 0 };
        let mut blank = 0;
        if word & 0x7C00_0000 == 0x1400_0000 {
            // `b` and `bl`.
            let is_call = word >> 31 == 1;
            blank = blank_if(is_call || leaves(OFFSET_26), OFFSET_26);
            if is_call {
                pages &= !CALLER_SAVED;
            }
        } else if word & 0xFF00_0000 == 0x5400_0000 || word & 0x7E00_0000 == 0x3400_0000 {
            // `b.cond`, `cbz` and `cbnz`.
            blank = blank_if(leaves(OFFSET_19), OFFSET_19);
        } else if word & 0x7E00_0000 == 0x3600_0000 {
            // `tbz` and `tbnz`.
            blank = blank_if(leaves(OFFSET_14), OFFSET_14);
        } else if word & 0xFFFF_FC1F == 0xD63F_0000 {
            // `blr`.
            pages &= !CALLER_SAVED;
        } else if word & 0x1F00_0000 == 0x1000_0000 {
            // `adrp` and `adr`. What `adr` reaches is nearly always data outside the function.
            blank = PC_RELATIVE;
            pages = pages & !(1 << rd) | (word >> 31) << rd;
        } else if word & 0x3B00_0000 == 0x1800_0000 {
            // A load from a literal.
            blank = blank_if(leaves(OFFSET_19), OFFSET_19);
            pages &= !(1 << rd);
        } else if word & 0xFFC0_0000 == 0x9100_0000 {
            // 64-bit `add xd, xn, #imm`.
            blank = blank_if(pages >> rn & 1 == 1, LOW_12);
            pages &= !(1 << rd);
        } else if word & 0x3B00_0000 == 0x3900_0000 {
            // A load or store at `[xn, #imm]`. A load into a general register overwrites it.
            blank = blank_if(pages >> rn & 1 == 1, LOW_12);
            if word >> 22 & 3 != 0 && word >> 26 & 1 == 0 {
                pages &= !(1 << rd);
            }
        } else if word >> 25 & 0b0101 == 0b0100 {
            // Other loads and stores: the general registers loaded, and the base when it moves.
            let is_pair = word & 0x3A00_0000 == 0x2800_0000;
            if word >> 22 & 1 == 1 && word >> 26 & 1 == 0 {
                pages &= !(1 << rd);
                if is_pair {
                    pages &= !(1 << (word >> 10 & 31));
                }
            }
            let writes_base = if is_pair { word >> 23 & 1 == 1 } else { word >> 24 & 1 == 0 && word >> 10 & 1 == 1 };
            if writes_base {
                pages &= !(1 << rn);
            }
        } else if word >> 25 & 0b0111 != 0b0111 {
            // Everything else that is not floating-point or vector arithmetic writes `rd`.
            pages &= !(1 << rd);
        }
        let hashed = |word: u32, blank: u32| match inside {
            Some((field, ordinal)) => u64::from(word & !(field | blank)) ^ u64::from(ordinal) << 32,
            None => u64::from(word & !blank),
        };
        feed(&mut body, hashed(word, blank));
        if min_words.is_some() {
            continue;
        }
        let (kept, value) = aarch64_number(word).unzip();
        if let (Some(value), Some(found)) = (value.filter(|_| blank != LOW_12), found.as_deref_mut()) {
            found(value);
        }
        // The shape does not say which instruction moves a constant, since the constant decides it.
        let kept = if moves_constant(word) { word & 0x8000_001F | MOVZ } else { kept.unwrap_or(word) };
        feed(&mut shape, hashed(kept, blank));
    }
    Some((body, shape))
}

/// `movz` of nothing into `w0`.
const MOVZ: u32 = 0x5280_0000;

/// Whether an AArch64 instruction sets a register to a constant: `movz`, `movn`, or `orr` of a
/// mask with the zero register.
fn moves_constant(word: u32) -> bool {
    matches!(word & 0x7F80_0000, MOVZ | 0x1280_0000) || word & 0x7F80_03E0 == 0x3200_03E0
}

/// The number an AArch64 instruction holds: the instruction without it, and the number as the
/// instruction uses it. A test of one bit and a field of a register give the bits they pick as a mask, as C
/// would write the flag.
fn aarch64_number(word: u32) -> Option<(u32, i128)> {
    let bits = |low: u32, count: u32| word >> low & ((1 << count) - 1);
    let signed = |low: u32, count: u32| i128::from(sign_extend(bits(low, count), count));
    // Of a 64-bit register rather than its low half.
    let wide = word >> 31 == 1;
    let vector = word >> 26 & 1 == 1;
    // Which operation it is, where the bits of the number say that too.
    let mut form = 0;
    let (field, value) = if word & 0x1F80_0000 == 0x1100_0000 {
        // `add` and `sub` of an immediate, `cmp` among them.
        (0x007F_FC00, i128::from(bits(10, 12)) << (12 * bits(22, 1)))
    } else if word & 0x3B00_0000 == 0x3900_0000 {
        // A load or store at an unsigned offset, counted in what it moves.
        let scale = if vector && bits(23, 1) == 1 { 4 } else { word >> 30 };
        (0x003F_FC00, i128::from(bits(10, 12)) << scale)
    } else if word & 0x3B20_0000 == 0x3800_0000 {
        // At a signed offset in bytes, or one that moves the base.
        (0x001F_F000, signed(12, 9))
    } else if word & 0x3A00_0000 == 0x2800_0000 {
        // Of a pair.
        let scale = if vector { 2 + (word >> 30) } else { 2 + (word >> 31) };
        (0x003F_8000, signed(15, 7) << scale)
    } else if word & 0x1F80_0000 == 0x1280_0000 {
        // `movz`, `movn`, which moves the complement, and `movk`.
        let value = u64::from(bits(5, 16)) << (16 * bits(21, 2));
        let value = if bits(29, 2) == 0 { !value } else { value };
        // A `movk` of zero reads the same into any quarter of the register.
        let field = if bits(29, 2) == 3 { 0x001F_FFE0 } else { 0x007F_FFE0 };
        (field, i128::from(if wide { value } else { value & 0xFFFF_FFFF }))
    } else if word & 0x1F80_0000 == 0x1200_0000 {
        // `and`, `orr`, `eor` and `tst` of a mask: a run of ones, rotated within an element that
        // repeats over the register.
        let size = 1 << (bits(22, 1) << 6 | !bits(10, 6) & 0x3F).checked_ilog2()?;
        let (ones, rotation) = (bits(10, 6) & (size - 1), bits(16, 6) & (size - 1));
        let run = u64::MAX >> (63 - ones);
        let element = if rotation == 0 { run } else { run >> rotation | run << (size - rotation) };
        let element = element & u64::MAX >> (64 - size);
        let value = (0..64 / size).fold(0, |value, index| value | element << (index * size));
        (0x007F_FC00, i128::from(if wide { value } else { value & 0xFFFF_FFFF }))
    } else if word & 0x1F80_0000 == 0x1300_0000 {
        // Bitfields: a shift by a constant, or a field taken from or put into a register. One
        // that extends a byte, a halfword or a word is a conversion and holds no number.
        let (size, rotation, last) = (if wide { 64 } else { 32 }, bits(16, 6), bits(10, 6));
        if rotation == 0 && matches!(last, 7 | 15 | 31) || rotation.max(last) >= size {
            return None;
        }
        // `bfi` and `bfxil` have no shift among their forms.
        let shifts = bits(29, 2) != 1;
        let value;
        (form, value) = if shifts && last == size - 1 {
            (1 << 10, i128::from(rotation))
        } else if shifts && last + 1 == rotation {
            (2 << 10, i128::from(size - rotation))
        } else if last >= rotation {
            (3 << 10, mask(rotation, last - rotation + 1))
        } else {
            (4 << 10, mask(size - rotation, last + 1))
        };
        (0x003F_FC00, value)
    } else if word & 0x7E00_0000 == 0x3600_0000 {
        // `tbz` and `tbnz`.
        (0x80F8_0000, 1 << (bits(31, 1) << 5 | bits(19, 5)))
    } else if word & 0x3FE0_0800 == 0x3A40_0800 {
        // `ccmp` and `ccmn` of an immediate.
        (0x001F_0000, i128::from(bits(16, 5)))
    } else {
        return None;
    };
    Some((word & !field | form, value))
}

/// The instructions of an ARM function's `body` in order, each A32 or Thumb as the image says,
/// without the pools that literal loads read among them. A pool that a load before it reads is
/// passed over as it comes. One that a load after it reads is found once decoded through, and
/// the body is decoded again passing over it, so that the code after every pool decodes from
/// where it begins. A pool stays passed over only while a load of the pass reads it, so one
/// that bytes of another, decoded as a load, seemed to read goes once they are passed over.
/// Any load decoded is trusted, so bytes that are no code and no pool a load reads, such as
/// one an `ADR` reaches, may still pass over the code after them as a pool.
fn arm_instructions(image: &Image, body: &[(u64, u64)]) -> Option<Vec<Decoded<arm::Insn>>> {
    let as_arm = |one: Decoded<thumb::Insn>| Decoded { addr: one.addr, len: one.len, insn: one.insn.map(arm::Insn::Thumb) };
    let halfwords = |(at, to): (u64, u64)| (at & !1..to).step_by(2);
    let covers = |one: &Decoded<arm::Insn>| (one.addr..one.addr + u64::from(one.len)).step_by(2);
    // The halfwords of the pools passed over from the start of a pass.
    let mut behind = FxHashSet::default();
    // The decoded instructions of the pass, and the halfwords of the pools their loads read.
    let (mut decoded, mut read) = (Vec::new(), FxHashSet::default());
    // Data taken for code may find more pools each pass.
    for _ in 0..3 {
        decoded.clear();
        read.clear();
        for &(start, end) in body {
            let bytes = image.bytes_from(start)?.get(..end.checked_sub(start)? as usize)?;
            let (mut offset, mut it) = (0, 0);
            while offset < bytes.len() {
                let addr = start + offset as u64;
                if behind.contains(&addr) || read.contains(&addr) {
                    (offset, it) = (offset + 2, 0);
                    continue;
                }
                let one = match (image.machine, image.instruction_set(addr).0) {
                    (Machine::Thumb, _) => thumb::decode_at(bytes, start, offset, &mut it, false).map(as_arm),
                    (_, InstructionSet::A32) => arm::decode_a32(bytes, start, offset),
                    (_, InstructionSet::Thumb) => thumb::decode_at(bytes, start, offset, &mut it, true).map(as_arm),
                };
                // Only a range of an odd length leaves a byte that is no instruction at all.
                let Some(one) = one else { break };
                if let Some((pool, _)) = one.insn.and_then(arm::Insn::literal) {
                    read.extend(halfwords(pool));
                }
                offset += usize::from(one.len.max(1));
                decoded.push(one);
            }
        }
        let through = decoded.iter().flat_map(covers).filter(|half| read.contains(half));
        let next: FxHashSet<u64> = behind.iter().copied().filter(|half| read.contains(half)).chain(through).collect();
        if next == behind {
            break;
        }
        behind = next;
    }
    // What still overlaps a pool after the last pass is left out.
    decoded.retain(|one| !covers(one).any(|half| read.contains(&half)));
    Some(decoded)
}

/// The shape hash of a 32-bit ARM function, see [`hashes`], whose numbers go to `found`, with
/// `None` for an address as [`numbers`] has it. Blanked are the offsets of calls, and of
/// branches and `ADR` that reach outside the range of the body they are in. Inside it, the
/// instruction they reach is told by how many come before it, since the encoding of a number
/// moves everything after it. A literal load is told by what it loads and not by where the
/// pool has it.
fn arm(image: &Image, pointer_slots: &FxHashMap<u64, u64>, body: &[(u64, u64)], found: &mut dyn FnMut(Option<i128>)) -> Option<u64> {
    let decoded = arm_instructions(image, body)?;
    // The ranges of a body may move apart: a tail the analysis took for part of the function.
    let leaves = |at: u64, target: u64| !body.iter().any(|&(start, end)| (start..end).contains(&at) && (start..end).contains(&target));

    // Where an address may point: into the image or its zeroed globals, to the end of one,
    // where a linker's symbols for the ends point, and on a Cortex-M into SRAM, which a raw
    // image does not describe.
    let ends: FxHashSet<u64> = image.sections.iter().map(Section::end).chain(image.zero_filled.iter().map(|&(_, end)| end)).collect();
    let sram = |value: u64| image.machine == Machine::Thumb && (thumb::SRAM.0..thumb::SRAM.1).contains(&value);
    let lands = |value: u32| {
        let value = u64::from(value);
        image.section_at(value).is_some() || image.is_zero_filled(value) || ends.contains(&value) || sram(value)
    };
    let held: Vec<Held> = decoded
        .iter()
        .map(|one| match one.insn {
            Some(arm::Insn::A32(insn)) => a32_held(insn),
            Some(arm::Insn::Thumb(insn)) => thumb_held(insn),
            None => Held::Nothing,
        })
        .collect();
    // How the code reaches an address from the word or the pair of halves that ends at an index,
    // before anything else is put in its register. From the last to the first, so that a look ends
    // at the next one for its register, whose answer is then its own.
    let mut reached = vec![None; held.len()];
    let mut later = [(held.len(), None); 16];
    for index in (0..held.len()).rev() {
        let (Held::Word { register, .. } | Held::Move { register, top: true, .. }) = held[index] else { continue };
        let (next, answer) = later[register];
        let ends = |one: &Decoded<arm::Insn>| {
            let insn = one.insn?;
            let reach = insn.reaches(register);
            (reach.is_some() || !insn.conditional() && insn.overwritten() >> register & 1 == 1).then_some(reach)
        };
        reached[index] = decoded[index + 1..].iter().take(next - index).find_map(ends).unwrap_or(answer);
        later[register] = (index, reached[index]);
    }
    // A slot of the global offset table, which the loader fills.
    let is_slot = |addr: u64| image.import_slots.contains_key(&addr) || pointer_slots.contains_key(&addr);
    // Whether the word the instruction at `index` puts in `register` is an address, or an offset
    // from the PC or the global offset table to one. Position-independent code holds no address
    // itself, as the loader would have to relocate it.
    let is_address = |value: u32, index: usize| {
        let from = |base: u64| (base as u32).wrapping_add(value);
        match (reached[index], image.got) {
            (Some(Reach::Pc(pc)), _) if lands(from(pc)) => true,
            (Some(Reach::Index), Some(got)) if is_slot(from(got).into()) => true,
            (Some(Reach::Sum), Some(got)) if image.position_independent => lands(from(got)),
            _ => !image.position_independent && lands(value),
        }
    };

    // The halves of the pairs that form an address: each `MOVT` with the nearest move of a
    // constant into its register before it, a `MOVW` or a `MOV` where the low half is one it
    // can hold, and each such move with the nearest `MOVT` after it, in either direction up to
    // one of its own kind that sets the register whatever the condition. A pair under each of
    // two conditions is then two pairs.
    let mut partners = vec![None; held.len()];
    for tops in [true, false] {
        // For each register, the nearest half of the other kind on the way to the one at hand.
        let mut nearest = [None; 16];
        for step in 0..held.len() {
            let index = if tops { step } else { held.len() - 1 - step };
            let Held::Move { register, value, top, .. } = held[index] else { continue };
            if top != tops {
                nearest[register] = Some((index, value));
                continue;
            }
            partners[index] = nearest[register];
            if decoded[index].insn.is_some_and(|insn| !insn.conditional()) {
                nearest[register] = None;
            }
        }
    }
    // What the half at an index stands for: the number or address of its pair, or its own bits.
    // Nothing for a `MOVW` whose `MOVT` stands for them both.
    let half = |index: usize, value: u32, top: bool| {
        let Some((other, paired)) = partners[index] else { return Some(Some(i128::from(if top { value << 16 } else { value }))) };
        if !top && partners[other].is_some_and(|(low, _)| low == index) {
            return None;
        }
        let whole = if top { value << 16 | paired & 0xFFFF } else { paired << 16 | value & 0xFFFF };
        Some((!is_address(whole, index.max(other))).then_some(i128::from(whole)))
    };

    let literal = |(start, end): (u64, u64)| {
        let loaded = image.bytes_from(start)?.get(..end.checked_sub(start)? as usize)?;
        Some(loaded.iter().rev().fold(0u64, |value, &byte| value << 8 | u64::from(byte)))
    };

    let mut shape = SEED;
    for (index, (one, held)) in decoded.iter().zip(&held).enumerate() {
        let bits = match one.insn {
            Some(arm::Insn::A32(insn)) => insn.word,
            Some(arm::Insn::Thumb(insn)) => u32::from(insn.hw1) | u32::from(insn.hw2) << 16,
            None => image.bytes_from(one.addr)?.iter().take(usize::from(one.len)).fold(0, |word, &byte| word << 8 | u32::from(byte)),
        };
        let kept = |field: u32| u64::from(bits & !field) | u64::from(one.len) << 32;
        let kept = match *held {
            Held::Nothing => kept(0),
            Held::Place { field, target, call } => {
                if !call && !leaves(one.addr, target) {
                    feed(&mut shape, decoded.partition_point(|one| one.addr < target) as u64);
                }
                kept(field)
            }
            Held::Literal { field, at } => {
                found(literal(at).map(i128::from));
                kept(field)
            }
            Held::Word { operation, at, .. } => {
                let address = |value: u64| pointer_slots.contains_key(&at.0) || is_address(value as u32, index);
                found(literal(at).filter(|&value| !address(value)).map(i128::from));
                operation.into()
            }
            Held::Number { field, value } => {
                found(Some(value));
                kept(field)
            }
            Held::Move { operation, value, top, .. } => {
                half(index, value, top).into_iter().for_each(&mut *found);
                operation.into()
            }
        };
        feed(&mut shape, kept);
    }
    Some(shape)
}

/// What a 32-bit ARM instruction holds beside the operation and its registers, and the bits
/// that hold it.
enum Held {
    Nothing,
    /// The offset of what a branch, a call or an `ADR` reaches.
    Place { field: u32, target: u64, call: bool },
    /// The offset of the data a PC-relative load reads.
    Literal { field: u32, at: (u64, u64) },
    /// The same of a load of a word, which moves a constant as a `Move` does.
    Word { operation: u32, register: usize, at: (u64, u64) },
    /// A constant or the offset of a load or store, as the instruction uses it.
    Number { field: u32, value: i128 },
    /// A constant moved into a register, or into its top half. The constant decides which
    /// instruction can move it, so `operation` is one for them all.
    Move { operation: u32, register: usize, value: u32, top: bool },
}

/// The bits a field of a register covers.
fn mask(low: u32, width: u32) -> i128 {
    ((1 << width) - 1) << low
}

fn a32_held(insn: A32) -> Held {
    let word = insn.word;
    let bits = |low: u32, count: u32| word >> low & ((1 << count) - 1);
    if let Some((target, transfer)) = insn.direct() {
        // `BLX` to a label keeps a bit of its offset where the condition would be.
        return Held::Place { field: if word >> 28 == 15 { 0x01FF_FFFF } else { 0x00FF_FFFF }, target, call: transfer == Transfer::Call };
    }
    if let Some((at, register)) = arm::Insn::A32(insn).literal() {
        if let Some(register) = register {
            return Held::Word { operation: word & 0xF000_F000, register, at };
        }
        // The offset and which way it goes: twelve bits, eight of a halfword or `VLDR`.
        let field = match bits(25, 3) {
            0b010 => 0x0080_0FFF,
            0b000 => 0x0080_0F0F,
            _ => 0x0080_00FF,
        };
        return Held::Literal { field, at };
    }
    if let Some((_, target)) = insn.adr() {
        // The offset and whether it is added or taken away.
        return Held::Place { field: 0x01E0_0FFF, target, call: false };
    }
    if let Some((register, value)) = insn.constant() {
        // The condition, whether it sets the flags, and the register.
        return Held::Move { operation: word & 0xF010_F000, register, value, top: false };
    }
    if let Some((register, value, top)) = insn.move_half() {
        return Held::Move { operation: word & 0xFFF0_F000, register, value, top };
    }
    if word >> 28 == 15 {
        return Held::Nothing;
    }
    let below = |offset: u32| if bits(23, 1) == 1 { i128::from(offset) } else { -i128::from(offset) };
    let (field, value) = match (insn.data_processing(), bits(25, 3)) {
        (Some((.., Operand::Immediate(value))), _) => (0xFFF, value.into()),
        // `LSL`, `LSR`, `ASR` and `ROR` of a constant.
        (Some((13, ..)), _) if bits(4, 1) == 0 && bits(7, 5) != 0 => (0xF80, bits(7, 5).into()),
        // Loads and stores at an offset, and of a floating-point register.
        (None, 0b010) => (0x0080_0FFF, below(bits(0, 12))),
        (None, 0b000) if bits(22, 1) == 1 && insn.transfer().is_some() => (0x0080_0F0F, below(bits(8, 4) << 4 | bits(0, 4))),
        (None, 0b110) if bits(24, 1) == 1 && bits(21, 1) == 0 && bits(9, 3) == 0b101 => (0x0080_00FF, below(bits(0, 8) * 4)),
        // `SBFX` and `UBFX`; `BFI` and `BFC`.
        (None, 0b011) if word & 0x0FA0_0070 == 0x07A0_0050 => (0x001F_0F80, mask(bits(7, 5), bits(16, 5) + 1)),
        (None, 0b011) if word & 0x0FE0_0070 == 0x07C0_0010 => (0x001F_0F80, mask(bits(7, 5), (bits(16, 5) + 1).saturating_sub(bits(7, 5)))),
        _ => return Held::Nothing,
    };
    Held::Number { field, value }
}

/// The same as [`a32_held`] for a Thumb instruction, its first halfword low in the bits and its
/// second high.
fn thumb_held(insn: thumb::Insn) -> Held {
    let (hw1, hw2) = (u32::from(insn.hw1), u32::from(insn.hw2));
    let both = |first: u32, second: u32| first | second << 16;
    if let Some((target, transfer)) = insn.direct() {
        let field = match (insn.wide(), hw1 >> 11) {
            (false, 0b11100) => 0x07FF,
            // CBZ and CBNZ.
            (false, 0b10110 | 0b10111) => 0x02F8,
            (false, _) => 0x00FF,
            // B<c>.W keeps its condition.
            (true, _) if hw2 & 0x5000 == 0 => both(0x043F, 0x2FFF),
            (true, _) => both(0x07FF, 0x2FFF),
        };
        return Held::Place { field, target, call: transfer == Transfer::Call };
    }
    if let Some((at, register)) = arm::Insn::Thumb(insn).literal() {
        if let Some(register) = register {
            return Held::Word { operation: register as u32, register, at };
        }
        // LDRD and VLDR count in words, eight bits of them.
        let field = if matches!(hw1 & 0xFF7F, 0xE95F | 0xED1F | 0xED5F) { both(0x0080, 0x00FF) } else { both(0x0080, 0x0FFF) };
        return Held::Literal { field, at };
    }
    if let Some((_, target)) = insn.adr() {
        return Held::Place { field: if insn.wide() { both(0x04A0, 0x70FF) } else { 0x00FF }, target, call: false };
    }
    if let Some((register, value)) = insn.constant() {
        // A compiler picks the short form, which sets the flags, where the register and the number
        // allow it. Where it did not, the code may go by the flags from before. A `MOVW`, which has
        // no such form, may be half of an address, whose size says nothing.
        let sets = insn.sets_flags() && (insn.wide() || !insn.conditional);
        let usual = register < 8 && value < 256 && !insn.conditional;
        let odd = sets != usual && insn.move_half().is_none();
        return Held::Move { operation: register as u32 | u32::from(odd) << 4, register, value, top: false };
    }
    if let Some((register, value, top)) = insn.move_half() {
        return Held::Move { operation: both(hw1 & 0xFBF0, register as u32), register, value, top };
    }
    let below = |up: bool, offset: u32| if up { i128::from(offset) } else { -i128::from(offset) };
    // The shift, or the lowest bit of a field, of the 32-bit forms.
    let low = hw2 >> 10 & 0x1C | hw2 >> 6 & 3;
    let (field, value) = if !insn.wide() {
        let (five, eight) = (hw1 >> 6 & 0x1F, hw1 & 0xFF);
        match hw1 >> 11 {
            // LSL, LSR and ASR; LSL of nothing is MOVS of a register.
            0b00000..=0b00010 if five != 0 => (0x07C0, five.into()),
            // ADD and SUB of three bits.
            0b00011 if hw1 & 0x0400 != 0 => (0x01C0, (five & 7).into()),
            // CMP, ADD and SUB of eight bits.
            0b00101..=0b00111 => (0x00FF, eight.into()),
            // Loads and stores at five bits of offset: of a word, a byte, a halfword.
            0b01100 | 0b01101 => (0x07C0, (five * 4).into()),
            0b01110 | 0b01111 => (0x07C0, five.into()),
            0b10000 | 0b10001 => (0x07C0, (five * 2).into()),
            // Loads and stores at SP; ADD Rd, SP.
            0b10010 | 0b10011 | 0b10101 => (0x00FF, (eight * 4).into()),
            // ADD SP and SUB SP.
            0b10110 if hw1 & 0x0F00 == 0 => (0x007F, ((hw1 & 0x7F) * 4).into()),
            _ => return Held::Nothing,
        }
    } else if hw1 >> 11 == 0b11110 && hw2 & 0x8000 == 0 {
        let value = match hw1 >> 4 & 0x1F {
            // A constant that is spread over the word, or ADDW and SUBW of twelve bits.
            operation if hw1 & 0x0200 == 0 || matches!(operation, 0b00000 | 0b01010) => insn.immediate().into(),
            // SBFX and UBFX; BFI and BFC.
            0b10100 | 0b11100 => mask(low, (hw2 & 0x1F) + 1),
            0b10110 => mask(low, ((hw2 & 0x1F) + 1).saturating_sub(low)),
            _ => return Held::Nothing,
        };
        (both(0x0400, 0x70FF), value)
    } else if hw1 & 0xFFEF == 0xEA4F && low != 0 {
        // Shifts by a constant.
        (both(0, 0x70C0), low.into())
    } else if hw1 & 0xFE80 == 0xF880 {
        // Loads and stores of twelve bits of offset, signed loads too.
        (both(0, 0x0FFF), (hw2 & 0x0FFF).into())
    } else if hw1 & 0xFE00 == 0xF800 && hw2 & 0x0800 != 0 {
        // Of eight bits.
        (both(0, 0x00FF), below(hw2 & 0x0200 != 0, hw2 & 0xFF))
    } else if hw1 & 0xFE40 == 0xE840 && hw1 & 0x0120 != 0 || hw1 & 0xFF20 == 0xED00 && hw2 & 0x0E00 == 0x0A00 {
        // LDRD and STRD, VLDR and VSTR.
        (both(0x0080, 0x00FF), below(hw1 & 0x0080 != 0, (hw2 & 0xFF) * 4))
    } else {
        return Held::Nothing;
    };
    Held::Number { field, value }
}

/// Known fingerprints and the library function each belongs to: a table that is searched where
/// it lies, so a program pays nothing to load it and touches only the pages a search reaches.
///
/// The table is the number of outlines and the number of fingerprints in four bytes each, the
/// outlines in four bytes each, the fingerprints in eight bytes each, for each fingerprint in
/// four bytes where its name ends, and the names back to back. Outlines and fingerprints are in
/// ascending order and all numbers are little-endian. `recore-corpus signatures` writes one.
pub struct Signatures<'a> {
    outlines: &'a [u8],
    hashes: &'a [u8],
    ends: &'a [u8],
    names: &'a [u8],
}

/// The position of the first of `count` numbers `width` bytes wide that is not below `wanted`.
fn lower_bound(numbers: &[u8], width: usize, wanted: u64) -> usize {
    let (mut low, mut high) = (0, numbers.len() / width);
    while low < high {
        let middle = (low + high) / 2;
        if number(numbers, width, middle) < wanted {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low
}

/// The number at `index` among those `width` bytes wide.
fn number(numbers: &[u8], width: usize, index: usize) -> u64 {
    let mut raw = [0; 8];
    raw[..width].copy_from_slice(&numbers[index * width..][..width]);
    u64::from_le_bytes(raw)
}

impl<'a> Signatures<'a> {
    /// The signatures built into this crate for images of `format` on `machine`. Empty where
    /// the corpora hold too little shared library code to name anything, which is Mach-O.
    pub fn builtin(format: Format, machine: Machine) -> Signatures<'static> {
        let table: &[u8] = match (format, machine) {
            (Format::Pe, Machine::X86) => include_bytes!("../data/pe-x86.sigs"),
            (Format::Pe, Machine::X86_64) => include_bytes!("../data/pe-x86_64.sigs"),
            (Format::Elf, Machine::X86_64) => include_bytes!("../data/elf-x86_64.sigs"),
            (Format::Elf, Machine::Aarch64) => include_bytes!("../data/elf-aarch64.sigs"),
            _ => &[0; 8],
        };
        Signatures::read(table).expect("built-in signature tables are well formed")
    }

    /// The table in `bytes`, or `None` when they are not laid out as one.
    pub fn read(bytes: &'a [u8]) -> Option<Signatures<'a>> {
        let (outlines, rest) = bytes.split_first_chunk::<4>()?;
        let (count, rest) = rest.split_first_chunk::<4>()?;
        let count = u32::from_le_bytes(*count) as usize;
        let (outlines, rest) = rest.split_at_checked(u32::from_le_bytes(*outlines) as usize * 4)?;
        let (hashes, rest) = rest.split_at_checked(count * 8)?;
        let (ends, names) = rest.split_at_checked(count * 4)?;
        (count == 0 || number(ends, 4, count - 1) == names.len() as u64).then_some(Signatures { outlines, hashes, ends, names })
    }

    /// The bytes of a table of `(fingerprint, outline, name)` entries, which must be in
    /// ascending order of fingerprint.
    pub fn write(entries: &[(u64, u32, &str)]) -> Vec<u8> {
        let mut outlines: Vec<u32> = entries.iter().map(|entry| entry.1).collect();
        outlines.sort_unstable();
        outlines.dedup();
        let mut table = (outlines.len() as u32).to_le_bytes().to_vec();
        table.extend((entries.len() as u32).to_le_bytes());
        table.extend(outlines.into_iter().flat_map(u32::to_le_bytes));
        table.extend(entries.iter().flat_map(|entry| entry.0.to_le_bytes()));
        let mut end = 0;
        for entry in entries {
            end += entry.2.len() as u32;
            table.extend(end.to_le_bytes());
        }
        table.extend(entries.iter().flat_map(|entry| entry.2.bytes()));
        table
    }

    /// The name of the library function with this fingerprint.
    pub fn name(&self, fingerprint: u64) -> Option<&'a str> {
        let index = lower_bound(self.hashes, 8, fingerprint);
        if index == self.len() || number(self.hashes, 8, index) != fingerprint {
            return None;
        }
        let start = if index == 0 { 0 } else { number(self.ends, 4, index - 1) };
        std::str::from_utf8(self.names.get(start as usize..number(self.ends, 4, index) as usize)?).ok()
    }

    /// The name of the library function occupying `[start, end)`, if it is one the table knows.
    /// The function is only decoded when its outline is that of some function in the table.
    pub fn recognise(&self, image: &Image, pointer_slots: &FxHashMap<u64, u64>, start: u64, end: u64) -> Option<&'a str> {
        let outline = u64::from(outline(image, start, end)?);
        let index = lower_bound(self.outlines, 4, outline);
        if index * 4 == self.outlines.len() || number(self.outlines, 4, index) != outline {
            return None;
        }
        self.name(fingerprint(image, pointer_slots, start, end)?)
    }

    pub fn len(&self) -> usize {
        self.hashes.len() / 8
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::elf;

    /// The fingerprint of a function at `start` made of `words` and then enough distinct `mov`
    /// instructions to be long enough.
    fn fingerprint_of(words: &[u32], start: u64) -> Option<u64> {
        let padding = (0..MIN_WORDS as u32).map(|n| 0xD280_0000 | n << 5);
        let bytes: Vec<u8> = words.iter().copied().chain(padding).flat_map(u32::to_le_bytes).collect();
        aarch64(&bytes, start, start + bytes.len() as u64, Some(MIN_WORDS), None).map(|(body, _)| body)
    }

    #[test]
    fn aarch64_fingerprint_ignores_where_the_function_and_its_data_are() {
        // adrp x8, <page>; ldr x0, [x8, #off]; adrp x1, <page>; add x1, x1, #off; bl <callee>
        let here = [0x9000_0008, 0xF940_0500, 0xB000_0041, 0x9100_4021, 0x9400_0010];
        let there = [0xF000_0128, 0xF941_3100, 0x9000_0001, 0x9123_4021, 0x97FF_FF00];
        assert!(fingerprint_of(&here, 0x1000).is_some());
        assert_eq!(fingerprint_of(&here, 0x1000), fingerprint_of(&there, 0x7_3000));
    }

    #[test]
    fn aarch64_fingerprint_keeps_offsets_that_are_not_addresses() {
        // ldr x0, [x8, #8] against ldr x0, [x8, #16]: a field of whatever x8 points to.
        assert_ne!(fingerprint_of(&[0xF940_0500], 0x1000), fingerprint_of(&[0xF940_0900], 0x1000));
        // The same after x8 stopped holding a page: adrp x8; ldr x8, [x8]; ldr x0, [x8, #off].
        assert_ne!(
            fingerprint_of(&[0x9000_0008, 0xF940_0108, 0xF940_0500], 0x1000),
            fingerprint_of(&[0x9000_0008, 0xF940_0108, 0xF940_0900], 0x1000)
        );
        // cbz x0 to the next instruction against the one after: a branch inside the function.
        assert_ne!(fingerprint_of(&[0xB400_0020], 0x1000), fingerprint_of(&[0xB400_0040], 0x1000));
    }

    #[test]
    fn x86_hashes_keep_zeros_and_where_branches_go() {
        let hashes = |code: &[u8]| arm_hashes(Machine::X86_64, code.to_vec(), 0x1000, 0x2000, None);
        // add [rax], al, which is two zero bytes: before a ret, and between and [rax], al and it.
        assert_ne!(hashes(&[0xC3]).1, hashes(&[0, 0, 0xC3]).1);
        assert_ne!(hashes(&[0x20, 0, 0xC3]).1, hashes(&[0x20, 0, 0, 0, 0xC3]).1);
        // je past one of the two inc eax or past both, inside the function.
        let (one, both) = (hashes(&[0x74, 2, 0xFF, 0xC0, 0xFF, 0xC0, 0xC3]), hashes(&[0x74, 4, 0xFF, 0xC0, 0xFF, 0xC0, 0xC3]));
        assert!(one.0 != both.0 && one.1 != both.1);
    }

    /// The body and shape hashes of `code` placed at `at`, beside 256 bytes of data at `data`,
    /// with a body of the whole of the code or of the ranges in it given.
    fn arm_hashes(machine: Machine, code: Vec<u8>, at: u64, data: u64, body: Option<&[(u64, u64)]>) -> (u64, u64) {
        let section = |name: &str, addr, data, executable| Section { name: name.into(), addr, data, file_offset: None, executable, writable: false };
        let whole = [(at, at + code.len() as u64)];
        let image = Image::bare(String::new(), Format::Elf, machine, at, vec![section(".text", at, code, true), section(".data", data, vec![0; 256], false)]);
        let body: Vec<(u64, u64)> = body.map_or(whole.to_vec(), |body| body.iter().map(|&(start, end)| (at + start, at + end)).collect());
        hashes(&image, &FxHashMap::default(), &body).unwrap()
    }

    /// The `MOVW` or, with `top`, the `MOVT` of `value` into `rd`.
    fn a32_half(rd: u32, value: u32, top: bool) -> u32 {
        0xE300_0000 | u32::from(top) << 22 | (value >> 12 & 15) << 16 | rd << 12 | value & 0xFFF
    }

    /// Where the functions below call, which stays put while they move.
    const CALLEE: u64 = 0x8000;

    /// An A32 function at `at` that calls `CALLEE`, builds an address in `data` with `MOVW` and
    /// `MOVT`, loads another from its literal pool, and moves `constant` into r2.
    fn a32_function(at: u64, data: u64, constant: u32) -> Vec<u8> {
        let call = 0xEB00_0000 | (CALLEE.wrapping_sub(at + 16 + 8) >> 2) as u32 & 0xFF_FFFF;
        let words = [
            0xE92D_4010,                                   // push {r4, lr}
            0xE59F_0010,                                   // ldr r0, [pc, #16]: the pool word
            a32_half(1, data as u32 + 0x10, false),        // movw r1
            a32_half(1, (data as u32 + 0x10) >> 16, true), // movt r1
            call,                                          // bl
            0xE3A0_2000 | constant,                        // mov r2, #constant
            0xE8BD_8010,                                   // pop {r4, pc}
            data as u32 + 0x20,
        ];
        words.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    /// The same in Thumb, with `BL` as a pair of halfwords and a word-aligned pool.
    fn thumb_function(at: u64, data: u64, constant: u32) -> Vec<u8> {
        let half = |opcode: u16, value: u32| [opcode | (value >> 1 & 0x400) as u16 | (value >> 12 & 15) as u16, ((value & 0x700) << 4 | 1 << 8 | value & 0xFF) as u16];
        let offset = CALLEE.wrapping_sub(at + 12 + 4) as u32;
        let (s, i1, i2) = (offset >> 24 & 1, offset >> 23 & 1, offset >> 22 & 1);
        let call = [(0xF000 | s << 10 | offset >> 12 & 0x3FF) as u16, (0xD000 | ((1 - i1) ^ s) << 13 | ((1 - i2) ^ s) << 11 | offset >> 1 & 0x7FF) as u16];
        let address = data as u32 + 0x10;
        let pool = data as u32 + 0x20;
        let halfwords = [
            [0xB510, 0x4804],                   // push {r4, lr}; ldr r0, [pc, #16]
            half(0xF240, address & 0xFFFF),     // movw r1
            half(0xF2C0, address >> 16),        // movt r1
            call,                               // bl
            [0x2200 | constant as u16, 0xBD10], // movs r2, #constant; pop {r4, pc}
            [pool as u16, (pool >> 16) as u16],
        ];
        halfwords.into_iter().flatten().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn arm_hashes_ignore_where_the_function_and_its_data_are() {
        /// Builds a function at an address, with its data at another and a constant in it.
        type Build = fn(u64, u64, u32) -> Vec<u8>;
        let builds: [(Machine, Build); 2] = [(Machine::Arm, a32_function), (Machine::Thumb, thumb_function)];
        for (machine, build) in builds {
            let hashes = |at, data, constant| arm_hashes(machine, build(at, data, constant), at, data, None);
            let here = hashes(0x1_0000, 0x2_0000, 5);
            assert_eq!(here, hashes(0x1_4000, 0x3_1000, 5));
            // Another constant is another body of the same shape.
            let other = hashes(0x1_0000, 0x2_0000, 6);
            assert_ne!(here.0, other.0);
            assert_eq!(here.1, other.1);
        }
    }

    #[test]
    fn arm_hashes_keep_instructions_and_pooled_constants() {
        let (at, data) = (0x1_0000, 0x2_0000);
        let hashes = |code| arm_hashes(Machine::Arm, code, at, data, None);
        let mut code = a32_function(at, data, 5);
        let before = hashes(code.clone());
        // mov r2, #5 becomes mov r3, #5.
        code[20..24].copy_from_slice(&0xE3A0_3005u32.to_le_bytes());
        assert_ne!(before.1, hashes(code).1);
        // A pool word between the code and the data, which points at neither, is a number.
        let pooled = |word: u32| {
            let mut code = a32_function(at, data, 5);
            code[28..32].copy_from_slice(&word.to_le_bytes());
            hashes(code).0
        };
        assert_ne!(pooled(0x1_8000), pooled(0x1_8004));
    }

    #[test]
    fn arm_hashes_pair_halves_and_skip_pools_across_a_jump_table() {
        // A body in two ranges around a table of case addresses. The first sets r2 to
        // `constant` and then to the low half of an address, whose top half the second range
        // sets. The second holds a pool word, an address, that a load after it reads.
        let build = |at: u64, data: u64, constant: u32| {
            let address = data as u32 + 0x10;
            let words = [
                a32_half(2, constant, false),
                a32_half(2, address & 0xFFFF, false),
                0xE79F_F103,                           // ldr pc, [pc, r3, lsl #2]
                at as u32 + 20,                        // the table
                at as u32 + 28,
                a32_half(2, address >> 16, true),
                data as u32 + 0x20,                    // the pool
                0xE51F_000C,                           // ldr r0, [pc, #-12]
                0xE12F_FF1E,                           // bx lr
            ];
            words.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>()
        };
        let hashes = |at, data, constant| arm_hashes(Machine::Arm, build(at, data, constant), at, data, Some(&[(0, 12), (20, 36)]));
        assert_eq!(hashes(0x1_0000, 0x2_0000, 5), hashes(0x1_4000, 0x3_1000, 5));
        assert_ne!(hashes(0x1_0000, 0x2_0000, 5).0, hashes(0x1_0000, 0x2_0000, 6).0);
    }

    #[test]
    fn arm_hashes_keep_code_that_a_pool_read_as_a_load_seemed_to_cover() {
        // Thumb: a pool that only the load after it reads, whose first halfword reads as
        // ldr r0, [pc, #4], a load from the movs r1 after the load.
        let build = |constant: u16| {
            let halfwords = [
                0xE002, 0xBF00,         // b past the pool; nop
                0x4801, 0x0002,         // the pool
                0xF85F, 0x0008,         // ldr.w r0, [pc, #-8]
                0x2100 | constant,      // movs r1, #constant
                0x2203, 0x4770, 0xBF00, // movs r2, #3; bx lr; nop
            ];
            halfwords.into_iter().flat_map(u16::to_le_bytes).collect::<Vec<u8>>()
        };
        let hashes = |constant| arm_hashes(Machine::Thumb, build(constant), 0x1_0000, 0x2_0000, None);
        assert_ne!(hashes(5).0, hashes(6).0);
    }

    #[test]
    fn arm_hashes_keep_code_that_a_pool_read_as_a_load_seemed_to_read() {
        // A32: a pool that only the load after it reads, which reads as ldr r0, [pc, #-16], a
        // load from the mov r1 before it. A pass decodes through both; the pass after skips
        // both, and finds that no load it decoded reads the mov.
        let build = |constant: u32| {
            let words = [
                0xE3A0_1000 | constant, // mov r1, #constant
                0xEA00_0000,            // b past the pool
                0xE51F_0010,            // the pool
                0xE51F_200C,            // ldr r2, [pc, #-12]
                0xE12F_FF1E,            // bx lr
            ];
            words.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>()
        };
        let hashes = |constant| arm_hashes(Machine::Arm, build(constant), 0x1_0000, 0x2_0000, None);
        assert_ne!(hashes(5).0, hashes(6).0);
    }

    #[test]
    fn arm_hashes_mask_offsets_the_code_adds_the_pc_to_and_sram() {
        // A word loaded from the pool after the code, `data + 0x10` less the PC that the
        // `ADD` after the load adds to it, or with `pc` false that much from 0x2000_0000.
        let a32 = |at: u64, data: u64, pc: bool| {
            let add = if pc { 0xE08F_3003 } else { 0xE081_3003 }; // add r3, pc, r3 or add r3, r1, r3
            let word = (data + 0x10).wrapping_sub(at + 12) as u32;
            [0xE59F_3004, add, 0xE12F_FF1E, word].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>()
        };
        let thumb = |at: u64, data: u64, pc: bool| {
            // ldr r3, [pc, #4]; add r3, pc or add r3, r1; bx lr; nop; and the word.
            let word = if pc { (data + 0x10).wrapping_sub(at + 6) as u32 } else { 0x2000_0000 + (data as u32 & 0xFFFF) };
            let halfwords = [0x4B01, if pc { 0x447B } else { 0x440B }, 0x4770, 0xBF00, word as u16, (word >> 16) as u16];
            halfwords.into_iter().flat_map(u16::to_le_bytes).collect::<Vec<u8>>()
        };
        // ldr r3, [pc, r3] or, taking it away, ldr r3, [pc, -r3], where the add was.
        let load = |up: bool| {
            move |at: u64, data: u64, _| {
                let word = (data + 0x10).wrapping_sub(at + 12) as u32;
                [0xE59F_3004, if up { 0xE79F_3003 } else { 0xE71F_3003 }, 0xE12F_FF1E, word].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>()
            }
        };
        let (up, down) = (load(true), load(false));
        type Build<'a> = &'a dyn Fn(u64, u64, bool) -> Vec<u8>;
        let builds: [(Machine, Build, bool); 4] = [(Machine::Arm, &a32, true), (Machine::Arm, &up, true), (Machine::Thumb, &thumb, true), (Machine::Thumb, &thumb, false)];
        for (machine, build, pc) in builds {
            let hashes = |at, data| arm_hashes(machine, build(at, data, pc), at, data, None);
            assert_eq!(hashes(0x1_0000, 0x9_0000), hashes(0x1_4000, 0xA_1000));
        }
        // An STRD that names r3 as part of its offset does not end the search for the ADD.
        let past_strd = |at: u64, data: u64| {
            let word = (data + 0x10).wrapping_sub(at + 10) as u32;
            // ldr r3, [pc, #8]; strd r0, r1, [sp, #12]; add r3, pc; bx lr; nop; and the word.
            let halfwords = [0x4B02, 0xE9CD, 0x0103, 0x447B, 0x4770, 0xBF00, word as u16, (word >> 16) as u16];
            arm_hashes(Machine::Thumb, halfwords.into_iter().flat_map(u16::to_le_bytes).collect(), at, data, None)
        };
        assert_eq!(past_strd(0x1_0000, 0x9_0000), past_strd(0x1_4000, 0xA_1000));
        // Without the PC added the word is a number.
        let unadded: [&dyn Fn(u64, u64, bool) -> Vec<u8>; 2] = [&a32, &down];
        for build in unadded {
            let hashes = |at, data| arm_hashes(Machine::Arm, build(at, data, false), at, data, None);
            assert_ne!(hashes(0x1_0000, 0x9_0000).0, hashes(0x1_4000, 0xA_1000).0);
        }
    }

    #[test]
    fn arm_hashes_in_position_independent_code_mask_offsets_from_the_got_only() {
        // ldr r2, [pc, #4]; an instruction that uses it; bx lr; and a word: the offset of a slot
        // of the table at 0x3_0000 that r3 holds, or a number.
        const LOAD: u32 = 0xE793_2002; // ldr r2, [r3, r2]
        const COMPARE: u32 = 0xE153_0002; // cmp r3, r2
        let hashes = |insn: u32, word: u32| {
            let code: Vec<u8> = [0xE59F_2004, insn, 0xE12F_FF1E, word].into_iter().flat_map(u32::to_le_bytes).collect();
            let section = |name: &str, addr, data: Vec<u8>, executable| Section { name: name.into(), addr, data, file_offset: None, executable, writable: false };
            let mut image = Image::bare(String::new(), Format::Elf, Machine::Arm, 0x1_0000, vec![section(".text", 0x1_0000, code, true), section(".got", 0x3_0000, vec![0; 0x100], false)]);
            (image.got, image.position_independent) = (Some(0x3_0000), true);
            image.import_slots.extend([(0x3_0010, "read".to_string()), (0x3_0020, "write".to_string())]);
            hashes(&image, &FxHashMap::default(), &[(0x1_0000, 0x1_0010)]).unwrap().0
        };
        assert_eq!(hashes(LOAD, 0x10), hashes(LOAD, 0x20));
        assert_ne!(hashes(LOAD, 0x1234), hashes(LOAD, 0x1238));
        // The same words are numbers where the code compares them.
        assert_ne!(hashes(COMPARE, 0x10), hashes(COMPARE, 0x20));
        // Numbers that would be addresses in code linked to one address.
        assert_ne!(hashes(LOAD, 0x1_0004), hashes(LOAD, 0x1_0008));
    }

    /// The numbers of `code` alone in an image, at an address where they are none of its own.
    fn numbers_of(machine: Machine, code: Vec<u8>) -> Vec<Option<i128>> {
        let end = 0x40_0000 + code.len() as u64;
        let text = Section { name: ".text".into(), addr: 0x40_0000, data: code, file_offset: None, executable: true, writable: false };
        numbers(&Image::bare(String::new(), Format::Elf, machine, 0x40_0000, vec![text]), &FxHashMap::default(), &[(0x40_0000, end)])
    }

    #[test]
    fn numbers_come_out_as_the_instructions_use_them() {
        let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
        let halfwords = |halfwords: &[u16]| halfwords.iter().flat_map(|half| half.to_le_bytes()).collect::<Vec<u8>>();
        let some = |numbers: &[i128]| numbers.iter().copied().map(Some).collect::<Vec<_>>();

        let aarch64 = words(&[
            0x5280_4701, // mov w1, #568
            0x9280_0021, // mov x1, #-2
            0x72A0_0241, // movk w1, #18, lsl #16
            0x9140_0420, // add x0, x1, #1, lsl #12
            0xF940_2020, // ldr x0, [x1, #64]
            0xB85F_C020, // ldur w0, [x1, #-4]
            0xA9BF_07E0, // stp x0, x1, [sp, #-16]!
            0x1218_1C20, // and w0, w1, #0xff00
            0x3208_9FE1, // mov w1, #0xff00ff00
            0x3648_0041, // tbz w1, #9, 8 bytes on
            0x5303_1020, // ubfx w0, w1, #3, #2
            0xD37D_F020, // lsl x0, x1, #3
            0x5300_1C20, // uxtb w0, w1
            0x7A47_0800, // ccmp w0, #7, #0, eq
        ]);
        assert_eq!(numbers_of(Machine::Aarch64, aarch64), some(&[568, 0xFFFF_FFFF_FFFF_FFFE, 0x12_0000, 0x1000, 64, -4, -16, 0xFF00, 0xFF00_FF00, 1 << 9, 0b11000, 3, 7]));

        let a32 = words(&[
            0xE300_1239, // movw r1, #569
            0xE3A0_2F8E, // mov r2, #568
            0xE511_0004, // ldr r0, [r1, #-4]
            0xE350_0801, // cmp r0, #0x10000
            0xE7E1_01D1, // ubfx r0, r1, #3, #2
            0xE1A0_0E01, // lsl r0, r1, #28
            0xED91_0B04, // vldr d0, [r1, #16]
            0xE1D1_01B2, // ldrh r0, [r1, #18]
        ]);
        assert_eq!(numbers_of(Machine::Arm, a32), some(&[569, 568, -4, 0x1_0000, 0b11000, 28, 16, 18]));

        let thumb = halfwords(&[
            0x2139, // movs r1, #57
            0xF44F, 0x710E, // mov.w r1, #568
            0xF240, 0x2139, // movw r1, #569
            0x6848, // ldr r0, [r1, #4]
            0xF8D1, 0x0080, // ldr.w r0, [r1, #128]
            0xF851, 0x0C04, // ldr r0, [r1, #-4]
            0xE96D, 0x0104, // strd r0, r1, [sp, #-16]!
            0x071B, // lsls r3, r3, #28
            0xB004, // add sp, #16
            0xF3C1, 0x00C1, // ubfx r0, r1, #3, #2
            0xF001, 0x10FF, // and r0, r1, #0xff00ff
        ]);
        assert_eq!(numbers_of(Machine::Thumb, thumb), some(&[57, 568, 569, 4, 128, -4, -16, 28, 16, 0b11000, 0xFF_00FF]));
    }

    #[test]
    fn numbers_of_two_halves_and_of_pools_are_whole_and_addresses_are_none() {
        // ldr r0, [pc, #8]; movw r1; movt r1; bx lr; and the pool word.
        let code = |pair: u32, pooled: u32| {
            let words = [0xE59F_0008, a32_half(1, pair, false), a32_half(1, pair >> 16, true), 0xE12F_FF1E, pooled];
            words.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>()
        };
        assert_eq!(numbers_of(Machine::Arm, code(0x1234_5678, 0x1_0001)), [Some(0x1_0001), Some(0x1234_5678)]);
        assert_eq!(numbers_of(Machine::Arm, code(0x40_0004, 0x40_0008)), [None, None]);
    }

    #[test]
    fn a_shift_that_becomes_another_operation_is_changed_code() {
        let hashes = |word: u32| arm_hashes(Machine::Aarch64, [word, 0xD65F_03C0].into_iter().flat_map(u32::to_le_bytes).collect(), 0x40_0000, 0x50_0000, None);
        let same_shape = |one, other| {
            assert_ne!(hashes(one).0, hashes(other).0);
            hashes(one).1 == hashes(other).1
        };
        for (one, other) in [
            (0xD37D_F020, 0xD343_FC20), // lsl x0, x1, #3; lsr x0, x1, #3
            (0xD343_FC20, 0xD343_1020), // lsr x0, x1, #3; ubfx x0, x1, #3, #2
            (0xD343_1020, 0xD37D_0420), // ubfx x0, x1, #3, #2; ubfiz x0, x1, #3, #2
            (0x331D_0420, 0x3303_1020), // bfi w0, w1, #3, #2; bfxil w0, w1, #3, #2
            (0xF2A0_0001, 0xF2C0_0001), // movk x1, #0, lsl #16; movk x1, #0, lsl #32
            (0x11C0_0C20, 0x11CC_0C20), // smax w0, w1, #3; umin w0, w1, #3
        ] {
            assert!(!same_shape(one, other), "{one:#x} {other:#x}");
        }
        for (one, other) in [
            (0xD37D_F020, 0xD37C_EC20), // lsl x0, x1, #3 and #4
            (0xD343_FC20, 0xD344_FC20), // lsr x0, x1, #3 and #4
            (0xD343_1020, 0xD343_1820), // ubfx x0, x1, #3, #2 and #4
            (0xD37D_0420, 0xD37C_0420), // ubfiz x0, x1, #3 and #4, #2
            (0x3303_1020, 0x3303_7C20), // bfxil w0, w1, #3, #2 and #29
        ] {
            assert!(same_shape(one, other), "{one:#x} {other:#x}");
        }
    }

    #[test]
    fn a_constant_moved_by_another_instruction_is_a_change_of_a_number() {
        let hashes = |machine, code: Vec<u8>| arm_hashes(machine, code, 0x40_0000, 0x50_0000, None);
        let a32 = |word: u32| hashes(Machine::Arm, [word, 0xE12F_FF1E].into_iter().flat_map(u32::to_le_bytes).collect());
        // cbz r0 past what moves the constant, which is one halfword long or two; bx lr.
        let thumb = |halfwords: &[u16]| {
            let branch = if halfwords.len() == 1 { 0xB100 } else { 0xB108 };
            hashes(Machine::Thumb, [branch].iter().chain(halfwords).chain([&0x4770]).flat_map(|half| half.to_le_bytes()).collect())
        };
        let aarch64 = |word: u32| hashes(Machine::Aarch64, [word, 0xD65F_03C0].into_iter().flat_map(u32::to_le_bytes).collect());
        let moves = [
            [a32(0xE3A0_1F8E), a32(0xE300_1239), a32(0xE3E0_1001)], // mov r1, #568; movw r1, #569; mvn r1, #1
            [thumb(&[0x2139]), thumb(&[0xF44F, 0x710E]), thumb(&[0xF240, 0x2139])], // movs r1, #57; mov.w r1, #568; movw r1, #569
            [aarch64(0x5280_4701), aarch64(0x3208_9FE1), aarch64(0x1280_0021)], // mov w1, #568; #0xff00ff00; #-2
        ];
        for [one, two, three] in moves {
            assert_eq!([one.1, one.1], [two.1, three.1]);
            assert!(one.0 != two.0 && two.0 != three.0 && one.0 != three.0);
        }
        // ldr r1, [pc] of the word 0x101, as code for processors without movw has it.
        let pooled = hashes(Machine::Arm, [0xE59F_1000u32, 0xE12F_FF1E, 0x101].into_iter().flat_map(u32::to_le_bytes).collect());
        assert_eq!(pooled.1, a32(0xE3A0_1F8E).1);
        // The flags of the instruction before survive mov.w r1, #57, unlike movs and movs.w.
        let [kept, short, wide] = [&[0xF04F, 0x0139][..], &[0x2139], &[0xF05F, 0x0139]].map(thumb);
        assert_eq!(short, wide);
        assert_ne!(kept.1, short.1);
        // The same constant in another encoding changes nothing: mov r1, #56 and movw r1, #56.
        assert_eq!(a32(0xE3A0_1038), a32(0xE300_1038));
        // add r1, r4, #1424 is another instruction, and so is the move into another register.
        assert_ne!(a32(0xE300_1239).1, a32(0xE284_1E59).1);
        assert_ne!(a32(0xE300_1239).1, a32(0xE300_2239).1);
    }

    #[test]
    fn arm_hashes_find_the_got_of_a_library_without_section_headers() {
        // A library at 0x1000 of one segment and no section headers. At 0x1100: ldr r2, [pc, #4];
        // add r2, r3, r2; bx lr; and a word. At 0x1200 the dynamic table, which gives the end of
        // the code and the global offset table at 0x1240.
        let hashes = |word: u32| {
            let mut file = vec![0u8; 0x300];
            let mut put = |at: usize, words: &[u32]| words.iter().enumerate().for_each(|(index, word)| file[at + 4 * index..][..4].copy_from_slice(&word.to_le_bytes()));
            put(0, &[u32::from_le_bytes(*b"\x7fELF"), 0x0001_0101, 0, 0]);
            put(0x10, &[u32::from(elf::EM_ARM.0) << 16 | u32::from(elf::ET_DYN.0), 1, 0x1100, 0x34, 0, 0x0500_0000, 0x0020_0034, 2]);
            put(0x34, &[elf::PT_LOAD.0, 0, 0x1000, 0x1000, 0x300, 0x300, 7, 4]);
            put(0x54, &[elf::PT_DYNAMIC.0, 0x200, 0x1200, 0x1200, 0x18, 0x18, 6, 4]);
            put(0x100, &[0xE59F_2004, 0xE083_2002, 0xE12F_FF1E, word]);
            put(0x200, &[elf::DT_FINI.0 as u32, 0x1100, elf::DT_PLTGOT.0 as u32, 0x1240, 0, 0]);
            let image = Image::parse(String::new(), file).unwrap();
            hashes(&image, &FxHashMap::default(), &[(0x1100, 0x110C)]).unwrap()
        };
        assert_eq!(hashes(0x10), hashes(0x20));
        // Numbers that would be addresses in code linked to one address.
        assert_ne!(hashes(0x1104).0, hashes(0x1108).0);
    }

    #[test]
    fn a_written_table_gives_each_fingerprint_its_name() {
        let bytes = Signatures::write(&[(3, 0x4055, "memcpy"), (0x8000_0000_0000_0001, 0x2041, "core::fmt::write"), (u64::MAX, 0x4055, "_start")]);
        let table = Signatures::read(&bytes).unwrap();
        assert_eq!(table.len(), 3);
        assert_eq!(table.name(3), Some("memcpy"));
        assert_eq!(table.name(0x8000_0000_0000_0001), Some("core::fmt::write"));
        assert_eq!(table.name(u64::MAX), Some("_start"));
        assert_eq!(table.name(4), None);
        assert!(Signatures::read(&bytes[..bytes.len() - 1]).is_none());
    }

    #[test]
    fn built_in_tables_are_sorted_so_every_entry_is_found() {
        for (format, machine) in [(Format::Pe, Machine::X86), (Format::Pe, Machine::X86_64), (Format::Elf, Machine::X86_64), (Format::Elf, Machine::Aarch64)] {
            let table = Signatures::builtin(format, machine);
            assert!(!table.is_empty());
            let hash = |index| number(table.hashes, 8, index);
            assert!((1..table.len()).all(|index| hash(index - 1) < hash(index)));
            assert!((0..table.len()).all(|index| table.name(hash(index)).is_some_and(|name| !name.is_empty())));
            assert!((1..table.outlines.len() / 4).all(|index| number(table.outlines, 4, index - 1) < number(table.outlines, 4, index)));
        }
    }
}
