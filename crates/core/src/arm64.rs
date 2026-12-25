//! AArch64 support, decoded directly from the fixed 32-bit instruction words.
//!
//! Only the instruction classes the analysis needs are recognised: control flow, address
//! formation (`adrp`/`add`/`adr`), loads that feed indirect branches and jump tables, and the
//! markers and padding compilers emit around functions. Everything else is treated as an
//! ordinary instruction that writes its destination register.

use rustc_hash::FxHashMap;

use crate::arch::{Arch, Decoded, FieldUse, Flow, Limit, MAX_ENTRIES, Table};
use crate::image::Image;

/// How many spilled values are tracked per path.
const SPILL_SLOTS: usize = 4;

const NOP: u32 = 0xD503_201F;
const BTI_C: u32 = 0xD503_245F;
const BTI_J: u32 = 0xD503_249F;
const BTI_JC: u32 = 0xD503_24DF;
const PACIASP: u32 = 0xD503_233F;
const PACIBSP: u32 = 0xD503_237F;

/// One instruction word and where it sits, which PC-relative forms need.
#[derive(Clone, Copy)]
pub struct Insn {
    pub(crate) word: u32,
    pub(crate) addr: u64,
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

impl Insn {
    /// Register in bits 0..5: the destination of most instructions, the target of loads.
    fn rd(self) -> usize {
        (self.word & 31) as usize
    }
    fn rn(self) -> usize {
        (self.word >> 5 & 31) as usize
    }
    fn rm(self) -> usize {
        (self.word >> 16 & 31) as usize
    }
    /// The second register of a pair.
    fn second(self) -> usize {
        (self.word >> 10 & 31) as usize
    }

    /// Target of a branch whose offset is `bits` wide starting at bit `low`, counted in words.
    fn branch_target(self, low: u32, bits: u32) -> u64 {
        let field = self.word >> low & ((1 << bits) - 1);
        self.addr.wrapping_add_signed(sign_extend(field, bits) * 4)
    }

    /// `b` and `bl`: `(is_call, target)`.
    pub(crate) fn direct(self) -> Option<(bool, u64)> {
        (self.word & 0x7C00_0000 == 0x1400_0000).then(|| (self.word >> 31 == 1, self.branch_target(0, 26)))
    }

    /// `b.cond`, `cbz`/`cbnz`, `tbz`/`tbnz`.
    pub(crate) fn conditional(self) -> Option<u64> {
        if self.word & 0xFF00_0000 == 0x5400_0000 || self.word & 0x7E00_0000 == 0x3400_0000 {
            Some(self.branch_target(5, 19))
        } else if self.word & 0x7E00_0000 == 0x3600_0000 {
            Some(self.branch_target(5, 14))
        } else {
            None
        }
    }

    /// `br`, `blr`, `ret` and their pointer-authenticating forms: the operation number.
    fn register_branch(self) -> Option<u32> {
        (self.word & 0xFE00_0000 == 0xD600_0000).then_some(self.word >> 21 & 7)
    }

    /// `adr` and `adrp`: the address formed.
    pub(crate) fn pc_relative(self) -> Option<(bool, u64)> {
        if self.word & 0x1F00_0000 != 0x1000_0000 {
            return None;
        }
        let offset = sign_extend((self.word >> 5 & 0x7FFFF) << 2 | (self.word >> 29 & 3), 21);
        let is_page = self.word >> 31 == 1;
        Some(if is_page {
            (true, (self.addr & !0xFFF).wrapping_add_signed(offset << 12))
        } else {
            (false, self.addr.wrapping_add_signed(offset))
        })
    }

    /// 64-bit `add xd, xn, #imm`: the immediate.
    fn add_immediate(self) -> Option<u64> {
        (self.word & 0xFF00_0000 == 0x9100_0000).then(|| {
            let imm = u64::from(self.word >> 10 & 0xFFF);
            if self.word >> 22 & 1 == 1 { imm << 12 } else { imm }
        })
    }

    /// 64-bit `ldr xt, [xn, #imm]`: the byte offset.
    fn load_offset(self) -> Option<u64> {
        (self.word & 0xFFC0_0000 == 0xF940_0000).then(|| u64::from(self.word >> 10 & 0xFFF) * 8)
    }

    /// 64-bit `ldr xt, [xn], #imm` or `ldr xt, [xn, #imm]!`, which load and move the base, as a
    /// loop over a table of pointers does: whether the base moves before the load, and by how
    /// much.
    fn load_moving_base(self) -> Option<(bool, u64)> {
        (self.word & 0xFFE0_0400 == 0xF840_0400).then(|| (self.word >> 11 & 1 == 1, sign_extend(self.word >> 12 & 0x1FF, 9) as u64))
    }

    /// A load or store of any width at `[xn, #imm]`, the form that reads and writes globals:
    /// the byte offset.
    fn access_offset(self) -> Option<u64> {
        // Bits 29..27 and 25..24 select the unsigned-offset form; the top two bits give the
        // width, which scales the offset. A 128-bit vector register is the one exception.
        let scale = if self.word >> 26 & 1 == 1 && self.word >> 23 & 1 == 1 { 4 } else { self.word >> 30 };
        if self.word & 0x3B00_0000 == 0x3900_0000 {
            return Some(u64::from(self.word >> 10 & 0xFFF) << scale);
        }
        // The forms with a signed nine-bit offset in bytes: unscaled (`ldur`), and the two
        // that also move the base, of which the one that moves it afterwards reads at the base.
        let signed_offset = sign_extend(self.word >> 12 & 0x1FF, 9) as u64;
        match (self.word & 0x3B20_0000 == 0x3800_0000, self.word >> 10 & 3) {
            (true, 0b00 | 0b11) => return Some(signed_offset),
            (true, 0b01) => return Some(0),
            _ => {}
        }
        // A pair of registers loaded or stored at once (`ldp`, `stp`): a signed seven-bit
        // offset scaled by the width of one register.
        let pair_scale = 2 + (self.word >> 30) - u32::from(self.word >> 26 & 1 == 0 && self.word >> 31 == 1);
        let pair_offset = (sign_extend(self.word >> 15 & 0x7F, 7) << pair_scale) as u64;
        match (self.word & 0x3A00_0000 == 0x2800_0000, self.word >> 23 & 3) {
            (true, 0b10 | 0b11) => Some(pair_offset),
            (true, 0b01) => Some(0),
            _ => None,
        }
    }

    /// 64-bit `ldr xt, label`: the address loaded from. Apple's linker rewrites `adrp` and `ldr`
    /// to this when the slot is near enough.
    pub(crate) fn load_literal(self) -> Option<u64> {
        (self.word & 0xFF00_0000 == 0x5800_0000).then(|| self.branch_target(5, 19))
    }

    /// 64-bit `str xt, [sp, #imm]`: the byte offset.
    fn store_to_stack(self) -> Option<u64> {
        (self.word & 0xFFC0_0000 == 0xF900_0000 && self.rn() == 31).then(|| u64::from(self.word >> 10 & 0xFFF) * 8)
    }

    /// `add sp, sp, #imm` / `sub sp, sp, #imm`, or a load or store that updates `sp`.
    fn moves_stack_pointer(self) -> bool {
        let adjusts = self.word & 0x7F00_0000 == 0x1100_0000 && self.rd() == 31 && self.rn() == 31 && self.word >> 31 == 1;
        let is_memory = self.word >> 25 & 0b0101 == 0b0100;
        let is_pair = self.word & 0x3A00_0000 == 0x2800_0000;
        let writes_base = if is_pair { self.word >> 23 & 1 == 1 } else { self.word >> 24 & 1 == 0 && self.word >> 10 & 1 == 1 };
        adjusts || (is_memory && writes_base && self.rn() == 31)
    }

    /// `ldr`/`ldrb`/`ldrh`/`ldrsw`... `[xn, xm, extend]`: `(entry size, signed)`.
    fn indexed_load(self) -> Option<(u64, bool)> {
        // Load/store with register offset; the two `opc` bits select store, zero- or
        // sign-extending load.
        (self.word & 0x3F20_0C00 == 0x3820_0800).then(|| (1u64 << (self.word >> 30), self.word >> 23 & 1 == 1)).filter(|_| {
            self.word >> 22 & 3 != 0
        })
    }

    /// `cmp wn, #imm` / `cmp xn, #imm`: `(register, immediate)`.
    fn compare_immediate(self) -> Option<(usize, u64)> {
        (self.word & 0x7F80_001F == 0x7100_001F).then(|| (self.rn(), u64::from(self.word >> 10 & 0xFFF)))
    }

    /// A vector operation on registers of one shape, such as `mov v0.16b, v11.16b`, or a move
    /// between floating-point registers, such as `fmov d0, d8`: how floating-point arguments
    /// are set up. Neither touches a general register.
    fn writes_vector_only(self) -> bool {
        self.word & 0x9F20_0400 == 0x0E20_0400 || self.word & 0xFF3F_FC00 == 0x1E20_4000
    }

    /// Whether this is a store, or a load into vector registers: a load or store that writes
    /// none of the general registers it names as transferred. The exclusive forms also write
    /// a status register, and do not count.
    fn transfers_without_writing(self) -> bool {
        let is_memory = self.word >> 25 & 0b0101 == 0b0100;
        let is_pair = self.word & 0x3A00_0000 == 0x2800_0000;
        let is_exclusive = self.word & 0x3F00_0000 == 0x0800_0000;
        let is_literal = self.word & 0x3B00_0000 == 0x1800_0000;
        let is_load = is_literal || if is_pair { self.word >> 22 & 1 == 1 } else { self.word >> 22 & 3 != 0 };
        is_memory && !is_exclusive && !(is_load && self.word >> 26 & 1 == 0)
    }

    /// The general registers the instruction reads and writes. Those a call may use are none of
    /// its own, nor those a trap to another exception level may read. Forms of the floating-point
    /// and vector unit are told apart only as far as they move values from or to a general
    /// register.
    pub(crate) fn registers(self) -> Registers {
        // Register 31 is the zero register or the stack pointer.
        let bit = |low: u32| 1u32 << (self.word >> low & 31) & !(1 << 31);
        let (rd, rn, ra, rm) = (bit(0), bit(5), bit(10), bit(16));
        let flag = |at: u32| self.word >> at & 1 == 1;
        // The bits of `reads`, of which the forms of 64 bits read all.
        let sized = |reads: u32, written: u32| Registers { read: reads, wide: if flag(31) { reads } else { 0 }, address: 0, written };
        let narrow = |read: u32, written: u32| Registers { read, written, ..Registers::default() };
        match self.word >> 25 & 0xF {
            // Arithmetic with an immediate.
            0b1000 | 0b1001 => match self.word >> 23 & 7 {
                0 | 1 => narrow(0, rd),
                2..=4 => sized(rn, rd),
                // `movk` keeps the rest of its register.
                5 => narrow(if self.word >> 29 & 3 == 3 { rd } else { 0 }, rd),
                // A bitfield, whose last bit bits 10 to 15 number. `bfm` keeps the rest of its
                // register.
                6 => {
                    let kept = if self.word >> 29 & 3 == 1 { rd } else { 0 };
                    Registers { read: rn | kept, wide: if flag(31) && flag(15) { rn } else { 0 }, address: 0, written: rd }
                }
                _ => sized(rn | rm, rd),
            },
            0b1010 | 0b1011 => {
                if self.word & 0x7E00_0000 == 0x3400_0000 {
                    sized(rd, 0)
                } else if self.word & 0x7E00_0000 == 0x3600_0000 {
                    // `tbz` and `tbnz`, which test a bit of the upper half with bit 31 set.
                    sized(rd, 0)
                } else if self.word & 0xFE00_0000 == 0xD600_0000 {
                    sized(rn, 0)
                } else if self.word & 0xFFF0_0000 == 0xD510_0000 || self.word & 0xFFF8_0000 == 0xD508_0000 {
                    // `msr` and `sys`.
                    sized(rd, 0)
                } else if self.word & 0xFFF0_0000 == 0xD530_0000 {
                    // `mrs`.
                    narrow(0, rd)
                } else if self.word & 0xFFE0_001C == 0xD400_0000 && self.word & 3 != 0 {
                    // `svc`, `hvc` and `smc`, which return in `x0` to `x3`.
                    narrow(0, 0b1111)
                } else {
                    Registers::default()
                }
            }
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.memory_registers(rd, rn, ra, rm),
            // Arithmetic on registers: an operand that is extended is read as far as the
            // extension takes it.
            0b0101 => {
                let extended = self.word & 0x1F20_0000 == 0x0B20_0000 && self.word >> 13 & 3 != 3;
                Registers { read: rn | rm, wide: if !flag(31) { 0 } else if extended { rn } else { rn | rm }, address: 0, written: rd }
            }
            0b1101 if flag(24) => {
                // `madd` and its like; those of `smaddl`'s kind take two halves.
                let halves = self.word >> 21 & 3 == 1;
                Registers { read: rn | rm | ra, wide: if !flag(31) { 0 } else if halves { ra } else { rn | rm | ra }, address: 0, written: rd }
            }
            0b1101 => match self.word >> 21 & 7 {
                // `ccmp`, with a register or an immediate, writes only the flags.
                2 => sized(if flag(11) { rn } else { rn | rm }, 0),
                // One source, where `rm`'s bits are part of the operation. Those that sign or
                // check a pointer read `rd` too.
                6 if flag(30) => sized(rn | if flag(16) { rd } else { 0 }, rd),
                _ => sized(rn | rm, rd),
            },
            _ => {
                if self.word & 0x5F20_FC00 == 0x1E20_0000 {
                    // `fmov`, `scvtf` and `ucvtf` from a general register, and the moves back.
                    if matches!(self.word >> 16 & 7, 2 | 3 | 7) { sized(rn, 0) } else { narrow(0, rd) }
                } else if self.word & 0xBFE0_FC00 == 0x0E00_0C00 || self.word & 0xFFE0_FC00 == 0x4E00_1C00 {
                    // `dup` and `ins`.
                    narrow(rn, 0)
                } else if self.word & 0xBFE0_DC00 == 0x0E00_1C00 || self.word & 0xBFE0_FC00 == 0x0E00_3C00 {
                    // `smov` and `umov`.
                    narrow(0, rd)
                } else {
                    Registers::default()
                }
            }
        }
    }

    /// [`Insn::registers`] of a load or a store.
    fn memory_registers(self, rd: u32, rn: u32, ra: u32, rm: u32) -> Registers {
        let flag = |at: u32| self.word >> at & 1 == 1;
        let (vector, size) = (flag(26), self.word >> 30);
        // The base is an address, and `reads` are read whole where `wide`.
        let access = |reads: u32, wide: bool, written: u32| Registers { read: rn | reads, wide: rn | if wide { reads } else { 0 }, address: rn, written };
        match (self.word >> 27 & 7, flag(24)) {
            // Loads and stores that are exclusive or ordered, and `cas`, whose `rm` is written
            // with a status or with what was there.
            (1, false) if !vector => match (flag(23), flag(22), flag(21)) {
                (true, _, true) => access(rm | rd, size == 3, rm),
                (false, _, true) if size < 2 => access(rm | rm << 1 | rd | rd << 1, flag(30), rm | rm << 1),
                (_, true, pair) => access(0, false, rd | if pair { ra } else { 0 }),
                (ordered, false, pair) => access(rd | if pair { ra } else { 0 }, size == 3, if ordered { 0 } else { rm }),
            },
            // Vectors, which may move the base.
            (1, _) => access(0, false, if flag(23) { rn } else { 0 }),
            // From a literal.
            (3, false) => Registers { written: if vector || size == 3 { 0 } else { rd }, ..Registers::default() },
            // Memory tags, and unscaled loads and stores that are ordered.
            (3, true) if flag(21) => access(rd, true, if flag(10) { rn } else { 0 }),
            (3, true) => if self.word >> 22 & 3 == 0 { access(rd, size == 3, 0) } else { access(0, false, rd) },
            (5, _) => {
                let (pair, base) = (if vector { 0 } else { rd | ra }, if flag(23) { rn } else { 0 });
                if flag(22) { access(0, false, pair | base) } else { access(pair, flag(31), base) }
            }
            (7, scaled) => {
                let form = self.word >> 10 & 3;
                // The atomic operations, such as `ldadd` and `swp`.
                if !scaled && flag(21) && form == 0 && !vector {
                    return access(rm, size == 3, rd);
                }
                let base = if !scaled && !flag(21) && flag(10) { rn } else { 0 };
                let mut used = match self.word >> 22 & 3 {
                    _ if vector => access(0, false, base),
                    0 => access(rd, size == 3, base),
                    // `prfm`.
                    2.. if size == 3 => access(0, false, base),
                    _ => access(0, false, rd | base),
                };
                if !scaled && flag(21) && form == 2 {
                    used.read |= rm;
                    // An index that is not extended.
                    used.wide |= if flag(13) { rm } else { 0 };
                }
                used
            }
            _ => access(0, false, 0),
        }
    }

    /// The offset and size of what a load or store of general registers reads or writes at an
    /// immediate offset from its base: two of them for a pair. None for `ldur` and `stur` and the
    /// forms that move the base, which costs [`crate::arguments::accesses`] an access and gives it
    /// no wrong one.
    pub(crate) fn offsets(self) -> impl Iterator<Item = (i64, u64)> {
        let word = self.word;
        let (first, size, count) = if word & 0x3F00_0000 == 0x3900_0000 {
            let size = 1 << (word >> 30);
            (i64::from(word >> 10 & 0xFFF) * size, size, 1)
        } else if word & 0x3F80_0000 == 0x2900_0000 {
            let size = if word >> 31 == 1 { 8 } else { 4 };
            (i64::from((word << 10) as i32 >> 25) * size, size, 2)
        } else {
            (0, 0, 0)
        };
        (0..count).map(move |index| (first + index * size, size as u64))
    }

    /// `mov xd, xm`, encoded as `orr xd, xzr, xm`.
    pub(crate) fn register_move(self) -> Option<usize> {
        (self.word & 0x7FE0_FFE0 == 0x2A00_03E0).then(|| self.rm())
    }
}

/// The general registers an instruction uses, `x0` in bit 0.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Registers {
    pub(crate) read: u32,
    /// Those read as 64 bits, all of which count.
    pub(crate) wide: u32,
    /// The one that holds the address of a load or a store, before any index.
    pub(crate) address: u32,
    pub(crate) written: u32,
}

/// What a register is known to hold.
#[derive(Clone, Copy, PartialEq, Default, Debug)]
enum Value {
    #[default]
    Unknown,
    /// A page address from `adrp`, awaiting its low bits.
    Page(u64),
    /// A complete address.
    Addr(u64),
    /// A pointer loaded from the slot at this address.
    Slot(u64),
    /// What another pass said the register holds, by a number of its choosing.
    Object(u32),
    /// An index proven to be at most this value by an unsigned bounds check.
    Bounded(u64),
    /// An entry loaded from a jump table.
    Entry { table: u64, size: u8, signed: bool, limit: Option<Limit> },
    /// A jump target formed as `base + (entry << shift)`.
    Target { table: u64, size: u8, signed: bool, limit: Option<Limit>, base: u64, shift: u8 },
}

// A state is copied at every branch that is followed, so its size is part of the analysis time.
const _: () = assert!(size_of::<Value>() == 24);

/// Register contents at one program point.
#[derive(Clone, Copy, Default)]
pub struct State {
    registers: [Value; 32],
    /// Values spilled to the stack, as `(offset from sp, value)`. GCC keeps a hoisted table
    /// address in a stack slot across a loop.
    spills: [(u64, Value); SPILL_SLOTS],
    /// Register and immediate of a `cmp` whose flags the next instruction may branch on.
    compare: Option<(usize, u64)>,
}

impl State {
    fn set(&mut self, register: usize, value: Value) {
        // Register 31 is the zero register or the stack pointer, never a tracked value.
        if register != 31 {
            self.registers[register] = value;
        }
    }

    fn step(&mut self, insn: Insn) {
        self.compare = None;
        // Bits 28 to 25 name the class of an instruction, and every form that is told apart
        // here belongs to one class. Looking only for the forms of the instruction's own class
        // spares most of the tests.
        match insn.word >> 25 & 0xF {
            // Arithmetic with an immediate, and addresses relative to the program counter.
            0b1000 => {
                if let Some(compare) = insn.compare_immediate() {
                    self.compare = Some(compare);
                    return;
                }
                if insn.moves_stack_pointer() {
                    self.spills = Default::default();
                }
                let value = if let Some((is_page, address)) = insn.pc_relative() {
                    if is_page { Value::Page(address) } else { Value::Addr(address) }
                } else if let Some(immediate) = insn.add_immediate() {
                    match self.registers[insn.rn()] {
                        Value::Page(base) | Value::Addr(base) => Value::Addr(base.wrapping_add(immediate)),
                        _ => Value::Unknown,
                    }
                } else {
                    Value::Unknown
                };
                self.set(insn.rd(), value);
            }
            // Branches.
            0b1010 | 0b1011 => {
                if insn.direct().is_some_and(|(is_call, _)| is_call) || insn.register_branch() == Some(1) {
                    // A call may change every caller-saved register.
                    for register in (0..=18).chain([30]) {
                        self.registers[register] = Value::Unknown;
                    }
                    return;
                }
                self.set(insn.rd(), Value::Unknown);
            }
            // Loads and stores.
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.step_memory(insn),
            // Arithmetic on registers.
            0b0101 => {
                let value = if let Some(source) = insn.register_move() {
                    self.registers[source]
                } else if insn.word & 0xFFE0_0000 == 0x8B20_0000 {
                    // `add xd, xn, wm, <extend> #shift`: base plus scaled entry, GCC's dispatch.
                    let signed = insn.word >> 15 & 1 == 1;
                    match (self.registers[insn.rn()], self.registers[insn.rm()]) {
                        (Value::Addr(base), Value::Entry { table, size, signed: loaded_signed, limit }) => {
                            Value::Target { table, size, signed: signed || loaded_signed, limit, base, shift: (insn.word >> 10 & 7) as u8 }
                        }
                        _ => Value::Unknown,
                    }
                } else if insn.word & 0xFF20_0000 == 0x8B00_0000 {
                    // `add xd, xn, xm, lsl #shift`: table address plus entry, Clang's dispatch.
                    let shift = (insn.word >> 10 & 63) as u8;
                    match (self.registers[insn.rn()], self.registers[insn.rm()]) {
                        (Value::Addr(base), Value::Entry { table, size, signed, limit })
                        | (Value::Entry { table, size, signed, limit }, Value::Addr(base))
                            if shift <= 2 =>
                        {
                            Value::Target { table, size, signed, limit, base, shift }
                        }
                        _ => Value::Unknown,
                    }
                } else {
                    Value::Unknown
                };
                self.set(insn.rd(), value);
            }
            // Vector and floating-point operations.
            0b0111 | 0b1111 if insn.writes_vector_only() => {}
            _ => self.set(insn.rd(), Value::Unknown),
        }
    }

    /// [`State::step`] for a load or a store.
    fn step_memory(&mut self, insn: Insn) {
        if let Some(offset) = insn.store_to_stack() {
            // Remember addresses, which are all a later dispatch needs back, and what
            // another pass follows.
            let value = self.registers[insn.rd()];
            let slot = self.spills.iter().position(|(at, _)| *at == offset);
            match (slot, matches!(value, Value::Addr(_) | Value::Object(_))) {
                (Some(slot), _) => self.spills[slot] = (offset, value),
                (None, true) => {
                    self.spills.rotate_right(1);
                    self.spills[0] = (offset, value);
                }
                (None, false) => {}
            }
            return;
        }
        if insn.moves_stack_pointer() {
            self.spills = Default::default();
        }
        if let Some((before, by)) = insn.load_moving_base() {
            let (loaded, moved) = match self.registers[insn.rn()] {
                Value::Addr(base) if insn.rn() != 31 => {
                    let moved = base.wrapping_add(by);
                    (Value::Slot(if before { moved } else { base }), Value::Addr(moved))
                }
                _ => (Value::Unknown, Value::Unknown),
            };
            self.set(insn.rn(), moved);
            self.set(insn.rd(), loaded);
            return;
        }
        let value = if let Some(offset) = insn.load_offset() {
            match self.registers[insn.rn()] {
                _ if insn.rn() == 31 => self.spills.iter().find(|(at, _)| *at == offset).map_or(Value::Unknown, |&(_, value)| value),
                Value::Page(base) | Value::Addr(base) => Value::Slot(base + offset),
                _ => Value::Unknown,
            }
        } else if let Some(slot) = insn.load_literal() {
            Value::Slot(slot)
        } else if let Some((size, signed)) = insn.indexed_load() {
            match self.registers[insn.rn()] {
                Value::Addr(table) => {
                    let limit = match self.registers[insn.rm()] {
                        Value::Bounded(max) => Some(Limit::of(max)),
                        _ => None,
                    };
                    Value::Entry { table, size: size as u8, signed, limit }
                }
                _ => Value::Unknown,
            }
        } else {
            // Other loads and stores: the transfer registers, and the base when it is updated.
            self.set(insn.rd(), Value::Unknown);
            let is_pair = insn.word & 0x3A00_0000 == 0x2800_0000;
            if is_pair {
                self.set((insn.word >> 10 & 31) as usize, Value::Unknown);
            }
            let writes_base = if is_pair { insn.word >> 23 & 1 == 1 } else { insn.word >> 24 & 1 == 0 && insn.word >> 10 & 1 == 1 };
            if writes_base {
                self.set(insn.rn(), Value::Unknown);
            }
            return;
        };
        self.set(insn.rd(), value);
    }
}

fn read_entry(bytes: &[u8], size: u64, signed: bool) -> i64 {
    let mut raw = [0u8; 8];
    raw[..size as usize].copy_from_slice(&bytes[..size as usize]);
    let value = u64::from_le_bytes(raw);
    if signed { sign_extend_64(value, size as u32 * 8) } else { value as i64 }
}

fn sign_extend_64(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Whether the `adr` at `adr` forms the base a jump table's entries count from, which is no
/// function: its code runs straight on into a `br` to that base plus an entry. Clang puts the
/// base at the `adr` itself, GCC right after the `br` or at one of the cases.
fn is_dispatch_base(adr: Insn, image: &Image) -> bool {
    /// The most instructions from the `adr` to its `br`.
    const REACH: usize = 16;
    let Some(bytes) = image.bytes_from(adr.addr + 4) else { return false };
    // One bit per register that holds the base plus something.
    let mut sums = 0u32;
    for &word in bytes.as_chunks::<4>().0.iter().take(REACH) {
        let insn = Insn { word: u32::from_le_bytes(word), addr: 0 };
        match Arm64::flow(&insn, &State::default(), image) {
            // A 64-bit `add` of a shifted or an extended register.
            None if insn.word >> 24 == 0x8B && insn.rn() == adr.rd() => sums |= 1 << insn.rd(),
            None => {}
            Some(flow) => return matches!(flow, Flow::JumpIndirect(_)) && sums >> insn.rn() & 1 != 0,
        }
    }
    false
}

/// Whether the code at `target`, a little before the instruction at `at` that forms its address,
/// runs on into that instruction with no branch but calls: then the address is the code's own
/// position, as the Linux kernel's `_THIS_IP_` takes, and no function's.
fn runs_into(target: u64, at: u64, image: &Image) -> bool {
    /// The most bytes back such a label lies.
    const REACH: u64 = 128;
    if target >= at || at - target > REACH {
        return false;
    }
    let Some(bytes) = image.bytes_from(target).and_then(|bytes| bytes.get(..(at - target) as usize)) else { return false };
    bytes.as_chunks::<4>().0.iter().all(|&word| {
        let insn = Insn { word: u32::from_le_bytes(word), addr: 0 };
        matches!(Arm64::flow(&insn, &State::default(), image), None | Some(Flow::Call(_) | Flow::CallIndirect(_)))
    })
}

pub struct Arm64;

impl Arch for Arm64 {
    type Insn = Insn;
    type State = State;

    /// GCC packs AArch64 functions back to back at instruction alignment unless tuned for a
    /// specific core, so alignment says nothing about where a function starts.
    const FUNCTION_ALIGN: u64 = 4;
    const ALIGNMENT_IS_EVIDENCE: bool = false;

    fn decode<'a>(_: &'a Image, bytes: &'a [u8], addr: u64) -> impl Iterator<Item = Decoded<Insn>> + 'a {
        bytes.as_chunks::<4>().0.iter().zip((addr..).step_by(4)).map(|(chunk, addr)| {
            let word = u32::from_le_bytes(*chunk);
            Decoded { addr, len: 4, insn: Some(Insn { word, addr }) }
        })
    }

    /// The bytes, the address they are loaded at, the offset to decode at next, and the
    /// instruction decoded last.
    type Decoder<'a> = (&'a [u8], u64, usize, Insn);

    fn decoder<'a>(_: &'a Image, bytes: &'a [u8], addr: u64) -> Self::Decoder<'a> {
        let mut decoder = (bytes, addr, 0, Insn { word: 0, addr });
        Self::seek(&mut decoder, 0);
        decoder
    }

    /// No instruction starts off a word, so from there the decoder has none to give, as at the
    /// end of its bytes. From a word it stays on words.
    fn seek(decoder: &mut Self::Decoder<'_>, offset: usize) {
        decoder.2 = if (decoder.1 + offset as u64).is_multiple_of(4) { offset } else { decoder.0.len() };
    }

    fn decode_next<'d>((bytes, base, offset, insn): &'d mut Self::Decoder<'_>) -> Option<Decoded<&'d Insn>> {
        let word = u32::from_le_bytes(bytes.get(*offset..*offset + 4)?.try_into().unwrap());
        *insn = Insn { word, addr: *base + *offset as u64 };
        *offset += 4;
        Some(Decoded { addr: insn.addr, len: 4, insn: Some(&*insn) })
    }

    fn flow(insn: &Insn, state: &State, _: &Image) -> Option<Flow> {
        let slot = |register: usize| match state.registers[register] {
            Value::Slot(slot) => Some(slot),
            _ => None,
        };
        if let Some((is_call, target)) = insn.direct() {
            Some(if is_call { Flow::Call(target) } else { Flow::Jump(target) })
        } else if let Some(target) = insn.conditional() {
            Some(Flow::Branch(target))
        } else if let Some(operation) = insn.register_branch() {
            Some(match operation {
                0 => Flow::JumpIndirect(slot(insn.rn())),
                1 => Flow::CallIndirect(slot(insn.rn())),
                _ => Flow::Return,
            })
        } else {
            // `brk`, and `udf` with a non-zero immediate. An all-zero word is padding.
            let traps = insn.word & 0xFFE0_001F == 0xD420_0000 || (insn.word >> 16 == 0 && insn.word != 0);
            traps.then_some(Flow::Halt)
        }
    }

    fn address_taken(insn: &Insn, state: &State, _: &Image) -> Option<u64> {
        match insn.pc_relative() {
            Some((false, address)) => Some(address),
            Some((true, _)) => None,
            None => match (insn.add_immediate(), state.registers[insn.rn()]) {
                (Some(immediate), Value::Page(page)) => Some(page + immediate),
                _ => None,
            },
        }
    }

    /// Of `adr`, and of `adrp` with each `add` to its register soon after, up to where the
    /// register is written again.
    fn formed_addresses(image: &Image) -> Vec<u64> {
        /// How many instructions after an `adrp` its `add` is looked for.
        const NEAR: usize = 64;
        /// How many instructions are asked at once whether any is an `adr` or an `adrp`, which
        /// the compiler makes vector code of.
        const BLOCK: usize = 8;
        let mut formed = Vec::new();
        for section in image.sections.iter().filter(|section| section.executable) {
            let words = section.data.as_chunks::<4>().0;
            let insn = |at: usize| Insn { word: u32::from_le_bytes(words[at]), addr: section.addr + 4 * at as u64 };
            let (blocks, rest) = words.as_chunks::<BLOCK>();
            let near = blocks.iter().enumerate().filter(|(_, block)| block.iter().fold(false, |any, word| any | (u32::from_le_bytes(*word) & 0x1F00_0000 == 0x1000_0000)));
            let near = near.map(|(block, _)| block * BLOCK..(block + 1) * BLOCK).chain(std::iter::once(words.len() - rest.len()..words.len()));
            for block in near {
                for at in block {
                    let Some((is_page, address)) = insn(at).pc_relative() else { continue };
                    if !is_page {
                        formed.push(address);
                        continue;
                    }
                    let register = (insn(at).word & 31) as usize;
                    for next in (at + 1..words.len()).take(NEAR).map(insn) {
                        if let Some(immediate) = next.add_immediate().filter(|_| next.rn() == register) {
                            formed.push(address.wrapping_add(immediate));
                        }
                        // Most forms write the register in the low bits. One that does not only
                        // ends a guess.
                        if (next.word & 31) as usize == register {
                            break;
                        }
                    }
                }
            }
        }
        formed.sort_unstable();
        formed.dedup();
        formed
    }

    /// `adr` forms the address of any byte, but only one on a word can be code.
    fn code_pointer(_: &Image, target: u64) -> bool {
        target.is_multiple_of(4)
    }

    /// A jump table's base, or the code's own position.
    fn takes_label(insn: &Insn, target: u64, image: &Image) -> bool {
        matches!(insn.pc_relative(), Some((false, _))) && is_dispatch_base(*insn, image) || runs_into(target, insn.addr, image)
    }

    fn memory_reference(insn: &Insn, state: &State) -> Option<u64> {
        // The register first: few hold an address, and the form takes longer to tell.
        if let Value::Page(base) | Value::Addr(base) = state.registers[insn.rn()]
            && insn.rn() != 31
            && let Some(offset) = insn.access_offset()
        {
            return Some(base.wrapping_add(offset));
        }
        insn.load_literal()
    }

    fn offset_address(insn: &Insn, state: &State) -> Option<u64> {
        match (insn.add_immediate(), state.registers[insn.rn()]) {
            (Some(immediate), Value::Addr(base)) => Some(base + immediate),
            _ => None,
        }
    }

    fn through_pointer(insn: &Insn, state: &State) -> Option<(u64, u64, bool)> {
        let Value::Slot(slot) = state.registers[insn.rn()] else { return None };
        match (insn.access_offset(), insn.add_immediate()) {
            (Some(offset), _) if insn.rn() != 31 => Some((slot, offset, true)),
            (None, Some(offset)) => Some((slot, offset, false)),
            _ => None,
        }
    }

    fn argument_slot(state: &State, index: usize) -> Option<u64> {
        match state.registers[index] {
            Value::Slot(slot) => Some(slot),
            _ => None,
        }
    }

    fn argument_object(state: &State, index: usize) -> Option<u32> {
        match state.registers[index] {
            Value::Object(object) => Some(object),
            _ => None,
        }
    }

    fn set_argument_object(state: &mut State, index: usize, object: u32) {
        state.registers[index] = Value::Object(object);
    }

    /// The general step takes every load and store to write the registers it transfers. A
    /// store writes none, and a function opens by storing the very registers an object is
    /// kept in across calls.
    fn step_following(state: &mut State, insn: &Insn) {
        let transferred = [insn.rd(), (insn.word >> 10 & 31) as usize];
        let before = transferred.map(|register| state.registers[register]);
        state.step(*insn);
        if insn.transfers_without_writing() {
            for (register, value) in transferred.into_iter().zip(before) {
                if matches!(value, Value::Object(_)) {
                    state.registers[register] = value;
                }
            }
        }
    }

    /// Swift's calling convention keeps `self` in `x20`, which the callee saves for C.
    fn set_self_object(state: &mut State, object: u32) {
        state.registers[20] = Value::Object(object);
    }

    /// A result comes back in `x0`, which is also where the first argument goes.
    fn set_result_object(state: &mut State, object: u32) {
        state.registers[0] = Value::Object(object);
    }

    fn is_padding(insn: &Insn) -> bool {
        insn.word == NOP || insn.word == 0
    }

    fn is_entry_marker(insn: &Insn) -> bool {
        matches!(insn.word, BTI_C | BTI_JC | PACIASP | PACIBSP)
    }

    /// The unwinder enters a landing pad with the exception object in `x0`, and with branch
    /// protection the pad opens with `bti j`. A function entry never does either first.
    fn opens_landing_pad(insn: &Insn) -> bool {
        insn.word == BTI_J || insn.register_move() == Some(0)
    }

    fn takes_variable_arguments(insns: &[Insn]) -> bool {
        // The last vector register that carries an argument is stored to the stack, alone or
        // as the second of a pair, which nothing but saving the arguments does at an entry.
        let stores_q7 = |insn: &Insn| {
            let single = insn.word & 0x3B00_0000 == 0x3900_0000 && insn.rd() == 7;
            let pair = insn.word & 0x3A00_0000 == 0x2800_0000 && insn.second() == 7;
            insn.word >> 26 & 1 == 1 && (single || pair)
        };
        // Code that reads no float from them saves the general registers alone, and keeps the address
        // past the last. A parameter that is spilled has none of its slot's end.
        let slot_of = |insn: &Insn, register: usize| {
            if insn.word & 0xFFC0_0000 == 0xF900_0000 {
                (insn.rd() == register).then(|| u64::from(insn.word >> 10 & 0xFFF) * 8)
            } else if insn.word & 0xFFE0_0000 == 0xA900_0000 {
                let slot = u64::from(insn.word >> 15 & 0x3F) * 8;
                if insn.rd() == register { Some(slot) } else { (insn.second() == register).then_some(slot + 8) }
            } else {
                None
            }
        };
        let stores_to_stack = || insns.iter().filter(|insn| insn.word & 0x0A40_03E0 == 0x0800_03E0);
        let saves_general = |last: u64| {
            // Registers that hold an address in the frame, by how far above `sp` it is.
            let mut frame = [None; 32];
            frame[31] = Some(0);
            stores_to_stack().find_map(|insn| slot_of(insn, 6)).is_some_and(|slot| slot + 8 == last)
                && insns.iter().any(|insn| {
                    let taken = insn.add_immediate().and_then(|offset| Some(frame[insn.rn()]? + offset));
                    if taken.is_some() && insn.rd() != 31 {
                        frame[insn.rd()] = taken;
                    }
                    taken == Some(last + 8)
                })
        };
        let mut last = None;
        for insn in stores_to_stack() {
            if stores_q7(insn) {
                return true;
            }
            last = last.or_else(|| slot_of(insn, 7));
        }
        last.is_some_and(saves_general)
    }

    fn field_use(insn: &Insn) -> Option<(u64, FieldUse)> {
        // Not from the stack pointer or the frame pointer, which reach the function's own variables.
        let offset = insn.access_offset().filter(|_| !matches!(insn.rn(), 29 | 31))?;
        // Bit 22 tells a load from a store, in the single and in the paired forms alike.
        Some((offset, if insn.word >> 22 & 1 == 1 { FieldUse::Read } else { FieldUse::Write }))
    }

    fn step(state: &mut State, insn: &Insn) {
        state.step(*insn);
    }

    fn branch(fallthrough: &mut State, insn: &Insn) -> State {
        let compare = fallthrough.compare.take();
        let mut taken = *fallthrough;
        // Only `b.cond` reads the flags of the compare.
        if let (Some((register, immediate)), true) = (compare, insn.word & 0xFF00_0000 == 0x5400_0000) {
            match insn.word & 0xF {
                // hi: falling through means index <= immediate.
                8 => fallthrough.set(register, Value::Bounded(immediate)),
                // ls: taken means index <= immediate.
                9 => taken.set(register, Value::Bounded(immediate)),
                // hs / lo: the strict forms.
                2 if immediate > 0 => fallthrough.set(register, Value::Bounded(immediate - 1)),
                3 if immediate > 0 => taken.set(register, Value::Bounded(immediate - 1)),
                _ => {}
            }
        }
        taken
    }

    fn after_jump(mut state: State, jump: &Insn) -> State {
        state.compare = None;
        state.set(jump.rn(), Value::Unknown);
        state
    }

    fn resolve_table(
        state: &State,
        image: &Image,
        pointer_slots: &FxHashMap<u64, u64>,
        jump: &Insn,
        is_target: &dyn Fn(u64) -> bool,
        _is_code: &dyn Fn(u64) -> bool,
    ) -> Option<Table> {
        let (table, size, signed, limit, base, shift) = match state.registers[jump.rn()] {
            Value::Target { table, size, signed, limit, base, shift } => (table, u64::from(size), signed, limit, base, shift),
            // A 64-bit entry jumped to as it is: a table of absolute code pointers, as computed
            // goto uses. It runs for as long as consecutive slots hold relocated code pointers.
            Value::Entry { table, size: 8, .. } => {
                let entries: Vec<u64> = (0..MAX_ENTRIES as u64)
                    .map_while(|i| pointer_slots.get(&(table + 8 * i)).copied())
                    .take_while(|&target| is_target(target))
                    .collect();
                return (!entries.is_empty()).then_some(Table { address: table, entry_size: 8, entries, bounded: true, inline_end: None });
            }
            _ => return None,
        };
        let bytes = image.bytes_from(table)?;
        let mut entries = Vec::new();
        for entry in bytes.chunks_exact(size as usize).take(Limit::entries(limit)) {
            let target = base.wrapping_add_signed(read_entry(entry, size, signed) << shift);
            if !is_target(target) {
                // A bounded table with an impossible entry is a misread, not a short table.
                if limit.is_some() {
                    return None;
                }
                break;
            }
            entries.push(target);
        }
        (!entries.is_empty()).then_some(Table { address: table, entry_size: size, entries, bounded: limit.is_some(), inline_end: None })
    }

    fn marked_jump_target(image: &Image, target: u64) -> Option<bool> {
        if !image.branch_targets_marked {
            return None;
        }
        let word = image.bytes_from(target)?.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))?;
        Some(matches!(word, BTI_J | BTI_JC))
    }

    /// A stub loads the address in an import slot and jumps to it. ELF's is `adrp x16, page;
    /// ldr x17, [x16, #offset]; add x16, ...; br x17`, optionally after `bti c`; Mach-O's is
    /// `adrp x16, page; ldr x16, [x16, #offset]; br x16`, with a pointer-authenticating form,
    /// and one that loads a selector first to send an Objective-C message.
    fn plt_stubs(image: &Image) -> FxHashMap<u64, u64> {
        let mut stubs = FxHashMap::default();
        for section in image.sections.iter().filter(|s| s.is_stubs()) {
            let mut state = State::default();
            let mut stub_start = None;
            for decoded in Self::decode(image, &section.data, section.addr) {
                let Some(insn) = decoded.insn else { continue };
                // Padding and traps separate stubs.
                if insn.word == NOP || Self::flow(&insn, &state, image) == Some(Flow::Halt) {
                    continue;
                }
                let start = *stub_start.get_or_insert(decoded.addr);
                if insn.register_branch().is_none() && insn.direct().is_none() {
                    state.step(insn);
                    continue;
                }
                if let (Some(0), Value::Slot(slot)) = (insn.register_branch(), state.registers[insn.rn()]) && image.import_slots.contains_key(&slot) {
                    stubs.insert(start, slot);
                }
                (state, stub_start) = (State::default(), None);
            }
        }
        stubs
    }
}

/// `[start, end)` of the data among the code that the file's mapping symbols mark, sorted: from
/// each `$d` to the next mapping symbol in its section, `$x` for code, or to the section's end.
/// A `$d` and a `$x` at one address mark no data: LLVM emits both for `.space 0` among code.
pub(crate) fn marked_data(file: &object::File) -> Vec<(u64, u64)> {
    use object::{Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};
    // The code sections by index. A mark outside its section would mark another section's bytes.
    let mut code_sections: Vec<Option<std::ops::RangeInclusive<u64>>> = Vec::new();
    for section in file.sections().filter(|section| section.kind() == SectionKind::Text) {
        code_sections.resize(code_sections.len().max(section.index().0 + 1), None);
        code_sections[section.index().0] = Some(section.address()..=section.address().saturating_add(section.size()));
    }
    // `(section, address, is code)`, so that at one address a `$d` sorts before what closes it.
    let mut marks: Vec<(usize, u64, bool)> = file
        .symbols()
        // A mapping symbol has no type.
        .filter(|symbol| symbol.kind() == SymbolKind::Unknown)
        .filter_map(|symbol| {
            let code = match symbol.name_bytes().ok()? {
                [b'$', b'd'] | [b'$', b'd', b'.', ..] => false,
                [b'$', b'x'] | [b'$', b'x', b'.', ..] => true,
                _ => return None,
            };
            let index = symbol.section_index()?;
            let section = code_sections.get(index.0)?.as_ref()?;
            section.contains(&symbol.address()).then_some((index.0, symbol.address(), code))
        })
        .chain(file.sections().filter(|section| section.kind() == SectionKind::Text).map(|section| (section.index().0, section.address().saturating_add(section.size()), true)))
        .collect();
    marks.sort_unstable();
    let mut data: Vec<(u64, u64)> =
        marks.windows(2).filter(|pair| pair[0].0 == pair[1].0 && !pair[0].2 && pair[0].1 < pair[1].1).map(|pair| (pair[0].1, pair[1].1)).collect();
    data.sort_unstable();
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_number_of_arguments_is_told_by_the_address_past_the_save_area() {
        let takes = |words: &[u32]| {
            let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image::bare(String::new(), crate::image::Format::Elf, crate::image::Machine::Aarch64, 0, Vec::new());
            let insns: Vec<Insn> = Arm64::decode(&image, &bytes, 0).filter_map(|decoded| decoded.insn).collect();
            Arm64::takes_variable_arguments(&insns)
        };
        // sub sp, #0x60; stp x6, x7, [sp, #0x40]; add x8, sp, #0x50
        assert!(takes(&[0xD101_83FF, 0xA904_1FE6, 0x9101_43E8]));
        // The same with str x6 and str x7, and the address off add x29, sp, #0x10.
        assert!(takes(&[0xD101_83FF, 0x9100_43FD, 0xF900_23E6, 0xF900_27E7, 0x9101_03A8]));
        // Two parameters that are spilled, next to the address of something else.
        assert!(!takes(&[0xD101_83FF, 0xA904_1FE6, 0x9101_63E8]));
        // x7 alone, next to the address of a local: str x7, [sp]; add x0, sp, #8.
        assert!(!takes(&[0xD101_83FF, 0xF900_03E7, 0x9100_23E0]));
    }

    #[test]
    fn each_entry_of_a_cfi_jump_table_reaches_a_function() {
        let words = [
            // 0x4000: three entries, of which something points at the first: b 0x400c; b 0x4014;
            // b 0x4024.
            0x1400_0003, 0x1400_0004, 0x1400_0007,
            // 0x400c: mov w0, #1; ret.
            0x5280_0020, 0xD65F_03C0,
            // 0x4014, which ends in a call that never returns: cbz w0, 0x4020; mov w0, #2; ret;
            // bl 0x402c.
            0x3400_0060, 0x5280_0040, 0xD65F_03C0, 0x9400_0003,
            // 0x4024: bl 0x4034; ret.
            0x9400_0004, 0xD65F_03C0,
            // 0x402c: brk #0; nop.
            0xD420_0000, 0xD503_201F,
            // 0x4034, which is called but not pointed at, so that its second jump starts no
            // function: b 0x400c; b 0x4014.
            0x17FF_FFF6, 0x17FF_FFF7,
        ];
        assert_eq!(starts(&analyze(&words, &[])), [0x4000, 0x4004, 0x4008, 0x400c, 0x4014, 0x4024, 0x402c, 0x4034]);
    }

    #[test]
    fn a_load_through_a_page_address_refers_to_the_global() {
        // 0x4000: adrp x0, 0x5000; ldr w1, [x0, #0x10]
        let code: Vec<u8> = [0xB000_0000u32, 0xB940_1001].iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut state = State::default();
        let mut referred = Vec::new();
        let image = Image::bare(String::new(), crate::image::Format::Elf, crate::image::Machine::Aarch64, 0x4000, Vec::new());
        for decoded in Arm64::decode(&image, &code, 0x4000) {
            let insn = decoded.insn.unwrap();
            referred.push(Arm64::memory_reference(&insn, &state));
            Arm64::step(&mut state, &insn);
        }
        assert_eq!(referred, [None, Some(0x5010)]);
    }

    #[test]
    fn a_cold_part_before_the_first_function_of_a_section_is_followed() {
        let words = [
            // 0x4000, the cold part: bl 0x4018.
            0x9400_0006,
            // 0x4004, which reaches it, and code outside the image: cbz w0, 0x4000; b 0x3ff8.
            0x34FF_FFE0, 0x17FF_FFFC,
            // 0x400c, a caller of that: bl 0x4004; ret; nop.
            0x97FF_FFFE, 0xD65F_03C0, 0xD503_201F,
            // 0x4018: b 0x4018.
            0x1400_0000,
        ];
        let analysis = analyze_from(0x4004, &words, &[0x400c]);
        assert_eq!(analysis.noreturn_calls, [0x4000]);
        assert_eq!(analysis.functions[0].ranges, [(0x4004, 0x400c), (0x4000, 0x4004)]);
    }

    #[test]
    fn a_cold_part_behind_the_function_the_loader_calls_first_is_followed() {
        let section = |name: &str, addr: u64, words: &[u32]| {
            let data = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            crate::image::Section { name: name.into(), addr, data, file_offset: None, executable: true, writable: false }
        };
        // `DT_FINI`, alone in its section: bl 0x400c; ret.
        let alone = section(".fini", 0x3000, &[0x9400_0403, 0xD65F_03C0]);
        let words = [
            // 0x4000, `DT_INIT`, which never returns: mov w0, #1; bl 0x4018.
            0x5280_0020, 0x9400_0005,
            // 0x4008, the cold part of the next function: bl 0x4018.
            0x9400_0004,
            // 0x400c: cbz w0, 0x4008; ret; nop.
            0x34FF_FFE0, 0xD65F_03C0, 0xD503_201F,
            // 0x4018: b 0x4018.
            0x1400_0000,
        ];
        let sections = vec![alone, section(".text", 0x4000, &words)];
        let mut image = Image::bare(String::new(), crate::image::Format::Elf, crate::image::Machine::Aarch64, 0x400c, sections);
        image.init_and_fini = vec![0x4000, 0x3000];
        let analysis = crate::analyze(&image);
        assert_eq!(analysis.functions[0].ranges, [(0x400c, 0x4014), (0x4008, 0x400c)]);
        assert_eq!(analysis.calls.iter().map(|call| call.at).collect::<Vec<_>>(), [0x4004, 0x4008]);
    }

    #[test]
    fn a_jump_tables_base_starts_no_function() {
        let words: [u32; 29] = [
            // 0x4000, with the base after the `br`, as GCC may put it: cmp w0, #2; b.hi 0x4028;
            // adr x1, 0x4018; ldrb w0, [x2, w0, uxtw]; add x0, x1, w0, sxtb #2; br x0; the cases.
            0x7100_081F, 0x5400_0128, 0x1000_0081, 0x3860_4840, 0x8B20_8820, 0xD61F_0000,
            0x5280_0020, 0xD65F_03C0, 0x5280_0040, 0xD65F_03C0, 0x5280_0060, 0xD65F_03C0,
            // 0x4030, with the base at the `adr`, as clang puts it: mov w8, w0; adr x10, 0x4034;
            // ldrsw x11, [x2, x8, lsl #2]; add x10, x10, x11, lsl #2; br x10; a case.
            0x2A00_03E8, 0x1000_000A, 0xB8A8_784B, 0x8B0B_094A, 0xD61F_0140, 0x5280_0080, 0xD65F_03C0,
            // 0x404c, with the base at a case, as GCC may put it: cbz w0, 0x4058; the case;
            // adr x1, 0x4050; ldrb w0, [x2, w0, uxtw]; add x0, x1, w0, sxtb #2; br x0.
            0x3400_0060, 0x5280_00A0, 0xD65F_03C0, 0x10FF_FFC1, 0x3860_4840, 0x8B20_8820, 0xD61F_0000,
            // 0x4068, which passes a function on, and that function at 0x4070:
            // adr x0, 0x4070; br x1; ret.
            0x1000_0040, 0xD61F_0020, 0xD65F_03C0,
        ];
        let analysis = analyze(&words, &[0x4030, 0x404c, 0x4068]);
        assert_eq!(starts(&analysis), [0x4000, 0x4030, 0x404c, 0x4068, 0x4070]);
        // Each base is still an address its `adr` takes.
        assert_eq!(references(&analysis), [(0x4008, 0x4018), (0x4034, 0x4034), (0x4058, 0x4050), (0x4068, 0x4070)]);
    }

    #[test]
    fn the_jump_of_a_marked_stub_reaches_a_function_and_one_into_a_loop_does_not() {
        let words = [
            // 0x4000, which passes the stub on in a call that code follows: adr x0, 0x4008; blr x1.
            0x1000_0040, 0xD63F_0020,
            // 0x4008, the stub: bti c; b 0x4024.
            0xD503_245F, 0x1400_0006,
            // 0x4010, which enters its loop at the test: bti c; b 0x401c; sub w0, w0, #1;
            // cbnz w0, 0x4018; ret.
            0xD503_245F, 0x1400_0002, 0x5100_0400, 0x35FF_FFE0, 0xD65F_03C0,
            // 0x4024: paciasp; mov w0, #1; ret.
            0xD503_233F, 0x5280_0020, 0xD65F_03C0,
        ];
        assert_eq!(starts(&analyze(&words, &[0x4010])), [0x4000, 0x4008, 0x4010, 0x4024]);
    }

    #[test]
    fn the_address_of_code_that_runs_on_into_the_taker_starts_no_function() {
        let words = [
            // 0x4000, as clang builds `_THIS_IP_`: stp x29, x30, [sp, #-16]!; bl 0x4020;
            // mov w1, #7; adrp x0, 0x4000; add x0, x0, #8; bl 0x4024; ldp x29, x30, [sp], #16; ret.
            0xA9BF_7BFD, 0x9400_0007, 0x5280_00E1, 0x9000_0000, 0x9100_2000, 0x9400_0004, 0xA8C1_7BFD, 0xD65F_03C0,
            // 0x4020 and 0x4024: ret.
            0xD65F_03C0, 0xD65F_03C0,
        ];
        let analysis = analyze(&words, &[]);
        assert_eq!(starts(&analysis), [0x4000, 0x4020, 0x4024]);
        assert_eq!(references(&analysis), [(0x4010, 0x4008)]);
    }

    /// recore's analysis of `words` of code at 0x4000, entered there and at `exports`.
    fn analyze(words: &[u32], exports: &[u64]) -> crate::report::Analysis {
        analyze_from(0x4000, words, exports)
    }

    fn analyze_from(entry: u64, words: &[u32], exports: &[u64]) -> crate::report::Analysis {
        let data = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let text = crate::image::Section { name: ".text".into(), addr: 0x4000, data, file_offset: None, executable: true, writable: false };
        let mut image = Image::bare(String::new(), crate::image::Format::Elf, crate::image::Machine::Aarch64, entry, vec![text]);
        image.exports.extend(exports);
        crate::analyze(&image)
    }

    fn starts(analysis: &crate::report::Analysis) -> Vec<u64> {
        analysis.functions.iter().map(|function| function.addr).collect()
    }

    /// `(instruction, address)` of each address the code takes.
    fn references(analysis: &crate::report::Analysis) -> Vec<(u64, u64)> {
        analysis.data_refs.iter().map(|reference| (reference.from, reference.to)).collect()
    }

    #[test]
    fn offsets_of_the_other_addressing_forms_are_read() {
        let offset = |word: u32| Insn { word, addr: 0 }.access_offset().map(|offset| offset as i64);
        // ldur x0, [x1, #-0x8]; ldr x0, [x1], #0x8; strb w1, [x3, #-0x1]!
        assert_eq!([offset(0xF85F_8020), offset(0xF840_8420), offset(0x381F_FC61)], [Some(-8), Some(0), Some(-1)]);
        // stp xzr, xzr, [x3, #0x10]; stp wzr, wzr, [x19, #0x4]; stp q21, q21, [x24, #0xc0]
        assert_eq!([offset(0xA901_7C7F), offset(0x2900_FE7F), offset(0xAD06_5715)], [Some(0x10), Some(4), Some(0xc0)]);
        // add x1, x1, #0x20 reads nothing.
        assert_eq!(offset(0x9100_8021), None);
    }
}
