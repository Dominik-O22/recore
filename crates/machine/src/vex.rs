//! The AVX and AVX2 instructions, most of them on integers, that the x86 processor specification leaves as named
//! processor operations, `vpshufb_avx` on 16 bytes and `vpshufb_avx2` on 32. Most do on each 16
//! bytes what the SSE instruction does, with the operands as in the assembly but for the
//! destination: `dest = name(first, second, imm)`.

use crate::ops::{mask, signed};
use crate::packed;
use crate::sse::{self, join, lane_of, lanewise};
use crate::wide::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// The SSE operation on each 16 bytes, which takes the destination's old value first.
    Sse(sse::Op),
    /// One that reads only a source and an immediate.
    SseOfSource(sse::Op),
    /// `vpmovzx` and `vpmovsx`, whose lanes come from the source in a row, not from each half.
    Widen { from: usize, to: usize, signed: bool },
    /// Doubles from the low doublewords, in a row as in `Widen`.
    IntsToDoubles,
    And,
    AndNot,
    Or,
    Move,
    Add(usize),
    Sub(usize),
    MulLowWords,
    /// `vpmuludq`: products of the even doublewords, as quadwords.
    MulEvenUnsigned,
    Equal(usize),
    Greater(usize),
    /// Lanes of `width` bytes shifted by the low quadword of the second operand, in both halves.
    Shift { by: Shift, width: usize },
    /// Doublewords each shifted by the second operand's.
    ShiftEach(Shift),
    /// Each 16 bytes shifted by a count of bytes.
    ShiftBytes { left: bool },
    Align,
    ShuffleDwords,
    /// The lanes of the low or `high` half of each 16 bytes, those of the two operands in turn.
    Unpack { width: usize, high: bool },
    BlendDwords,
    // The three below move lanes from one half of the register to the other.
    PermuteQuads,
    PermuteDwords,
    PermuteHalves,
    /// The first operand with the second in one of its lanes, of this many bytes, which the third
    /// picks.
    Insert(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Left,
    Right,
    Arithmetic,
}

impl Op {
    /// The operation the specification calls `name`, if it is one of these.
    pub fn parse(name: &str) -> Option<Op> {
        let name = name.strip_prefix('v')?;
        let name = name.strip_suffix("_avx").or_else(|| name.strip_suffix("_avx2"))?;
        let width = match name.as_bytes().last()? {
            b'b' => 1,
            b'w' => 2,
            b'd' => 4,
            _ => 8,
        };
        Some(match name {
            "pand" => Op::And,
            "pandn" => Op::AndNot,
            "por" => Op::Or,
            "movntdq" => Op::Move,
            "cvtdq2pd" => Op::IntsToDoubles,
            "paddb" | "paddw" | "paddd" | "paddq" => Op::Add(width),
            "psubb" | "psubw" | "psubd" | "psubq" => Op::Sub(width),
            "pmullw" => Op::MulLowWords,
            "pmuludq" => Op::MulEvenUnsigned,
            "pcmpeqb" | "pcmpeqw" | "pcmpeqd" | "pcmpeqq" => Op::Equal(width),
            "pcmpgtb" | "pcmpgtw" | "pcmpgtd" | "pcmpgtq" => Op::Greater(width),
            "psllw" | "pslld" | "psllq" => Op::Shift { by: Shift::Left, width },
            "psrlw" | "psrld" | "psrlq" => Op::Shift { by: Shift::Right, width },
            "psraw" | "psrad" => Op::Shift { by: Shift::Arithmetic, width },
            "psllvd" => Op::ShiftEach(Shift::Left),
            "psrlvd" => Op::ShiftEach(Shift::Right),
            "psravd" => Op::ShiftEach(Shift::Arithmetic),
            "pslldq" => Op::ShiftBytes { left: true },
            "psrldq" => Op::ShiftBytes { left: false },
            "palignr" => Op::Align,
            "pshufd" => Op::ShuffleDwords,
            "punpcklbw" => Op::Unpack { width: 1, high: false },
            "punpcklwd" => Op::Unpack { width: 2, high: false },
            "punpckldq" => Op::Unpack { width: 4, high: false },
            "punpcklqdq" => Op::Unpack { width: 8, high: false },
            "punpckhbw" => Op::Unpack { width: 1, high: true },
            "punpckhwd" => Op::Unpack { width: 2, high: true },
            "punpckhdq" => Op::Unpack { width: 4, high: true },
            "punpckhqdq" => Op::Unpack { width: 8, high: true },
            "pblendd" => Op::BlendDwords,
            "permq" => Op::PermuteQuads,
            "permd" => Op::PermuteDwords,
            "perm2i128" => Op::PermuteHalves,
            _ => match sse::Op::parse(name)? {
                sse::Op::Widen { from, to, signed } => Op::Widen { from, to, signed },
                op @ (sse::Op::ShuffleWords(_) | sse::Op::Lanes(sse::Lane::Abs, _)) => Op::SseOfSource(op),
                op @ (sse::Op::Lanes(..) | sse::Op::MaddWords | sse::Op::MaddBytes | sse::Op::MulEven | sse::Op::SumOfDifferences | sse::Op::Pack { .. } | sse::Op::ShuffleBytes | sse::Op::BlendWords | sse::Op::BlendBytes | sse::Op::Horizontal { .. }) => Op::Sse(op),
                op @ sse::Op::Packed(packed::Op::Sse { lane: packed::Lane::Round, scalar: true, .. }) => Op::Sse(op),
                // The others take operands of their own in the VEX form.
                _ => return None,
            },
        })
    }

    /// What the operation leaves in a destination of `size` bytes.
    pub fn run(self, size: usize, inputs: &[Value]) -> Value {
        let input = |index: usize| inputs.get(index).copied().unwrap_or([0; 64]);
        let (a, b, c) = (input(0), input(1), input(2));
        let mut result = [0; 64];
        for (half, out) in result.as_chunks_mut().0.iter_mut().enumerate().take(size.div_ceil(16)) {
            *out = self.half(half, &a, &b, &c).to_le_bytes();
        }
        result[size.min(64)..].fill(0);
        result
    }

    /// The 16 bytes of the result at `half`.
    fn half(self, half: usize, a: &Value, b: &Value, c: &Value) -> u128 {
        let (x, y) = (part(a, 16 * half), part(b, 16 * half));
        match self {
            // An immediate comes as a value of its own, the same for each half.
            Op::Sse(op @ sse::Op::BlendWords) => op.run(16, &[x, y, imm(c) as u128]),
            Op::Sse(op) => op.run(16, &[x, y, part(c, 16 * half)]),
            Op::SseOfSource(op) => op.run(16, &[0, x, imm(b) as u128]),
            Op::Widen { from, to, signed } => sse::Op::Widen { from, to, signed }.run(16, &[0, part(a, half * (16 / to) * from)]),
            Op::IntsToDoubles => join(8, (0..2).map(|lane| f64::from(lane_of(part(a, 8 * half), 4, lane) as u32 as i32).to_bits().into())),
            Op::And => x & y,
            Op::AndNot => !x & y,
            Op::Or => x | y,
            Op::Move => x,
            Op::Add(width) => lanewise(16, width, x, y, |x, y| x + y),
            Op::Sub(width) => lanewise(16, width, x, y, u128::wrapping_sub),
            Op::MulLowWords => lanewise(16, 2, x, y, |x, y| x * y),
            Op::MulEvenUnsigned => lanewise(16, 8, x, y, |x, y| (x & mask(4)) * (y & mask(4))),
            Op::Equal(width) => lanewise(16, width, x, y, |x, y| if x == y { mask(width) } else { 0 }),
            Op::Greater(width) => lanewise(16, width, x, y, |x, y| if signed(x, width) > signed(y, width) { mask(width) } else { 0 }),
            Op::Shift { by, width } => lanewise(16, width, x, 0, |x, _| by.of(x, width, part(b, 0) & mask(8))),
            Op::ShiftEach(by) => lanewise(16, 4, x, y, |x, count| by.of(x, 4, count)),
            Op::ShiftBytes { left } => match imm(b) {
                16.. => 0,
                count if left => x << (8 * count),
                count => x >> (8 * count),
            },
            Op::Align => join(1, (0..16).map(|index| match index + imm(c) {
                at @ 0..16 => lane_of(y, 1, at),
                at @ 16..32 => lane_of(x, 1, at - 16),
                _ => 0,
            })),
            Op::ShuffleDwords => join(4, (0..4).map(|lane| lane_of(x, 4, imm(b) >> (2 * lane) & 3))),
            Op::Unpack { width, high } => {
                let per = 16 / width;
                join(width, (0..per).map(|lane| lane_of(if lane % 2 == 0 { x } else { y }, width, lane / 2 + if high { per / 2 } else { 0 })))
            }
            Op::BlendDwords => join(4, (0..4).map(|lane| lane_of(if imm(c) >> (4 * half + lane) & 1 == 1 { y } else { x }, 4, lane))),
            Op::PermuteQuads => join(8, (0..2).map(|lane| part(a, 8 * (imm(b) >> (2 * (2 * half + lane)) & 3)) & mask(8))),
            // The indices are the first operand.
            Op::PermuteDwords => join(4, (0..4).map(|lane| part(b, 4 * (lane_of(x, 4, lane) & 7) as usize) & mask(4))),
            Op::Insert(width) if half == 0 => {
                let at = 8 * width * (imm(c) % (16 / width));
                x & !(mask(width) << at) | (y & mask(width)) << at
            }
            Op::Insert(_) => x,
            Op::PermuteHalves => {
                let pick = imm(c) >> (4 * half);
                if pick & 8 != 0 { 0 } else { part(if pick & 2 == 0 { a } else { b }, 16 * (pick & 1)) }
            }
        }
    }
}

impl Shift {
    /// `x`, a lane of `width` bytes, shifted by `count` bits, which may be more than it has.
    fn of(self, x: u128, width: usize, count: u128) -> u128 {
        let bits = 8 * width as u128;
        match self {
            Shift::Arithmetic => (signed(x, width) >> count.min(bits - 1)) as u128,
            _ if count >= bits => 0,
            Shift::Left => x << count,
            Shift::Right => x >> count,
        }
    }
}

/// An immediate, which has a byte.
fn imm(value: &Value) -> usize {
    value[0].into()
}

/// The 16 bytes of `value` from `at` on, and zeros past its end.
fn part(value: &Value, at: usize) -> u128 {
    u128::from_le_bytes(std::array::from_fn(|index| value.get(at + index).copied().unwrap_or(0)))
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::arch::x86_64::*;

    /// The operations against the processor this runs on, on 32 bytes: all but `Insert`, which
    /// the oracle runs, and of those that differ only in the width of a lane some.
    #[test]
    fn operations_match_the_processor() {
        if !is_x86_feature_detected!("avx2") {
            return;
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..500 {
            let mut next = || {
                let mut value: Value = [0; 64];
                for byte in &mut value[..32] {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    // Lanes at their limits, and lanes of the two operands that are the same.
                    *byte = [0, 0xff, 0x7f, 0x80, state as u8, (state >> 8) as u8 & 0x1f][(state >> 32) as usize % 6];
                }
                value
            };
            let (a, b, c) = (next(), next(), next());
            let mut count: Value = [0; 64];
            count[0] = (round % 70) as u8;
            // Above the low quadword, which is all a shift reads.
            count[8] = 1;
            unsafe { against_the_processor(a, b, c, count) };
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn against_the_processor(a: Value, b: Value, c: Value, count: Value) {
        let m = |value: Value| unsafe { _mm256_loadu_si256(value.as_ptr().cast()) };
        let low = |value: Value| _mm256_castsi256_si128(m(value));
        let check = |name: &str, size: usize, inputs: &[Value], expected: __m256i| {
            let mut bytes: Value = [0; 64];
            unsafe { _mm256_storeu_si256(bytes.as_mut_ptr().cast(), expected) };
            bytes[size..].fill(0);
            assert_eq!(Op::parse(name).unwrap_or_else(|| panic!("{name} is not parsed")).run(size, inputs), bytes, "{name} of {inputs:x?}");
        };
        let (x, y, z, n) = (m(a), m(b), m(c), low(count));
        for (name, expected) in [
            ("vpand_avx2", _mm256_and_si256(x, y)),
            ("vpandn_avx2", _mm256_andnot_si256(x, y)),
            ("vpor_avx2", _mm256_or_si256(x, y)),
            ("vpaddq_avx2", _mm256_add_epi64(x, y)),
            ("vpsubb_avx2", _mm256_sub_epi8(x, y)),
            ("vpsubd_avx2", _mm256_sub_epi32(x, y)),
            ("vpsubq_avx2", _mm256_sub_epi64(x, y)),
            ("vpmullw_avx2", _mm256_mullo_epi16(x, y)),
            ("vpmuludq_avx2", _mm256_mul_epu32(x, y)),
            ("vpcmpeqb_avx2", _mm256_cmpeq_epi8(x, y)),
            ("vpcmpeqw_avx2", _mm256_cmpeq_epi16(x, y)),
            ("vpcmpeqd_avx2", _mm256_cmpeq_epi32(x, y)),
            ("vpcmpgtb_avx2", _mm256_cmpgt_epi8(x, y)),
            ("vpcmpgtd_avx2", _mm256_cmpgt_epi32(x, y)),
            ("vpsllvd_avx2", _mm256_sllv_epi32(x, y)),
            ("vpsrlvd_avx2", _mm256_srlv_epi32(x, y)),
            ("vpunpcklbw_avx2", _mm256_unpacklo_epi8(x, y)),
            ("vpunpckhbw_avx2", _mm256_unpackhi_epi8(x, y)),
            ("vpunpckldq_avx2", _mm256_unpacklo_epi32(x, y)),
            ("vpunpckhdq_avx2", _mm256_unpackhi_epi32(x, y)),
            ("vpunpcklqdq_avx2", _mm256_unpacklo_epi64(x, y)),
            ("vpunpckhqdq_avx2", _mm256_unpackhi_epi64(x, y)),
            ("vpermd_avx2", _mm256_permutevar8x32_epi32(y, x)),
            ("vpshufb_avx2", _mm256_shuffle_epi8(x, y)),
            ("vpmaddubsw_avx2", _mm256_maddubs_epi16(x, y)),
            ("vpmaddwd_avx2", _mm256_madd_epi16(x, y)),
            ("vpmulhuw_avx2", _mm256_mulhi_epu16(x, y)),
            ("vpsubusb_avx2", _mm256_subs_epu8(x, y)),
            ("vpackssdw_avx2", _mm256_packs_epi32(x, y)),
            ("vpackusdw_avx2", _mm256_packus_epi32(x, y)),
            ("vpsadbw_avx2", _mm256_sad_epu8(x, y)),
            ("vphaddw_avx2", _mm256_hadd_epi16(x, y)),
            ("vphaddd_avx2", _mm256_hadd_epi32(x, y)),
            ("vphaddsw_avx2", _mm256_hadds_epi16(x, y)),
            ("vphsubw_avx2", _mm256_hsub_epi16(x, y)),
            ("vphsubd_avx2", _mm256_hsub_epi32(x, y)),
            ("vphsubsw_avx2", _mm256_hsubs_epi16(x, y)),
            ("vpblendvb_avx2", _mm256_blendv_epi8(x, y, z)),
        ] {
            check(name, 32, &[a, b, c], expected);
        }
        for (name, expected) in [
            ("vpsllw_avx2", _mm256_sll_epi16(x, n)),
            ("vpslld_avx2", _mm256_sll_epi32(x, n)),
            ("vpsllq_avx2", _mm256_sll_epi64(x, n)),
            ("vpsrlw_avx2", _mm256_srl_epi16(x, n)),
            ("vpsrld_avx2", _mm256_srl_epi32(x, n)),
            ("vpsrlq_avx2", _mm256_srl_epi64(x, n)),
            ("vpsraw_avx2", _mm256_sra_epi16(x, n)),
            ("vpsrad_avx2", _mm256_sra_epi32(x, n)),
        ] {
            check(name, 32, &[a, count], expected);
        }
        for (name, expected) in [
            ("vpmovzxbw_avx2", _mm256_cvtepu8_epi16(low(a))),
            ("vpmovzxbd_avx2", _mm256_cvtepu8_epi32(low(a))),
            ("vpmovzxbq_avx2", _mm256_cvtepu8_epi64(low(a))),
            ("vpmovsxwd_avx2", _mm256_cvtepi16_epi32(low(a))),
            ("vpabsb_avx2", _mm256_abs_epi8(x)),
            ("vcvtdq2pd_avx", _mm256_castpd_si256(_mm256_cvtepi32_pd(low(a)))),
            ("vmovntdq_avx", x),
        ] {
            check(name, 32, &[a], expected);
        }
        // An instruction of 16 bytes leaves none above them.
        check("vpsrld_avx", 16, &[a, count], _mm256_srl_epi32(x, n));
        check("vpaddq_avx", 16, &[a, b], _mm256_add_epi64(x, y));
        // The immediate picks among separate instructions, so a spread of them is tried.
        macro_rules! by_immediate {
            ($($imm:literal),*) => {$({
                let mut imm: Value = [0; 64];
                imm[0] = $imm;
                check("vpalignr_avx2", 32, &[a, b, imm], _mm256_alignr_epi8::<$imm>(x, y));
                check("vpblendd_avx2", 32, &[a, b, imm], _mm256_blend_epi32::<$imm>(x, y));
                check("vpblendw_avx2", 32, &[a, b, imm], _mm256_blend_epi16::<$imm>(x, y));
                check("vperm2i128_avx2", 32, &[a, b, imm], _mm256_permute2x128_si256::<$imm>(x, y));
                check("vpermq_avx2", 32, &[a, imm], _mm256_permute4x64_epi64::<$imm>(x));
                check("vpshufd_avx2", 32, &[a, imm], _mm256_shuffle_epi32::<$imm>(x));
                check("vpshuflw_avx2", 32, &[a, imm], _mm256_shufflelo_epi16::<$imm>(x));
                check("vpshufhw_avx2", 32, &[a, imm], _mm256_shufflehi_epi16::<$imm>(x));
                check("vpslldq_avx2", 32, &[a, imm], _mm256_slli_si256::<$imm>(x));
                check("vpsrldq_avx2", 32, &[a, imm], _mm256_srli_si256::<$imm>(x));
            })*};
        }
        by_immediate!(0, 1, 5, 15, 16, 20, 0x31, 0x4e, 0x93, 0xd8, 0xff);
    }
}
