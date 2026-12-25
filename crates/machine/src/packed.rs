//! The packed and approximate float instructions that the x86 processor specification leaves as
//! named processor operations: those of SSE, and AMD's 3DNow! on the MMX registers. The operands
//! come as in [`sse`](crate::sse).
//!
//! `RCPPS`, `RSQRTPS` and their 3DNow! kin approximate, each processor in its own way. Here they
//! give the exact value rounded to a float, which lies within the error the processors allow.
//! The steps that refine a 3DNow! approximation have nothing left to do then, and keep it.

use crate::ops::mask;
use crate::sse::{join, lane_of};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// SSE, lane by lane, with floats of `width` bytes: all lanes, or with `scalar` the lowest,
    /// which leaves the destination's others.
    Sse { lane: Lane, width: usize, scalar: bool },
    /// The source's lanes where the immediate, or with `variable` the sign of the third operand's
    /// lane, picks them, and the destination's elsewhere.
    Blend { width: usize, variable: bool },
    /// The sum of the products of the lanes the immediate's high half picks, in the lanes its
    /// low half does.
    Dot { width: usize },
    /// `insertps`: a lane of the source, which in `memory` has only one, put in a lane of the
    /// destination, and lanes cleared.
    Insert { memory: bool },
    /// `extractps`: the lane of the first operand that the second picks.
    Extract,
    /// The product of the first two operands and the third, rounded once, lane by lane.
    Fused { negate_product: bool, subtract: bool },
    Amd(Amd),
}

/// What an SSE instruction does to a pair of lanes, the destination's and the source's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Divide,
    /// The source unless the destination is less, so that a NaN or a zero of either sign in
    /// either gives the source.
    Min,
    Max,
    Sqrt,
    Reciprocal,
    ReciprocalSqrt,
    Round,
}

/// The 3DNow! instructions on two single floats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Amd {
    Add,
    Sub,
    SubReversed,
    Mul,
    Min,
    Max,
    Equal,
    Greater,
    GreaterEqual,
    /// Each operand's two lanes added or subtracted, the destination's into the low lane.
    Accumulate { low_minus: bool, high_minus: bool },
    ToInt,
    ToWord,
    FromInt,
    FromWord,
    Reciprocal,
    ReciprocalSqrt,
    /// A step of the refinement, which keeps the source: see the module.
    Refine,
    Swap,
    MulHighRounded,
}

impl Op {
    pub fn parse(name: &str) -> Option<Op> {
        use Amd::*;
        let amd = match name {
            "PackedFloatingADD" => Add,
            "PackedFloatingSUB" => Sub,
            "PackedFloatingSUBR" => SubReversed,
            "PackedFloatingMUL" => Mul,
            "PackedFloatingMIN" => Min,
            "PackedFloatingMAX" => Max,
            "PackedFloatingCompareEQ" => Equal,
            "PackedFloatingCompareGT" => Greater,
            "PackedFloatingCompareGE" => GreaterEqual,
            "PackedFloatingAccumulate" => Accumulate { low_minus: false, high_minus: false },
            "PackedFloatingNegAccumulate" => Accumulate { low_minus: true, high_minus: true },
            "PackedFloatingPosNegAccumulate" => Accumulate { low_minus: true, high_minus: false },
            "PackedFloatingToIntDwordConv" => ToInt,
            "PackedFloatingToIntWord" => ToWord,
            "PackedIntToFloatingDwordConv" => FromInt,
            "PackedIntToFloatingWord" => FromWord,
            "FloatingReciprocalAprox" => Reciprocal,
            "PackedFloatingReciprocalSQRAprox" => ReciprocalSqrt,
            "PackedFloatingReciprocalIter1" | "PackedFloatingReciprocalSQRIter1" | "PackedFloatingReciprocalIter2" => Refine,
            "PackedSwapDWords" => Swap,
            "PackedAverageHighRoundedWord" => MulHighRounded,
            "blendps" => return Some(Op::Blend { width: 4, variable: false }),
            "blendpd" => return Some(Op::Blend { width: 8, variable: false }),
            "blendvps" => return Some(Op::Blend { width: 4, variable: true }),
            "blendvpd" => return Some(Op::Blend { width: 8, variable: true }),
            "dpps" => return Some(Op::Dot { width: 4 }),
            "dppd" => return Some(Op::Dot { width: 8 }),
            "insertps" => return Some(Op::Insert { memory: false }),
            "extractps" => return Some(Op::Extract),
            _ => {
                let (rest, width) = match name.strip_suffix('s') {
                    Some(rest) => (rest, 4),
                    None => (name.strip_suffix('d')?, 8),
                };
                let (rest, scalar) = match rest.strip_suffix('s') {
                    Some(rest) => (rest, true),
                    None => (rest.strip_suffix('p')?, false),
                };
                let lane = match rest {
                    "div" => Lane::Divide,
                    "min" => Lane::Min,
                    "max" => Lane::Max,
                    "sqrt" => Lane::Sqrt,
                    "rcp" => Lane::Reciprocal,
                    "rsqrt" => Lane::ReciprocalSqrt,
                    "round" => Lane::Round,
                    _ => return None,
                };
                return Some(Op::Sse { lane, width, scalar });
            }
        };
        Some(Op::Amd(amd))
    }

    /// Whether the processor only approximates what this gives exactly.
    pub fn approximated(self) -> bool {
        matches!(self, Op::Sse { lane: Lane::Reciprocal | Lane::ReciprocalSqrt, .. } | Op::Amd(Amd::Reciprocal | Amd::ReciprocalSqrt))
    }

    /// The result, in a place of `size` bytes. `third` is the immediate, or the mask of a blend.
    pub fn run(self, size: usize, dest: u128, src: u128, third: u128) -> u128 {
        match self {
            Op::Sse { lane, width, scalar } => {
                let of = |index: usize| {
                    let (a, b) = (lane_of(dest, width, index), lane_of(src, width, index));
                    sse(lane, width, a, b, third)
                };
                if scalar { dest & !mask(width) | of(0) } else { join(width, (0..size / width).map(of)) }
            }
            Op::Blend { width, variable } => join(width, (0..size / width).map(|lane| {
                let picked = if variable { lane_of(third, width, lane) >> (width * 8 - 1) } else { third >> lane & 1 };
                lane_of(if picked == 1 { src } else { dest }, width, lane)
            })),
            Op::Dot { width } => {
                let product = |lane: usize| if third >> (4 + lane) & 1 == 1 { arithmetic(lane_of(dest, width, lane), lane_of(src, width, lane), width, |x, y| x * y) } else { 0 };
                let sum = |a: u128, b: u128| arithmetic(a, b, width, |x, y| x + y);
                let pair = |lane: usize| sum(product(lane), product(lane + 1));
                let sum = if width == 4 { sum(pair(0), pair(2)) } else { pair(0) };
                join(width, (0..size / width).map(|lane| if third >> lane & 1 == 1 { sum } else { 0 }))
            }
            Op::Insert { memory } => {
                let from = if memory { 0 } else { (third >> 6 & 3) as usize };
                join(4, (0..4).map(|lane| match lane {
                    _ if third >> lane & 1 == 1 => 0,
                    _ if third >> 4 & 3 == lane as u128 => lane_of(src, 4, from),
                    _ => lane_of(dest, 4, lane),
                }))
            }
            Op::Extract => lane_of(dest, 4, (src & 3) as usize),
            Op::Fused { negate_product, subtract } => fused(size, [dest, src, third], negate_product, subtract),
            Op::Amd(amd) => {
                let (a, b) = ([lane_of(dest, 4, 0) as u32, lane_of(dest, 4, 1) as u32], [lane_of(src, 4, 0) as u32, lane_of(src, 4, 1) as u32]);
                let [low, high] = amd.run(a, b);
                u128::from(high) << 32 | u128::from(low)
            }
        }
    }
}

fn float(bits: u128, width: usize) -> f64 {
    if width == 4 { f32::from_bits(bits as u32).into() } else { f64::from_bits(bits as u64) }
}

fn bits(value: f64, width: usize) -> u128 {
    if width == 4 { (value as f32).to_bits().into() } else { value.to_bits().into() }
}

/// `value` if it is a NaN, as the instruction that reads it gives it on: no longer signalling.
fn nan(value: u128, width: usize) -> Option<u128> {
    float(value, width).is_nan().then_some(value | 1 << if width == 4 { 22 } else { 51 })
}

/// What the processor gives where there is no answer, as for infinity times zero.
fn invalid(width: usize) -> u128 {
    if width == 4 { 0xffc0_0000 } else { 0xfff8_0000_0000_0000 }
}

/// `f` of two floats of `width` bytes, or the first NaN among them: which of two NaNs Rust's own
/// arithmetic gives is the compiler's choice.
fn arithmetic(a: u128, b: u128, width: usize, f: fn(f64, f64) -> f64) -> u128 {
    nan(a, width).or(nan(b, width)).unwrap_or_else(|| {
        let value = f(float(a, width), float(b, width));
        if value.is_nan() { invalid(width) } else { bits(value, width) }
    })
}

/// `a * b + c` of floats of `width` bytes.
fn fused(width: usize, operands: [u128; 3], negate_product: bool, subtract: bool) -> u128 {
    if let Some(given) = operands.iter().find_map(|&value| nan(value, width)) {
        return given;
    }
    // One factor or the addend with its sign turned, which loses nothing.
    let sign = |turn: bool| if turn { 1 << (8 * width - 1) } else { 0 };
    let [a, b, c] = [operands[0] ^ sign(negate_product), operands[1], operands[2] ^ sign(subtract)];
    if width == 4 {
        let [a, b, c] = [a, b, c].map(|value| f32::from_bits(value as u32));
        let sum = a.mul_add(b, c);
        if sum.is_nan() { invalid(width) } else { sum.to_bits().into() }
    } else {
        let [a, b, c] = [a, b, c].map(|value| f64::from_bits(value as u64));
        let sum = a.mul_add(b, c);
        if sum.is_nan() { invalid(width) } else { sum.to_bits().into() }
    }
}

fn sse(lane: Lane, width: usize, a: u128, b: u128, imm: u128) -> u128 {
    let (x, y) = (float(a, width), float(b, width));
    let value = match lane {
        Lane::Min => return if x < y { a } else { b },
        Lane::Max => return if x > y { a } else { b },
        Lane::Divide => return arithmetic(a, b, width, |x, y| x / y),
        Lane::Sqrt => y.sqrt(),
        // The approximations take a float too small to be normal as zero, and give none.
        Lane::Reciprocal => return flushed((1.0 / f64::from(flushed(y as f32))) as f32).to_bits().into(),
        Lane::ReciprocalSqrt => return ((1.0 / f64::from(flushed(y as f32)).sqrt()) as f32).to_bits().into(),
        // Bit 2 asks for the direction MXCSR sets, which is to the nearest unless a program
        // changed it, as the scalar arithmetic has it too.
        Lane::Round if y.is_nan() => return nan(b, width).unwrap_or(b),
        Lane::Round => match imm & 7 {
            1 => y.floor(),
            2 => y.ceil(),
            3 => y.trunc(),
            _ => y.round_ties_even(),
        },
    };
    bits(value, width)
}

/// `value`, or the zero of its sign where it is too small to be normal.
fn flushed(value: f32) -> f32 {
    if value.is_subnormal() { 0f32.copysign(value) } else { value }
}

impl Amd {
    fn run(self, a: [u32; 2], b: [u32; 2]) -> [u32; 2] {
        // 3DNow! has no infinities and takes a float too small to be normal as zero.
        let read = |bits: u32| f64::from(flushed(f32::from_bits(bits)));
        let write = |value: f64| flushed((value as f32).clamp(-f32::MAX, f32::MAX)).to_bits();
        let ([a0, a1], [b0, b1]) = (a.map(read), b.map(read));
        let lanes = |f: fn(f64, f64) -> f64| [write(f(a0, b0)), write(f(a1, b1))];
        let compare = |f: fn(&f64, &f64) -> bool| [(a0, b0), (a1, b1)].map(|(a, b)| if f(&a, &b) { u32::MAX } else { 0 });
        match self {
            Amd::Add => lanes(|a, b| a + b),
            Amd::Sub => lanes(|a, b| a - b),
            Amd::SubReversed => lanes(|a, b| b - a),
            Amd::Mul => lanes(|a, b| a * b),
            // A zero comes out positive whatever the signs of the operands.
            Amd::Min => lanes(|a, b| if a < b { a } else { b } + 0.0),
            Amd::Max => lanes(|a, b| if a > b { a } else { b } + 0.0),
            Amd::Equal => compare(f64::eq),
            Amd::Greater => compare(f64::gt),
            Amd::GreaterEqual => compare(f64::ge),
            Amd::Accumulate { low_minus, high_minus } => [(a0, a1, low_minus), (b0, b1, high_minus)].map(|(x, y, minus)| write(if minus { x - y } else { x + y })),
            Amd::ToInt => [b0, b1].map(|value| value as i32 as u32),
            Amd::ToWord => [b0, b1].map(|value| i32::from(value as i16) as u32),
            // Toward zero, where every other operation rounds to the nearest.
            Amd::FromInt => b.map(|bits| {
                let value = bits as i32;
                let spare = 8u32.saturating_sub(value.unsigned_abs().leading_zeros());
                let kept = value.unsigned_abs() >> spare << spare;
                (if value < 0 { -(kept as f32) } else { kept as f32 }).to_bits()
            }),
            Amd::FromWord => b.map(|bits| f32::from(bits as i16).to_bits()),
            Amd::Reciprocal => [write(1.0 / b0); 2],
            Amd::ReciprocalSqrt => [write((1.0 / b0.abs().sqrt()).copysign(b0)); 2],
            Amd::Refine => b,
            Amd::Swap => [b[1], b[0]],
            Amd::MulHighRounded => [0, 1].map(|lane| {
                let high = |shift: u32| (i32::from((a[lane] >> shift) as i16) * i32::from((b[lane] >> shift) as i16) + 0x8000) >> 16;
                (high(16) as u32) << 16 | high(0) as u32 & 0xffff
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amd(name: &str, a: [f32; 2], b: [f32; 2]) -> [f32; 2] {
        lanes(name, a.map(f32::to_bits), b.map(f32::to_bits)).map(f32::from_bits)
    }

    fn lanes(name: &str, a: [u32; 2], b: [u32; 2]) -> [u32; 2] {
        let wide = |[low, high]: [u32; 2]| u128::from(high) << 32 | u128::from(low);
        let result = Op::parse(name).unwrap_or_else(|| panic!("{name} is not parsed")).run(8, wide(a), wide(b), 0);
        [result as u32, (result >> 32) as u32]
    }

    /// Against AMD's 3DNow! Technology Manual, since no processor sold today has the instructions.
    #[test]
    fn amd_floats_are_those_of_the_manual() {
        assert_eq!(amd("PackedFloatingADD", [1.5, -2.0], [2.0, 0.5]), [3.5, -1.5]);
        assert_eq!(amd("PackedFloatingSUB", [1.5, -2.0], [2.0, 0.5]), [-0.5, -2.5]);
        assert_eq!(amd("PackedFloatingSUBR", [1.5, -2.0], [2.0, 0.5]), [0.5, 2.5]);
        assert_eq!(amd("PackedFloatingMUL", [f32::MAX, f32::MIN_POSITIVE], [-2.0, 0.5]), [-f32::MAX, 0.0]);
        assert_eq!(amd("PackedFloatingMAX", [1.0, -3.0], [2.0, -4.0]), [2.0, -3.0]);
        assert_eq!(lanes("PackedFloatingMIN", [0x8000_0000, 0], [0, 0x8000_0000]), [0, 0]);
        assert_eq!(lanes("PackedFloatingCompareGE", [1f32.to_bits(), 0], [1f32.to_bits(), 1f32.to_bits()]), [u32::MAX, 0]);
        assert_eq!(lanes("PackedFloatingCompareGT", [1f32.to_bits(), 2f32.to_bits()], [1f32.to_bits(); 2]), [0, u32::MAX]);
        assert_eq!(amd("PackedFloatingAccumulate", [1.0, 2.0], [10.0, 20.0]), [3.0, 30.0]);
        assert_eq!(amd("PackedFloatingNegAccumulate", [1.0, 2.0], [10.0, 20.0]), [-1.0, -10.0]);
        assert_eq!(amd("PackedFloatingPosNegAccumulate", [1.0, 2.0], [10.0, 20.0]), [-1.0, 30.0]);
        assert_eq!(lanes("PackedFloatingToIntDwordConv", [0; 2], [(-2.9f32).to_bits(), 3e9f32.to_bits()]), [-2i32 as u32, 0x7fff_ffff]);
        assert_eq!(lanes("PackedFloatingToIntWord", [0; 2], [(-4e4f32).to_bits(), 7.9f32.to_bits()]), [0xffff_8000, 7]);
        // 2^24 + 3 lies between two floats, and is cut to the lower.
        assert_eq!(lanes("PackedIntToFloatingDwordConv", [0; 2], [0x0100_0003, -0x0100_0003i32 as u32]), [16_777_218f32.to_bits(), (-16_777_218f32).to_bits()]);
        assert_eq!(lanes("PackedIntToFloatingDwordConv", [0; 2], [0x8000_0000, 0]), [(-2_147_483_648f32).to_bits(), 0]);
        assert_eq!(lanes("PackedIntToFloatingWord", [0; 2], [0x1234_ffff, 5]), [(-1f32).to_bits(), 5f32.to_bits()]);
        assert_eq!(lanes("PackedSwapDWords", [0; 2], [1, 2]), [2, 1]);
        assert_eq!(lanes("PackedAverageHighRoundedWord", [0x7fff_0100, 0xffff_0000], [0x7fff_0080, 0x0001_0000]), [0x3fff_0001, 0]);
    }

    /// The sequences of the manual for a reciprocal and a reciprocal square root to 24 bits.
    #[test]
    fn a_refined_amd_reciprocal_is_the_exact_one() {
        let first = amd("FloatingReciprocalAprox", [0.0; 2], [3.0, 9.0]);
        let step = amd("PackedFloatingReciprocalIter1", [3.0; 2], first);
        assert_eq!(amd("PackedFloatingReciprocalIter2", step, first), [1.0 / 3.0; 2]);
        let first = amd("PackedFloatingReciprocalSQRAprox", [0.0; 2], [16.0, 9.0]);
        let step = amd("PackedFloatingReciprocalSQRIter1", amd("PackedFloatingMUL", first, first), [16.0; 2]);
        assert_eq!(amd("PackedFloatingReciprocalIter2", step, first), [0.25; 2]);
    }

    /// The numbers of the first line are worked out by hand: the product is 1 - 2^-60.
    #[test]
    fn a_fused_product_rounds_once() {
        let run = |negate_product, subtract, [a, b, c]: [f64; 3]| Op::Fused { negate_product, subtract }.run(8, a.to_bits().into(), b.to_bits().into(), c.to_bits().into()) as u64;
        let (small, tiny) = (2f64.powi(-30), 2f64.powi(-60));
        assert_eq!(f64::from_bits(run(false, true, [1.0 + small, 1.0 - small, 1.0])), -tiny);
        assert_eq!(f64::from_bits(run(true, false, [1.0 + small, 1.0 - small, 1.0])), tiny);
        // A NaN comes out as the first operand has it, with its sign, but quiet.
        let (first, signalling) = (f64::from_bits(0x7ff8_0000_0000_0005), f64::from_bits(0xfff0_0000_0000_0007));
        assert_eq!(run(true, true, [1.0, first, signalling]), 0x7ff8_0000_0000_0005);
        assert_eq!(run(true, true, [1.0, 1.0, signalling]), 0xfff8_0000_0000_0007);
        assert_eq!(run(false, false, [f64::INFINITY, 0.0, 1.0]), 0xfff8_0000_0000_0000);
        assert_eq!(Op::parse("roundsd").unwrap().run(16, 0, signalling.to_bits().into(), 0), 0xfff8_0000_0000_0007);
    }

    #[cfg(target_arch = "x86_64")]
    fn same(a: u128, b: u128, width: usize) -> bool {
        a == b || float(a, width).is_nan() && float(b, width).is_nan()
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sse_floats_match_the_processor() {
        if !is_x86_feature_detected!("sse4.1") {
            return;
        }
        let edges = [0.0, -0.0, 1.0, -1.0, 0.5, 1.5, -2.5, f64::MAX, f64::INFINITY, f64::NEG_INFINITY, f64::NAN, f64::from_bits(0xfff8_0000_2000_0000), 3e38, 1e-40, 1e-300, 7.1, -123456.789];
        for &x in &edges {
            for &y in &edges {
                let singles = |a: f64, b: f64| [a as f32, b as f32, b as f32, a as f32].iter().rev().fold(0, |bits, value| bits << 32 | u128::from(value.to_bits()));
                let doubles = |a: f64, b: f64| u128::from(b.to_bits()) << 64 | u128::from(a.to_bits());
                unsafe { against_the_processor([singles(x, y), singles(y, x)], [doubles(x, y), doubles(y, x)]) };
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sse4.1")]
    unsafe fn against_the_processor([a, b]: [u128; 2], [c, d]: [u128; 2]) {
        use std::arch::x86_64::*;
        let (ps, pd) = (|value: u128| unsafe { std::mem::transmute::<u128, __m128>(value) }, |value: u128| unsafe { std::mem::transmute::<u128, __m128d>(value) });
        let run = |name: &str, a: u128, b: u128, imm: u128| Op::parse(name).unwrap_or_else(|| panic!("{name} is not parsed")).run(16, a, b, imm);
        let single = |name: &str, imm: u128, expected: __m128| assert_eq!(run(name, a, b, imm), unsafe { std::mem::transmute::<__m128, u128>(expected) }, "{name} {imm} of {a:#x} and {b:#x}");
        let double = |name: &str, imm: u128, expected: __m128d| assert_eq!(run(name, c, d, imm), unsafe { std::mem::transmute::<__m128d, u128>(expected) }, "{name} {imm} of {c:#x} and {d:#x}");
        single("divps", 0, _mm_div_ps(ps(a), ps(b)));
        single("minps", 0, _mm_min_ps(ps(a), ps(b)));
        single("maxps", 0, _mm_max_ps(ps(a), ps(b)));
        single("sqrtps", 0, _mm_sqrt_ps(ps(b)));
        double("divpd", 0, _mm_div_pd(pd(c), pd(d)));
        double("minpd", 0, _mm_min_pd(pd(c), pd(d)));
        double("maxpd", 0, _mm_max_pd(pd(c), pd(d)));
        double("sqrtpd", 0, _mm_sqrt_pd(pd(d)));
        macro_rules! rounds {
            ($($imm:literal),*) => {$(
                single("roundps", $imm, _mm_round_ps::<$imm>(ps(b)));
                single("roundss", $imm, _mm_round_ss::<$imm>(ps(a), ps(b)));
                double("roundpd", $imm, _mm_round_pd::<$imm>(pd(d)));
                double("roundsd", $imm, _mm_round_sd::<$imm>(pd(c), pd(d)));
            )*};
        }
        rounds!(0, 1, 2, 3, 4, 8, 9, 10, 11, 12);
        let mask = c ^ b;
        assert_eq!(run("blendvps", a, b, mask), unsafe { std::mem::transmute::<__m128, u128>(_mm_blendv_ps(ps(a), ps(b), ps(mask))) });
        assert_eq!(run("blendvpd", c, d, mask), unsafe { std::mem::transmute::<__m128d, u128>(_mm_blendv_pd(pd(c), pd(d), pd(mask))) });
        macro_rules! by_immediate {
            ($($imm:literal),*) => {$(
                single("blendps", $imm, _mm_blend_ps::<{ $imm & 15 }>(ps(a), ps(b)));
                double("blendpd", $imm, _mm_blend_pd::<{ $imm & 3 }>(pd(c), pd(d)));
                single("insertps", $imm, _mm_insert_ps::<$imm>(ps(a), ps(b)));
                assert_eq!(run("extractps", a, $imm, 0), _mm_extract_ps::<{ $imm & 3 }>(ps(a)) as u32 as u128);
                // Processors differ in which of several NaNs a sum of products gives.
                let (ours, theirs) = (run("dpps", a, b, $imm), unsafe { std::mem::transmute::<__m128, u128>(_mm_dp_ps::<$imm>(ps(a), ps(b))) });
                assert!((0..4).all(|lane| same(lane_of(ours, 4, lane), lane_of(theirs, 4, lane), 4)), "dpps {} of {a:#x} and {b:#x}: {ours:#x} for {theirs:#x}", $imm);
                let (ours, theirs) = (run("dppd", c, d, $imm), unsafe { std::mem::transmute::<__m128d, u128>(_mm_dp_pd::<$imm>(pd(c), pd(d))) });
                assert!((0..2).all(|lane| same(lane_of(ours, 8, lane), lane_of(theirs, 8, lane), 8)), "dppd {} of {c:#x} and {d:#x}: {ours:#x} for {theirs:#x}", $imm);
            )*};
        }
        by_immediate!(0x00, 0x1b, 0x4e, 0x71, 0x7f, 0x93, 0xa5, 0xd8, 0xe4, 0xff);
        // The approximations, to the error the processor's manual allows.
        for (name, expected) in [("rcpps", _mm_rcp_ps(ps(b))), ("rsqrtps", _mm_rsqrt_ps(ps(b))), ("rcpss", _mm_rcp_ss(ps(b))), ("rsqrtss", _mm_rsqrt_ss(ps(b)))] {
            let (ours, expected) = (run(name, b, b, 0), unsafe { std::mem::transmute::<__m128, u128>(expected) });
            for lane in 0..4 {
                let (ours, theirs) = (float(lane_of(ours, 4, lane), 4), float(lane_of(expected, 4, lane), 4));
                assert!(ours == theirs || ours.is_nan() && theirs.is_nan() || ((ours - theirs) / ours).abs() <= 1.5 / 4096.0, "{name} of {b:#x}: {ours} for {theirs}");
            }
        }
    }
}
