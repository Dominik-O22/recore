//! The p-code operations that move or compare bits, on operands wider than the 16 bytes [`ops`](crate::ops)
//! computes in: the YMM and ZMM registers, and `PALIGNR`, which joins two XMM registers.

use crate::ops::Code;

/// Up to 64 bytes, the lowest first.
pub type Value = [u8; 64];

/// Whether [`compute`] has the operation.
pub fn applies(code: Code) -> bool {
    use Code::*;
    matches!(code, Copy | ZExt | Piece | SubPiece | And | Or | Xor | Negate | Left | Right | Equal | NotEqual)
}

/// The result of an operation that [`applies`], in a place `size` bytes wide, from its inputs and
/// their sizes in bytes. What lies above an input's size is zero.
pub fn compute(code: Code, size: usize, inputs: &[(Value, usize)]) -> Value {
    let input = |index: usize| inputs.get(index).copied().unwrap_or(([0; 64], 0));
    let ((a, a_size), (b, b_size)) = (input(0), input(1));
    let amount = || u64::from_le_bytes(std::array::from_fn(|index| b[index])).min(8 * 64) as usize;
    let each = |f: fn(u8, u8) -> u8| std::array::from_fn(|index| f(a[index], b[index]));
    let mut result = match code {
        Code::And => each(|a, b| a & b),
        Code::Or => each(|a, b| a | b),
        Code::Xor => each(|a, b| a ^ b),
        Code::Negate => each(|a, _| !a),
        Code::Left => up(a, amount()),
        Code::Right => down(a, amount()),
        Code::SubPiece => down(a, 8 * amount()),
        Code::Equal | Code::NotEqual => std::array::from_fn(|index| u8::from(index == 0 && (a == b) == (code == Code::Equal))),
        Code::Piece => {
            let high = up(a, 8 * b_size);
            std::array::from_fn(|index| high[index] | b[index])
        }
        _ => a,
    };
    debug_assert!(applies(code) && a_size <= 64);
    result[size.min(64)..].fill(0);
    result
}

/// `value` shifted toward its high end by `bits`.
fn up(value: Value, bits: usize) -> Value {
    let (bytes, bits) = (bits / 8, bits % 8);
    let at = |index: usize| index.checked_sub(bytes).map_or(0, |from| u16::from(value[from]));
    std::array::from_fn(|index| (at(index) << bits | index.checked_sub(1).map_or(0, at) >> (8 - bits)) as u8)
}

/// `value` shifted toward its low end by `bits`.
fn down(value: Value, bits: usize) -> Value {
    let (bytes, bits) = (bits / 8, bits % 8);
    let at = |index: usize| value.get(index + bytes).map_or(0, |&byte| u16::from(byte));
    std::array::from_fn(|index| (at(index) >> bits | at(index + 1) << (8 - bits)) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `PALIGNR` lifts to: two registers joined, and 16 bytes from byte 5 of them.
    #[test]
    fn two_registers_shift_as_one() {
        let register = |from: u8| std::array::from_fn(|index| if index < 16 { from + index as u8 } else { 0 });
        let bits = |count: u64| std::array::from_fn(|index| count.to_le_bytes().get(index).copied().unwrap_or(0));
        let (high, low): (Value, Value) = (register(0x10), register(0x20));
        let high = compute(Code::Left, 32, &[(high, 32), (bits(128), 8)]);
        let joined = compute(Code::Or, 32, &[(high, 32), (low, 32)]);
        assert_eq!(joined, compute(Code::Piece, 32, &[(register(0x10), 16), (low, 16)]));
        let shifted = compute(Code::Copy, 16, &[(compute(Code::Right, 32, &[(joined, 32), (bits(40), 8)]), 32)]);
        assert_eq!(shifted[..16], [0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x10, 0x11, 0x12, 0x13, 0x14]);
        assert_eq!(shifted[16..], [0; 48]);
        assert_eq!(compute(Code::SubPiece, 2, &[(joined, 32), (bits(15), 4)])[..3], [0x2f, 0x10, 0]);
        assert_eq!(compute(Code::Right, 32, &[(joined, 32), (bits(4), 1)])[..2], [0x12, 0x22]);
    }
}
