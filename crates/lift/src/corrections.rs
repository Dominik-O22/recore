//! What some x86 instructions do, where the processor specification has it wrong.

use recore_machine::ops::Code;
use recore_machine::{packed, sse, vex};

use crate::pcode::{CONST, Op, REGISTER, Userop, Varnode};

/// Puts right the operations the specification gives for `mnemonic`, if it is one of those it has
/// wrong. `None` where they are not the wrong operations known here, which must not run.
pub(crate) fn correct(mnemonic: &str, ops: &mut Vec<Op>) -> Option<()> {
    match mnemonic {
        // They clear the lanes above the lowest, which come from the first operand.
        "VADDSS" | "VADDSD" | "VSUBSS" | "VSUBSD" | "VMULSS" | "VMULSD" => {
            let at = ops.iter().position(|op| matches!(op.code, Code::FAdd | Code::FSub | Code::FMult))?;
            put_low(ops, at, ops[at].inputs[0])
        }
        // They take the root of the first operand and not of the second, which is copied before.
        "VSQRTSS" | "VSQRTSD" => {
            let at = ops.iter().position(|op| op.code == Code::FSqrt)?;
            let second = ops[..at].iter().rfind(|op| op.code == Code::Copy)?.out?;
            let first = ops[at].inputs[0];
            ops[at].inputs[0] = Varnode { size: first.size, ..second };
            put_low(ops, at, first)
        }
        // It picks no lane, or all.
        "VPINSRD" => {
            let copy = ops.iter().position(|op| op.code == Code::Copy)?;
            let lane = ops[copy..].iter().find(|op| op.code == Code::And)?.inputs[0];
            let base = ops[copy..].iter().find(|op| op.code == Code::Mult && op.inputs[1].space == REGISTER)?.inputs[1];
            put(ops, copy, base, lane)
        }
        // They pass the old destination first, which the operation does not read.
        "VPHSUBW" | "VPHSUBD" | "VPHSUBSW" => {
            let op = ops.iter_mut().find(|op| op.code == Code::CallOther && op.inputs.len() == 3)?;
            op.inputs.remove(0);
            Some(())
        }
        // In 64-bit code it stores eight bytes for four.
        "EXTRACTPS" => {
            for op in ops.iter_mut().filter(|op| op.code == Code::Store) {
                op.inputs[1].size = 4;
            }
            Some(())
        }
        _ if ["VFMADD", "VFMSUB", "VFNMADD", "VFNMSUB"].iter().any(|start| mnemonic.starts_with(start)) => fuse(ops),
        _ => Some(()),
    }
}

/// Ends `ops` with putting what the one at `at` gives in the lowest lane of the register at
/// `base`.
fn put_low(ops: &mut Vec<Op>, at: usize, base: Varnode) -> Option<()> {
    put(ops, at, base, Varnode { space: CONST, offset: 0, size: 1 })
}

/// Ends `ops` with putting what the one at `at` gives in the lane that `lane` picks of the
/// register at `base`, for the destination of the last of them.
fn put(ops: &mut Vec<Op>, at: usize, base: Varnode, lane: Varnode) -> Option<()> {
    let value = ops[at].out?;
    let mut last = ops.pop().filter(|op| op.code == Code::ZExt)?;
    ops.truncate(at + 1);
    last.code = Code::CallOther;
    last.userop = Userop::Vex(vex::Op::Insert(value.size));
    last.inputs = vec![Varnode { size: 16, ..base }, value, lane];
    ops.push(last);
    (base.space == REGISTER).then_some(())
}

/// Makes a multiplication and the addition of its product one operation, which rounds once.
fn fuse(ops: &mut Vec<Op>) -> Option<()> {
    // The last product: where it is, whether it was negated since, and its factors.
    let mut product: Option<(Varnode, bool, Vec<Varnode>)> = None;
    let mut fused = true;
    ops.retain_mut(|op| {
        match (op.code, &mut product) {
            (Code::FMult, _) => {
                product = op.out.map(|out| (out, false, op.inputs.clone()));
                return false;
            }
            (Code::FNeg, Some((place, negated, _))) if *place == op.inputs[0] => {
                (*place, *negated) = (op.out.unwrap_or(*place), !*negated);
                return false;
            }
            (Code::FAdd | Code::FSub, Some((place, negated, factors))) if *place == op.inputs[0] => {
                let addend = op.inputs[1];
                op.userop = Userop::Sse(sse::Op::Packed(packed::Op::Fused { negate_product: *negated, subtract: op.code == Code::FSub }));
                op.code = Code::CallOther;
                op.inputs = [&factors[..], &[addend]].concat();
            }
            (Code::FAdd | Code::FSub | Code::FNeg, _) => fused = false,
            _ => {}
        }
        true
    });
    fused.then_some(())
}
