//! Calls through a pointer under Control Flow Guard, as the program means them.
//!
//! The compiler puts a test of the target in front of them. Neither routine is
//! part of the program, and both leave every argument alone:
//!
//! - `call [check]` tests the target in `ecx`/`rcx` and returns; the call
//!   through the pointer follows. It is dropped, and that call keeps its
//!   address as a second input: nothing in a register before it is an argument.
//! - `call [dispatch]` and `jmp [dispatch]` (x64) test the target in `rax` and
//!   jump there. They become `call rax` and `jmp rax`.
//!
//! Windows' own files reach the slot by a direct call of a `jmp [slot]`.

use vect_ir::{FuncIr, Op, OpCode, Space, Varnode};

use crate::sp_effects::slot_of;
use crate::{CodeSource, LiftedFunc};

/// Jumps followed from a direct call to the `jmp [slot]`: a hot-patched image
/// has one before it.
const JUMPS: usize = 3;

/// `low` without its guard calls: those through the slots `check` and
/// `dispatch`, which the load config names. `jump` gives the slot behind a
/// direct call's target ([`jump_slot`]).
#[must_use]
pub fn apply_guard_calls(
    low: LiftedFunc,
    check: &[u64],
    dispatch: &[u64],
    jump: &dyn Fn(u64) -> Option<u64>,
) -> LiftedFunc {
    if check.is_empty() && dispatch.is_empty() {
        return low;
    }
    let blocks = low.ir.blocks();
    let own = |at: u64| {
        let after = blocks.partition_point(|b| b.start <= at);
        after.checked_sub(1).is_some_and(|i| at < blocks[i].end)
    };
    let mut ir = FuncIr::new();
    let mut changed = false;
    let ops: Vec<(u64, &Op)> = low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    for block in blocks {
        let first = ir.len();
        let mut checked = None;
        for insn in ops[block.ops.clone()].chunk_by(|a, b| a.0 == b.0) {
            let at = insn[0].0;
            let insn: Vec<&Op> = insn.iter().map(|(_, op)| *op).collect();
            let slot = insn.last().and_then(|last| match last.code {
                OpCode::CallInd | OpCode::BranchInd => slot_of(&insn, last),
                OpCode::Call | OpCode::Branch => {
                    let target = last.inputs.first().filter(|t| t.space == Space::Const)?.offset;
                    (!own(target)).then(|| jump(target)).flatten()
                }
                _ => None,
            });
            let (last, before) = insn.split_last().expect("a chunk is not empty");
            let calls = matches!(last.code, OpCode::Call | OpCode::CallInd);
            let of = |slots: &[u64]| slot.is_some_and(|slot| slots.contains(&slot));
            if calls && of(check) {
                changed = true;
                checked = Some(at);
                continue;
            }
            let guarded = of(dispatch);
            for op in before.iter().filter(|op| !guarded || op.code != OpCode::Load) {
                ir.push(at, (*op).clone());
            }
            let mut last = (*last).clone();
            if guarded {
                changed = true;
                let code = if calls { OpCode::CallInd } else { OpCode::BranchInd };
                last = Op::new(code, &[Varnode::reg(0, 8)]);
            }
            if last.code == OpCode::CallInd
                && let Some(check) = checked.take()
            {
                last = Op::new(OpCode::CallInd, &[last.inputs[0], Varnode::constant(check, 8)]);
            }
            ir.push(at, last);
        }
        ir.add_block(block.id, block.start, block.end, first..ir.len());
        ir.blocks_mut().last_mut().expect("add_block just pushed").succs = block.succs.clone();
    }
    if changed { LiftedFunc { ir, ..low } } else { low }
}

/// The slot of the `jmp [slot]` at `at`, or behind direct jumps from there.
#[must_use]
pub fn jump_slot(code: &dyn CodeSource, bits: u32, mut at: u64) -> Option<u64> {
    let relative = |at: u64, len: u64, by: &[u8]| {
        let by = i32::from_le_bytes(by.try_into().ok()?);
        Some(at.wrapping_add(len).wrapping_add_signed(i64::from(by)))
    };
    for _ in 0..=JUMPS {
        let bytes = code.bytes_at(at, 6)?;
        match *bytes {
            [0xEB, by, ..] => at = at.wrapping_add(2).wrapping_add_signed(i64::from(by as i8)),
            [0xE9, ..] => at = relative(at, 5, &bytes[1..5])?,
            [0xFF, 0x25, ..] if bits == 64 => return relative(at, 6, &bytes[2..]),
            [0xFF, 0x25, ..] => {
                return Some(u64::from(u32::from_le_bytes(bytes[2..].try_into().ok()?)));
            }
            _ => return None,
        }
    }
    None
}
