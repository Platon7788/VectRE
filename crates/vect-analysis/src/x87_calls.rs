//! Calls reached with values on the x87 stack.
//!
//! The calling conventions require an empty x87 stack at a call, and the
//! pipeline relies on it: a call changes `ST0` alone, a returned `double`.
//! The compiler's helpers break the rule (`vect_lift::x86::takes_x87`): they
//! take values from the stack and pop them. Nothing here knows what one of
//! them does, so after such a call the positions that held values are unknown,
//! and an opaque node names the values the call was given. It prints, and a
//! function with one is not complete.
//!
//! The depth of the stack is a range: after a call the stack holds its result
//! or nothing.

use vect_ir::{BlockId, FuncIr, ImageHashMap, Op, OpCode, Space, Varnode};
use vect_lift::x86::regfile::st;
use vect_lift::x86::x87_call;

use crate::LiftedFunc;

/// The least and the greatest number of values on the stack.
type Depth = (u8, u8);

/// What one operation does to the depth.
fn step((lo, hi): Depth, op: &Op) -> Depth {
    let moves = |to, from| {
        op.code == OpCode::Copy && op.output == Some(st(to)) && op.inputs[..] == [st(from)]
    };
    if moves(7, 6) {
        ((lo + 1).min(8), (hi + 1).min(8))
    } else if moves(6, 7) {
        (lo.saturating_sub(1), hi.saturating_sub(1))
    } else {
        (lo, hi)
    }
}

/// A transfer of control that leaves the function with its stack: a call, or
/// a jump out of a block without successors.
fn leaves(op: &Op, last: bool) -> bool {
    match op.code {
        OpCode::Call | OpCode::CallInd => true,
        OpCode::Branch | OpCode::BranchInd => last,
        _ => false,
    }
}

/// The target of a direct transfer.
fn target(op: &Op) -> Option<u64> {
    op.inputs.first().filter(|t| t.space == Space::Const).map(|t| t.offset)
}

/// `low` with the effect of its calls on the x87 stack (module comment).
/// `takes` says whether a function takes values from the stack.
#[must_use]
pub fn apply_x87_calls(low: LiftedFunc, takes: &dyn Fn(u64) -> bool) -> LiftedFunc {
    if low.bits != 32 {
        return low;
    }
    let ops: Vec<(u64, &Op)> = low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    let blocks = low.ir.blocks();
    let index: ImageHashMap<BlockId, usize> =
        blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    // The operation → the values its call is given.
    let mut given: ImageHashMap<usize, Depth> = ImageHashMap::default();
    let mut entry: Vec<Option<Depth>> = vec![None; blocks.len()];
    let first = blocks.iter().position(|b| b.start == low.entry);
    let mut work: Vec<usize> = first.into_iter().collect();
    if let Some(first) = first {
        entry[first] = Some((0, 0));
    }
    while let Some(b) = work.pop() {
        let Some(mut depth) = entry[b] else { continue };
        let block = &blocks[b];
        for k in block.ops.clone() {
            let op = ops[k].1;
            let last = k + 1 == block.ops.end && block.succs.is_empty();
            if !leaves(op, last) {
                depth = step(depth, op);
                continue;
            }
            let taken = u8::from(target(op).is_some_and(takes));
            let (lo, hi) = (depth.0.max(taken), depth.1.max(taken));
            if lo > 0 {
                given.insert(k, (lo, hi));
                depth = (0, hi);
            } else {
                given.remove(&k);
                depth = (0, 1);
            }
        }
        for succ in &block.succs {
            let Some(&s) = index.get(succ) else { continue };
            let joined = match entry[s] {
                // Paths that meet have the same depth. Ranges without a common
                // one mean code this model does not follow: the first stays.
                Some((lo, hi)) if lo.max(depth.0) <= hi.min(depth.1) => {
                    (lo.max(depth.0), hi.min(depth.1))
                }
                Some(first) => first,
                None => depth,
            };
            if entry[s] != Some(joined) {
                entry[s] = Some(joined);
                work.push(s);
            }
        }
    }
    if given.is_empty() {
        return low;
    }
    let mut ir = FuncIr::new();
    for block in blocks {
        let first = ir.len();
        for k in block.ops.clone() {
            let (at, op) = ops[k];
            let Some(&(lo, hi)) = given.get(&k) else {
                ir.push(at, op.clone());
                continue;
            };
            let call = matches!(op.code, OpCode::Call | OpCode::CallInd);
            let temps = ops[block.ops.clone()].iter().filter(|o| o.0 == at).map(|o| o.1);
            let mut temp = temps.flat_map(|o| o.inputs.iter().chain(&o.output)).fold(0, |t, v| {
                if v.space == Space::Temp { t.max(v.end().next_multiple_of(16)) } else { t }
            });
            // The values as the call finds them.
            let mut values = Vec::with_capacity(lo.into());
            for position in 0..lo {
                let value = Varnode::temp(temp, 8);
                temp += 16;
                ir.push(at, Op::with_output(OpCode::Copy, value, &[st(position)]));
                values.push(value);
            }
            let node = |part: u8| OpCode::Intrinsic(x87_call(part));
            if !call {
                ir.push(at, Op::new(node(0), &values));
                ir.push(at, op.clone());
                continue;
            }
            ir.push(at, op.clone());
            ir.push(at, Op::new(node(0), &values));
            // One value: the call took it, and `ST0` is its result as after
            // any call. More: a result, a value below or nothing anywhere.
            for position in (0..hi).filter(|_| hi > 1) {
                ir.push(at, Op::with_output(node(position + 1), st(position), &values));
            }
        }
        ir.add_block(block.id, block.start, block.end, first..ir.len());
        ir.blocks_mut().last_mut().expect("add_block just pushed").succs = block.succs.clone();
    }
    LiftedFunc { ir, ..low }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use vect_disasm::Disassembler;

    const BASE: u64 = 0x1000;
    /// A function that takes values from the stack.
    const HELPER: u64 = 0x9000;

    struct Code(Vec<u8>);

    impl crate::CodeSource for Code {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            let from = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            self.0.get(from..from + len).map(std::borrow::Cow::Borrowed)
        }

        fn is_executable(&self, addr: u64) -> bool {
            self.bytes_at(addr, 1).is_some()
        }
    }

    /// The opaque nodes the calls of `build` get, as `(part, values)`.
    fn nodes(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<(u8, usize)> {
        let mut a = CodeAssembler::new(32).unwrap();
        build(&mut a).unwrap();
        let code = Code(a.assemble(BASE).unwrap());
        let dis = Disassembler::new(32).unwrap();
        let cfg = crate::recover_cfg(&code, &dis, BASE, None);
        let lifter = vect_lift::x86::X86Lifter::new(32);
        let low = crate::lift_function(&code, &dis, &cfg, &lifter);
        assert!(low.is_complete(), "{:?}", low.refused);
        let low = apply_x87_calls(low, &|at| at == HELPER);
        let part = |op: &Op| match op.code {
            OpCode::Intrinsic(id) => (0..9).find(|k| id == x87_call(*k)),
            _ => None,
        };
        low.ir.ops().filter_map(|(_, op)| Some((part(op)?, op.inputs.len()))).collect()
    }

    #[test]
    fn ordinary_calls_are_untouched() {
        assert_eq!(
            nodes(|a| {
                a.call(0x8000)?;
                a.fstp(qword_ptr(esp))?;
                a.fld(qword_ptr(esp))?;
                a.fstp(qword_ptr(esp + 8))?;
                a.call(0x8000)?;
                a.ret()
            }),
            []
        );
    }

    #[test]
    fn a_call_under_a_value_is_given_it() {
        // One value and nothing below it: nothing but the value to name.
        let one = |a: &mut CodeAssembler| {
            a.fld(qword_ptr(esp))?;
            a.call(0x8000)?;
            a.ret()
        };
        assert_eq!(nodes(one), [(0, 1)]);
        // Two: what the call leaves in ST0 is unknown.
        let two = |a: &mut CodeAssembler| {
            a.fld(qword_ptr(esp))?;
            a.fld(qword_ptr(esp + 8))?;
            a.call(0x8000)?;
            a.fstp(qword_ptr(esp))?;
            a.ret()
        };
        assert_eq!(nodes(two), [(0, 2), (1, 2), (2, 2)]);
    }

    #[test]
    fn a_helper_takes_the_result_of_the_call_before_it() {
        let build = |a: &mut CodeAssembler| {
            a.call(0x8000)?;
            a.call(HELPER)?;
            a.ret()
        };
        assert_eq!(nodes(build), [(0, 1)]);
        let tail = |a: &mut CodeAssembler| {
            a.fld(qword_ptr(esp + 4))?;
            a.jmp(HELPER)
        };
        assert_eq!(nodes(tail), [(0, 1)]);
    }

    /// The depth does not grow around a loop: its start is reached with the
    /// same depth from both sides.
    #[test]
    fn a_loop_keeps_its_depth() {
        let build = |a: &mut CodeAssembler| {
            let mut top = a.create_label();
            a.set_label(&mut top)?;
            a.fld(qword_ptr(esp))?;
            a.fld(qword_ptr(esp + 8))?;
            a.call(0x8000)?;
            a.fstp(qword_ptr(esp))?;
            a.dec(esi)?;
            a.jne(top)?;
            a.ret()
        };
        assert_eq!(nodes(build), [(0, 2), (1, 2), (2, 2)]);
    }
}
