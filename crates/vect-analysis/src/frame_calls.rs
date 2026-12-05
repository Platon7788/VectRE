//! Normal-return stack effects of body-certified x86 CRT frame helpers.
//!
//! The original call stays opaque. After its ordinary return-address pop,
//! ESP is again the pre-call ESP, `S`. The observed frame operations then
//! run on that stack. This does not model exception transfer, the thread's
//! registration chain, cookies, flags, or other opaque effects of the call.

use vect_ir::{BlockIr, FuncIr, ImageHashMap, IntrinsicId, Op, OpCode, OpId, Space, Varnode};

use crate::LiftedFunc;

/// Projection of the observed caller-frame effect (x86 only).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FrameCallEffect {
    /// The new EBP and the zero-local ESP are offsets from pre-call ESP.
    /// Save old EBP at new EBP and the listed GPRs relative to new ESP.
    Enter { ebp: i32, esp: i32, locals: Option<u8>, saved: Vec<(u8, i32)>, clobbered: u16 },
    /// Load the listed GPRs relative to pre-call ESP and EBP from its old
    /// slot, leaving ESP at old EBP + 4.
    Leave { restored: Vec<(u8, i32)>, clobbered: u16 },
}

impl FrameCallEffect {
    fn registers(&self) -> (&[(u8, i32)], u16) {
        match self {
            Self::Enter { saved, clobbered, .. } => (saved, *clobbered),
            Self::Leave { restored, clobbered } => (restored, *clobbered),
        }
    }

    fn supported(&self) -> bool {
        let (slots, clobbered) = self.registers();
        // SP/BP are explicit below. The opaque call can forget only the
        // ABI-volatile GPRs, so do not adopt an effect clobbering another one.
        let mut seen = 0u8;
        clobbered & !0b111 == 0
            && slots.iter().all(|&(reg, _)| {
                if reg >= 8 || matches!(reg, 4 | 5) || seen & (1 << reg) != 0 {
                    return false;
                }
                seen |= 1 << reg;
                true
            })
    }
}

const SP: Varnode = Varnode { space: Space::Register, offset: 32, size: 4 };
const BP: Varnode = Varnode { space: Space::Register, offset: 40, size: 4 };
// Analysis-only: the frame caller contains an opaque stack-register write.
// Unlike a missing ABI purge this must not prove that ESP or EBP was kept.
const UNKNOWN_FRAME_RETURN: IntrinsicId = IntrinsicId(0x8000_5301);

fn imm(offset: i32) -> Varnode {
    Varnode::constant(u64::from(offset as u32), 4)
}

fn reg(index: u8) -> Varnode {
    Varnode::reg(u64::from(index) * 8, 4)
}

/// This instruction's call is followed by explicit ESP arithmetic. A
/// normal lifted call ends its group; don't infer an additional ABI purge
/// at a modeled site or carry pre-frame pushes into later call heuristics.
pub fn has_frame_return<'a>(ops_after_call: impl IntoIterator<Item = &'a Op>) -> bool {
    ops_after_call.into_iter().any(|op| op.output == Some(SP))
}

pub(crate) fn is_frame_call(ir: &FuncIr, id: OpId) -> bool {
    has_frame_return(ir.ops_of_insn(id).filter(|(i, _)| i.index() > id.index()).map(|(_, op)| op))
}

pub(crate) fn has_opaque_frame(func: &LiftedFunc) -> bool {
    func.ir.ops().any(|(_, op)| op.code == OpCode::Intrinsic(UNKNOWN_FRAME_RETURN))
}

/// Recognize the lowerer's exact 4-byte PUSH suffix. The prefix may read
/// the operand but may not write SP or memory. A nonconstant push still
/// proves which slot has been placed on the stack by that instruction.
fn pushed_word(ops: &[(u64, &Op)]) -> Option<Option<Varnode>> {
    let tail = ops.get(ops.len().checked_sub(4)?..)?;
    let [(_, capture), (_, sub), (_, address), (_, store)] = tail else { return None };
    let value = capture.output.filter(|v| v.space == Space::Temp && v.size == 4)?;
    let slot = address.output.filter(|v| v.space == Space::Temp && v.size == 4)?;
    let source = *capture.inputs.first()?;
    if capture.code != OpCode::Copy
        || capture.inputs.len() != 1
        || source.size != 4
        || sub.code != OpCode::IntSub
        || sub.output != Some(SP)
        || sub.inputs.as_slice() != [SP, imm(4)]
        || address.code != OpCode::Copy
        || address.inputs.as_slice() != [SP]
        || store.code != OpCode::Store
        || store.inputs.as_slice() != [slot, value]
        || ops[..ops.len() - 4].iter().any(|(_, op)| {
            op.output.is_some_and(|v| v.space != Space::Temp)
                || !matches!(
                    op.code,
                    OpCode::Copy | OpCode::Load | OpCode::IntAdd | OpCode::IntMult
                )
        })
    {
        return None;
    }
    Some((source.space == Space::Const).then_some(source))
}

fn known_arg(
    low: &LiftedFunc,
    block: &BlockIr,
    mut before: &[(u64, &Op)],
    call: u64,
    index: u8,
) -> Option<Varnode> {
    for pos in 0..=index {
        let at = before.last()?.0;
        let start = before.iter().rposition(|(addr, _)| *addr != at).map_or(0, |i| i + 1);
        let source = pushed_word(&before[start..])?;
        if pos == index {
            if low.refused.iter().any(|r| r.block == block.id && (at..call).contains(&r.addr)) {
                return None;
            }
            return source;
        }
        before = &before[..start];
    }
    None
}

struct Rewrite {
    before: Vec<Op>,
    after: Vec<Op>,
    position: u64,
}

impl Rewrite {
    fn unknown() -> Self {
        Self {
            before: Vec::new(),
            after: (0..8)
                .map(reg)
                .map(|r| Op::with_output(OpCode::Intrinsic(UNKNOWN_FRAME_RETURN), r, &[r]))
                .collect(),
            position: 0,
        }
    }

    fn new(effect: &FrameCallEffect, group: &[(u64, &Op)], known: Option<Varnode>) -> Self {
        let end = group
            .iter()
            .flat_map(|(_, op)| op.inputs.iter().copied().chain(op.output))
            .filter(|v| v.space == Space::Temp)
            .map(|v| v.end())
            .max()
            .unwrap_or(0);
        let mut out =
            Self { before: Vec::new(), after: Vec::new(), position: end.next_multiple_of(16) };
        out.model(effect, known);
        out
    }

    fn temp(&mut self) -> Varnode {
        let t = Varnode::temp(self.position, 4);
        self.position += 16;
        t
    }

    fn capture(&mut self, value: Varnode) -> Varnode {
        let t = self.temp();
        self.before.push(Op::with_output(OpCode::Copy, t, &[value]));
        t
    }

    fn model(&mut self, effect: &FrameCallEffect, known: Option<Varnode>) {
        let (slots, clobbered) = effect.registers();
        let kept: Vec<_> = (0..3)
            .filter(|&n| {
                clobbered & (1 << n) == 0
                    && !(matches!(effect, FrameCallEffect::Leave { .. })
                        && slots.iter().any(|&(r, _)| r == n))
            })
            .map(|n| (reg(n), self.capture(reg(n))))
            .collect();
        match *effect {
            FrameCallEffect::Enter { ebp, esp, locals, .. } => {
                let amount = locals.map(|index| {
                    known.unwrap_or_else(|| {
                        let address = self.temp();
                        let value = self.temp();
                        self.before.push(Op::with_output(
                            OpCode::IntAdd,
                            address,
                            &[SP, imm(4 * i32::from(index))],
                        ));
                        self.before.push(Op::with_output(OpCode::Load, value, &[address]));
                        value
                    })
                });
                let saved: Vec<_> =
                    slots.iter().map(|&(r, off)| (self.capture(reg(r)), off)).collect();
                let new_bp = self.temp();
                self.after.push(Op::with_output(OpCode::IntAdd, new_bp, &[SP, imm(ebp)]));
                self.after.push(Op::new(OpCode::Store, &[new_bp, BP]));
                self.after.push(Op::with_output(OpCode::Copy, BP, &[new_bp]));
                self.after.push(Op::with_output(OpCode::IntAdd, SP, &[SP, imm(esp)]));
                if let Some(amount) = amount {
                    self.after.push(Op::with_output(OpCode::IntSub, SP, &[SP, amount]));
                }
                for (value, off) in saved {
                    let at = self.temp();
                    self.after.push(Op::with_output(OpCode::IntAdd, at, &[SP, imm(off)]));
                    self.after.push(Op::new(OpCode::Store, &[at, value]));
                }
            }
            FrameCallEffect::Leave { .. } => {
                for &(r, off) in slots {
                    let at = self.temp();
                    self.after.push(Op::with_output(OpCode::IntAdd, at, &[SP, imm(off)]));
                    self.after.push(Op::with_output(OpCode::Load, reg(r), &[at]));
                }
                self.after.push(Op::with_output(OpCode::IntAdd, SP, &[BP, imm(4)]));
                self.after.push(Op::with_output(OpCode::Load, BP, &[BP]));
            }
        }
        for (reg, value) in kept {
            self.after.push(Op::with_output(OpCode::Copy, reg, &[value]));
        }
    }
}

/// Apply certificates to direct calls with a possible normal continuation.
/// No change to a tail jump or a call with no continuation. At a known
/// helper site with invalidated/unsupported evidence the stack is opaque.
#[must_use]
pub fn apply_frame_calls(
    low: LiftedFunc,
    effects: &ImageHashMap<u64, FrameCallEffect>,
    certificates_current: bool,
) -> LiftedFunc {
    if low.bits != 32 || effects.is_empty() {
        return low;
    }
    let ops: Vec<_> = low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    let mut rewrites = ImageHashMap::default();
    for block in low.ir.blocks() {
        let mut first = block.ops.start;
        while first < block.ops.end {
            let at = ops[first].0;
            let end = first + ops[first..block.ops.end].partition_point(|(addr, _)| *addr == at);
            let call = ops[end - 1].1;
            if call.code == OpCode::Call
                && (end != block.ops.end || !block.succs.is_empty())
                && let Some(target) = call.inputs.first().filter(|v| v.space == Space::Const)
                && let Some(effect) = effects.get(&target.offset)
            {
                if !certificates_current || !effect.supported() {
                    rewrites.insert(first, (end, Rewrite::unknown()));
                    first = end;
                    continue;
                }
                let known = match effect {
                    FrameCallEffect::Enter { locals: Some(index), .. } => {
                        known_arg(&low, block, &ops[block.ops.start..first], at, *index)
                    }
                    _ => None,
                };
                rewrites.insert(first, (end, Rewrite::new(effect, &ops[first..end], known)));
            }
            first = end;
        }
    }
    if rewrites.is_empty() {
        return low;
    }
    let mut ir = FuncIr::new();
    for block in low.ir.blocks() {
        let start = ir.len();
        let mut i = block.ops.start;
        while i < block.ops.end {
            if let Some((end, r)) = rewrites.remove(&i) {
                let at = ops[i].0;
                for op in r
                    .before
                    .into_iter()
                    .chain(ops[i..end].iter().map(|(_, op)| (*op).clone()))
                    .chain(r.after)
                {
                    ir.push(at, op);
                }
                i = end;
            } else {
                let (at, op) = ops[i];
                ir.push(at, op.clone());
                i += 1;
            }
        }
        ir.add_block(block.id, block.start, block.end, start..ir.len());
        ir.blocks_mut().last_mut().expect("added block").succs.clone_from(&block.succs);
    }
    LiftedFunc { ir, ..low }
}
