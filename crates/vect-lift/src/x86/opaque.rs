//! Instructions without a lift of their own, as opaque nodes.
//!
//! One instruction the lifter refuses leaves its whole function without a
//! text. What an instruction reads and writes is known without knowing what it
//! computes: the decoder names both. The node here reads everything the
//! instruction reads, and every place it writes gets a value of its own, a
//! *part* of the node ([`part`]).
//!
//! Refused, because the rest of the function would be wrong after them:
//! control transfers, a changed stack pointer, registers without a slot (MMX,
//! masks, control registers), memory the operands do not name, and x87, whose
//! stack the decoder does not name.

use iced_x86::{
    CpuidFeature, FlowControl, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register,
    UsedRegister,
};
use vect_ir::{IntrinsicId, Op, OpCode, Varnode};

use super::intrinsic::{flags_in, immediate_width, reads, writes};
use super::operand::{Emitter, effective_address, op_size, write_register};
use super::regfile;
use crate::LiftError;

/// Node numbers are iced's encodings below this bit and a part above it.
const PART_SHIFT: u32 = 16;

/// The node for what the instruction `code` leaves in its place number `k`.
/// Part 0 is the instruction itself.
#[must_use]
pub(super) fn part(code: u32, k: u32) -> IntrinsicId {
    IntrinsicId(code | k << PART_SHIFT)
}

/// The encoding and the part of a node's number.
pub(super) fn encoding(id: IntrinsicId) -> (u32, u32) {
    (id.0 & ((1 << PART_SHIFT) - 1), id.0 >> PART_SHIFT)
}

/// Whether the node only gives a value: one that nothing reads can go. The
/// instruction's effects belong to its part 0, and a floating-point operation
/// has none.
#[must_use]
pub fn is_value(id: IntrinsicId) -> bool {
    encoding(id).1 != 0 || super::scalar_fp::scalar_fp(id).is_some()
}

/// The widest value one operation carries.
const WORD: u16 = 16;

/// A place an instruction writes.
enum Place {
    Register(Register),
    Vector(Varnode),
    Memory { addr: Varnode, size: u16 },
    Flag(Varnode),
}

impl Place {
    fn size(&self) -> Option<u16> {
        match self {
            Place::Register(r) => regfile::varnode_of(*r).map(|v| v.size),
            Place::Vector(v) | Place::Flag(v) => Some(v.size),
            Place::Memory { size, .. } => Some(*size),
        }
    }
}

/// The slot of a vector register: the low half of a `ymm`, which is all the
/// model has of it.
fn vector(r: Register) -> Option<Varnode> {
    if !r.is_vector_register() {
        return None;
    }
    let n = u8::try_from(r.number()).ok().filter(|n| *n < 16)?;
    Some(regfile::xmm(n))
}

fn slot(r: Register) -> Option<Varnode> {
    vector(r).or_else(|| regfile::varnode_of(r).filter(|_| regfile::is_general_purpose(r)))
}

impl super::X86Lifter {
    pub(super) fn lift_opaque(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let refuse = |why: &str| LiftError::Unsupported(format!("{:?} ({why})", insn.mnemonic()));
        if insn.flow_control() != FlowControl::Next {
            return Err(refuse("transfers control"));
        }
        let x87 = |f: &CpuidFeature| {
            use CpuidFeature as F;
            matches!(f, F::FPU | F::FPU287 | F::FPU387 | F::FPU387SL_ONLY | F::FPU287XL_ONLY)
        };
        if insn.cpuid_features().iter().any(x87) || insn.fpu_stack_increment_info().writes_top() {
            return Err(refuse("x87"));
        }
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(insn);
        let (ptr, bits) = (self.pointer_size_inner(), self.bits_inner());
        let mut e = Emitter::new(out, insn.ip());
        let mut inputs: Vec<Varnode> = Vec::new();
        let mut places: Vec<Place> = Vec::new();
        // Registers the operands name: the rest of the used ones is implicit.
        let mut named =
            vec![insn.memory_base().full_register(), insn.memory_index().full_register()];
        let mut memory = false;
        for i in 0..insn.op_count() {
            let access = info.op_access(i);
            match insn.op_kind(i) {
                OpKind::Register => {
                    let r = insn.op_register(i);
                    named.push(r.full_register());
                    let v = slot(r).ok_or_else(|| refuse("a register without a slot"))?;
                    if reads(access) {
                        inputs.push(v);
                    }
                    if writes(access) {
                        places.push(vector(r).map_or(Place::Register(r), Place::Vector));
                    }
                }
                OpKind::Memory => {
                    memory = true;
                    let addr = effective_address(&mut e, insn, ptr)?;
                    if access == OpAccess::NoMemAccess {
                        inputs.push(addr);
                        continue;
                    }
                    let size = op_size(insn, i).filter(|s| *s <= 64);
                    let size = size.ok_or_else(|| refuse("memory of unknown size"))?;
                    let mut at = 0;
                    while at < size {
                        let left = size - at;
                        let size = [WORD, 8, 4, 2, 1].into_iter().find(|w| *w <= left).unwrap_or(1);
                        let place = e.temp(ptr);
                        let offset = Varnode::constant(u64::from(at), ptr);
                        e.binary(OpCode::IntAdd, place, addr, offset);
                        if reads(access) {
                            let value = e.temp(size);
                            e.unary(OpCode::Load, value, place);
                            inputs.push(value);
                        }
                        if writes(access) {
                            places.push(Place::Memory { addr: place, size });
                        }
                        at += size;
                    }
                }
                kind => {
                    let width = immediate_width(kind).ok_or_else(|| refuse("its operand"))?;
                    inputs.push(Varnode::constant(insn.immediate(i), width));
                }
            }
        }
        if info.used_memory().len() > usize::from(memory) {
            return Err(refuse("memory its operands do not name"));
        }
        let implicit = |r: &&UsedRegister| {
            !named.contains(&r.register().full_register()) && !r.register().is_segment_register()
        };
        for used in info.used_registers().iter().filter(implicit) {
            let r = used.register();
            let v = slot(r).ok_or_else(|| refuse("a register without a slot"))?;
            if reads(used.access()) {
                inputs.push(v);
            }
            if writes(used.access()) {
                places.push(vector(r).map_or(Place::Register(r), Place::Vector));
            }
        }
        let stack =
            |p: &Place| matches!(p, Place::Register(r) if r.full_register() == Register::RSP);
        if places.iter().any(stack) {
            return Err(refuse("changes the stack pointer"));
        }
        let m = insn.mnemonic();
        inputs.extend(flags_in(insn.rflags_read(), m)?);
        // A flag the manuals leave undefined has a value nobody knows.
        let flags = flags_in(insn.rflags_written() | insn.rflags_undefined(), m)?;
        places.extend(flags.into_iter().map(Place::Flag));

        let code = insn.code() as u32;
        if places.is_empty() {
            e.push(Op::new(OpCode::Intrinsic(part(code, 0)), &inputs));
        }
        // Every value before the first write: a place may be an input.
        let mut values = Vec::with_capacity(places.len());
        for (k, place) in (0..).zip(&places) {
            let size = place.size().ok_or_else(|| refuse("a register without a slot"))?;
            let value = e.temp(size);
            e.push(Op::with_output(OpCode::Intrinsic(part(code, k)), value, &inputs));
            values.push(value);
        }
        for (place, value) in places.iter().zip(values) {
            match place {
                Place::Register(r) => {
                    write_register(&mut e, *r, value, bits).expect("the slot was found above");
                }
                Place::Vector(v) | Place::Flag(v) => e.unary(OpCode::Copy, *v, value),
                Place::Memory { addr, .. } => e.push(Op::new(OpCode::Store, &[*addr, value])),
            }
        }
        for (mask, value) in [(insn.rflags_cleared(), 0), (insn.rflags_set(), 1)] {
            for flag in flags_in(mask, m)? {
                e.unary(OpCode::Copy, flag, Varnode::constant(value, 1));
            }
        }
        Ok(())
    }
}
