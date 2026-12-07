//! The register effect of an instruction other than a call, and the rule of
//! a state write.

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use super::super::machine::{EBP, ECX, EDI, ESI, ESP, Machine, Phase, Val, gpr};
use super::memory::{Accessed, Addr, resolve};
use super::{Ctx, Found, Proof, R, inside, record};

pub(super) fn immediate(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
    )
}

#[derive(Clone, Copy)]
enum Op {
    Mov,
    And,
    Or,
}

/// The state after an immediate `op` of `size` bytes at byte `byte` of it.
fn merge(state: i32, value: u32, byte: i32, size: i32, op: Op) -> i32 {
    let bits = (size * 8) as u32;
    let mask = if bits >= 32 { u32::MAX } else { (1u32 << bits) - 1 };
    let shift = (byte * 8) as u32;
    let field = mask << shift;
    let v = (value & mask) << shift;
    let old = state as u32;
    let new = match op {
        Op::Mov => (old & !field) | v,
        Op::And => old & (v | !field),
        Op::Or => old | v,
    };
    new as i32
}

/// A write of `size` bytes at byte `byte` of the state word: the new state.
/// Only an immediate, a register proven to hold one constant on every path
/// (`xor ecx, ecx; mov [ebp-4], ecx`, /O1), or `and`/`or` with an immediate.
pub(super) fn state_write(
    ctx: &Ctx<'_>,
    m: &Machine,
    i: &Instruction,
    state: i32,
    byte: i32,
    size: i32,
) -> Proof<i32> {
    let pc = i.ip();
    let op = match i.mnemonic() {
        Mnemonic::Mov => Op::Mov,
        Mnemonic::And => Op::And,
        Mnemonic::Or => Op::Or,
        _ if i.op_count() == 2 => return Err(R::SlotRead { pc, slot: super::super::Slot::State }),
        _ => return Err(R::StateNotConstant { pc }),
    };
    let value = match (op, i.op1_kind()) {
        (_, k) if immediate(k) => i.immediate(1) as u32,
        (Op::Mov, OpKind::Register) => match m.reg(i.op1_register()) {
            Val::Const(c) => c,
            _ => return Err(R::StateFromRegister { pc }),
        },
        (Op::Mov, _) => return Err(R::StateNotConstant { pc }),
        _ => return Err(R::SlotRead { pc, slot: super::super::Slot::State }),
    };
    let new = merge(state, value, byte, size, op);
    let ok = new == -1 || usize::try_from(new).is_ok_and(|s| s < ctx.frame.unwind_map.len());
    if ok { Ok(new) } else { Err(R::StateOutOfRange { pc, state: new }) }
}

/// The address a memory operand of `i` names, with the registers before.
fn operand_addr(old: &Machine, i: &Instruction) -> Addr {
    let scale = i.memory_index_scale().max(1);
    resolve(old, i.memory_base(), i.memory_index(), scale, i.memory_displacement32() as i32)
}

/// The value a stack address of `addr` has in a register.
fn addr_value(addr: Addr) -> Val {
    match addr {
        Addr::Exact(o) => Val::Frame(o),
        Addr::Indexed(c) => Val::FrameIndexed(c),
        Addr::AnyStack => Val::StackAny,
        Addr::Teb => Val::Teb,
        Addr::Chain => Val::ChainAny,
        Addr::Record => Val::RecordPtr,
        Addr::Foreign => Val::Unknown,
    }
}

/// The value after `add`/`sub` of `k` (a constant or an unknown value).
fn add(v: Val, k: Option<i32>, other: Val) -> Val {
    match (v, k) {
        (Val::Frame(o), Some(k)) => Val::Frame(o.wrapping_add(k)),
        (Val::FrameIndexed(o), Some(k)) => Val::FrameIndexed(o.wrapping_add(k)),
        (Val::Const(c), Some(k)) => Val::Const(c.wrapping_add(k as u32)),
        (Val::Frame(o) | Val::FrameIndexed(o), None)
            if !other.stack() && other.derived() == Val::Unknown =>
        {
            Val::FrameIndexed(o)
        }
        _ => v.join(other).derived(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn transfer(
    found: &Found,
    m: &mut Machine,
    i: &Instruction,
    reads: &[usize],
    writes: &[usize],
    accessed: &Accessed,
    zero_idiom: bool,
) -> Proof<()> {
    let pc = i.ip();
    let old = m.clone();
    let dst = (i.op_count() > 0 && i.op0_kind() == OpKind::Register)
        .then(|| i.op0_register())
        .filter(|r| r.size() == 4)
        .and_then(gpr);
    let src = |k: u32| -> Val {
        match i.op_kind(k) {
            OpKind::Register => old.reg(i.op_register(k)),
            k2 if immediate(k2) => Val::Const(i.immediate(k) as u32),
            _ => Val::Unknown,
        }
    };
    // The frame word a plain memory operand names, before registration.
    let word = || match operand_addr(&old, i) {
        Addr::Exact(at) if old.phase == Phase::Pre => old.words.get(&at).copied(),
        _ => None,
    };
    // Default: whatever is written takes the taint of the values read as
    // operands (not as addresses).
    let mut taint = Val::Unknown;
    for &n in reads.iter().filter(|&&n| !super::address_reg(i, n) && n != ESP) {
        taint = taint.join(old.get(n).derived());
    }
    for &n in writes {
        m.set(n, taint.derived());
    }
    match i.mnemonic() {
        _ if zero_idiom => {
            if let Some(d) = dst {
                m.set(d, Val::Const(0));
            }
        }
        Mnemonic::Mov if i.op0_kind() == OpKind::Memory => {
            if let Addr::Exact(at) = operand_addr(&old, i)
                && old.phase == Phase::Pre
                && i.op_count() == 2
                && i.op1_kind() != OpKind::Memory
                && i.memory_size().size() == 4
            {
                m.words.insert(at, src(1));
            }
        }
        Mnemonic::Mov => {
            if let Some(d) = dst {
                let v = match i.op1_kind() {
                    OpKind::Memory if accessed.next_load => Val::Next(pc),
                    OpKind::Memory => word().unwrap_or(Val::Unknown),
                    _ => src(1),
                };
                m.set(d, v);
            }
        }
        Mnemonic::Xchg if dst.is_some() && i.op1_kind() == OpKind::Register => {
            if let (Some(a), Some(b)) = (dst, gpr(i.op1_register())) {
                m.set(a, old.get(b));
                m.set(b, old.get(a));
            }
        }
        Mnemonic::Lea => {
            if let Some(d) = dst {
                let addr = operand_addr(&old, i);
                if let (Addr::Indexed(c), Some(rec)) = (addr, record(found, &old))
                    && inside(rec, c)
                {
                    return Err(R::SlotEscape { pc });
                }
                m.set(d, addr_value(addr));
            }
        }
        Mnemonic::Add | Mnemonic::Sub if dst.is_some() => {
            let d = dst.unwrap_or(0);
            let neg = i.mnemonic() == Mnemonic::Sub;
            let (k, other) = match i.op1_kind() {
                k if immediate(k) => (Some(i.immediate(1) as u32 as i32), Val::Unknown),
                OpKind::Register => match old.reg(i.op1_register()) {
                    Val::Const(c) => (Some(c as i32), Val::Unknown),
                    v => (None, v),
                },
                _ => (None, Val::Unknown),
            };
            let k = k.map(|k| if neg { k.wrapping_neg() } else { k });
            // `sub eax, ebx` of two stack addresses is a distance, not one.
            let v = if neg && k.is_none() && old.get(d).stack() && other.stack() {
                Val::Unknown
            } else if !neg && k.is_none() && other.stack() && !old.get(d).stack() {
                add(other, None, old.get(d))
            } else {
                add(old.get(d), k, other)
            };
            m.set(d, v);
        }
        Mnemonic::Inc | Mnemonic::Dec if dst.is_some() => {
            let d = dst.unwrap_or(0);
            let k = if i.mnemonic() == Mnemonic::Inc { 1 } else { -1 };
            m.set(d, add(old.get(d), Some(k), Val::Unknown));
        }
        Mnemonic::Push => {
            let v = match i.op0_kind() {
                OpKind::Memory => word().unwrap_or(Val::Unknown),
                _ => src(0),
            };
            m.set(ESP, old.get(ESP));
            if let Some(sp) = old.esp()
                && old.phase == Phase::Pre
                && i.stack_pointer_increment() == -4
            {
                m.words.insert(sp - 4, v);
            }
            m.bump_esp(i.stack_pointer_increment());
        }
        Mnemonic::Pop => {
            let v = match (old.phase, old.esp()) {
                (Phase::Pre, Some(sp)) => old.words.get(&sp).copied().unwrap_or(Val::Unknown),
                _ => Val::Unknown,
            };
            m.set(ESP, old.get(ESP));
            m.bump_esp(i.stack_pointer_increment());
            if let Some(d) = dst.filter(|&d| d != ESP) {
                m.set(d, v);
            }
        }
        Mnemonic::Pushfd | Mnemonic::Popfd | Mnemonic::Pushad | Mnemonic::Popad => {
            m.set(ESP, old.get(ESP));
            m.bump_esp(i.stack_pointer_increment());
        }
        Mnemonic::Leave => {
            let ebp = old.get(EBP).frame();
            let saved = match (old.phase, ebp) {
                (Phase::Pre, Some(e)) => old.words.get(&e).copied().unwrap_or(Val::Unknown),
                _ => Val::Unknown,
            };
            m.set(ESP, ebp.map_or(Val::StackAny, |e| Val::Frame(e + 4)));
            m.set(EBP, saved);
        }
        _ if accessed.elements.is_some() => strings(&old, m, i, accessed.elements.unwrap_or(0)),
        _ => {
            if writes.contains(&ESP) && i.stack_pointer_increment() != 0 {
                m.set(ESP, old.get(ESP));
                m.bump_esp(i.stack_pointer_increment());
            }
        }
    }
    Ok(())
}

/// A string operation on the stack moved its pointers by `count` elements
/// (DF = 0) and, as `rep`, counted `ECX` down to zero. `repe`/`repne` may
/// stop early: the pointers move by an unknown part of that, `ECX` is lost.
fn strings(old: &Machine, m: &mut Machine, i: &Instruction, count: u64) {
    let element = super::memory::element(i);
    let early = i.has_repe_prefix() || i.has_repne_prefix();
    let delta = i32::try_from(element.saturating_mul(i64::try_from(count).unwrap_or(i64::MAX)))
        .ok()
        .filter(|_| !early);
    for (n, reg) in [(EDI, Register::EDI), (ESI, Register::ESI)] {
        let used = (0..i.op_count()).any(|k| {
            i.op_kind(k) != OpKind::Register
                && matches!(
                    (k, reg, i.op_kind(k)),
                    (_, Register::EDI, OpKind::MemoryESEDI)
                        | (_, Register::ESI, OpKind::MemorySegESI)
                )
        });
        if used {
            let v = old.get(n);
            m.set(n, add(v, delta, Val::Unknown));
        }
    }
    if i.has_rep_prefix() {
        m.set(ECX, Val::Const(0));
    } else if early {
        m.set(ECX, Val::Unknown);
    }
}
