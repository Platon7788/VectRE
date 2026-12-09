//! One instruction of the state proof: its effect on the abstract machine
//! and the checks that keep the record private.
//!
//! Order per instruction: `FS` operands are classified first (`fs`), then
//! register reads (`uses`), then memory accesses (`memory`), then the
//! register effect (`call` or `transfer`), then the `FS` effect, then the
//! checks on the result (`after`). Nothing returns early: an `FS` operand
//! does not exempt the rest of the instruction.

mod call;
mod fs;
mod memory;
mod transfer;

use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, UsedMemory,
};

use rdex::facts::{PrologForm, RecordBase};

use super::machine::{EBP, ESP, Machine, Phase, State, Val, gpr};
use super::{Ctx, EhRefusal, Found, Proof, RegistrationFault, RegistrationForm};

type R = EhRefusal;

/// Run `i` on `m`.
pub(super) fn step(
    ctx: &Ctx<'_>,
    found: &mut Found,
    info: &mut InstructionInfoFactory,
    m: &mut Machine,
    i: &Instruction,
) -> Proof<()> {
    let pc = i.ip();
    if i.mnemonic() == Mnemonic::Std && m.phase != Phase::Unregistered {
        // String operations are checked for DF = 0 (the ABI's state).
        return Err(R::DirectionFlag { pc });
    }
    let facts = info.info(i);
    let used: Vec<UsedMemory> = facts
        .used_memory()
        .iter()
        .filter(|u| u.access() != OpAccess::NoMemAccess)
        .copied()
        .collect();
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for u in facts.used_registers() {
        let Some(n) = gpr(u.register()) else { continue };
        match u.access() {
            OpAccess::Read | OpAccess::CondRead => reads.push(n),
            OpAccess::Write | OpAccess::CondWrite => writes.push(n),
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                reads.push(n);
                writes.push(n);
            }
            _ => {}
        }
    }
    if let Phase::Registered(State::Merged { a, b }) = m.phase
        && may_raise(ctx, found.record, m, i, &used)
    {
        // A throw point with no one state (`State`).
        return Err(R::StateConflict { pc, a, b });
    }
    let fs = fs::classify(m, i, &used)?;
    let zero_idiom = matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Sub)
        && i.op_count() == 2
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register();
    if !zero_idiom {
        uses(found, m, i, &reads, fs.restore_source())?;
    }
    let odd_write = facts.used_registers().iter().any(|u| {
        gpr(u.register()).is_none() && !matches!(u.access(), OpAccess::Read | OpAccess::CondRead)
    });
    if !zero_idiom && escapes(found, m, i, &reads, &used, odd_write) {
        found.trace.escapes.insert(pc);
    }
    let accessed = memory::accesses(ctx, found, m, i, &used)?;
    let before = m.clone();
    if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        call::call(ctx, found, m, i)?;
    } else {
        transfer::transfer(found, m, i, &reads, &writes, &accessed, zero_idiom)?;
    }
    fs::apply(ctx, found, m, &before, i, fs)?;
    after(found, &before, m, i)
}

/// `FI_EHS_FLAG` of MSVC's `ehdata.h`: the function was compiled with
/// `/EHs`. rdex defines it, but its facade (`rdex::facts`) does not export it
/// yet. Replace this with the facade's constant once it does.
const FI_EHS_FLAG: u32 = 0x1;

/// Whether `i` may be a throw point, for a merged state ([`State`]).
///
/// A call always is. Under `/EHs` (the frame's `FuncInfo` says
/// `FI_EHS_FLAG`) nothing else is: a C++ exception enters the frame only
/// from a call. Otherwise (`/EHa`, or flags not known: the proof's
/// [`super::ThrowPoints::EveryInstruction`]) a hardware exception can be
/// caught too, so an instruction is no throw point only when it cannot
/// fault: an integer operation without division on general registers, whose
/// memory operands are all the `FS` head word, words from `ESP`'s push slot
/// up (`ESP` a stack value), or exact words of the frame at or above that
/// slot (above the record's start when `ESP` is not exact: every `ESP` since
/// the record was pushed is below it). Such a word is the thread's stack,
/// committed or grown by the system on first touch; a stack overflow is not
/// modelled. `record` is the record's start.
fn may_raise(
    ctx: &Ctx<'_>,
    record: Option<i32>,
    m: &Machine,
    i: &Instruction,
    used: &[UsedMemory],
) -> bool {
    use Mnemonic as M;
    if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        return true;
    }
    let synchronous = ctx.frame.flags & FI_EHS_FLAG != 0;
    if synchronous {
        return false;
    }
    let integer = matches!(
        i.mnemonic(),
        M::Mov
            | M::Movzx
            | M::Movsx
            | M::Lea
            | M::Push
            | M::Pop
            | M::Add
            | M::Adc
            | M::Sub
            | M::Sbb
            | M::And
            | M::Or
            | M::Xor
            | M::Cmp
            | M::Test
            | M::Inc
            | M::Dec
            | M::Neg
            | M::Not
            | M::Shl
            | M::Shr
            | M::Sar
            | M::Rol
            | M::Ror
            | M::Xchg
            | M::Nop
            | M::Cdq
            | M::Imul
            | M::Mul
            | M::Jmp
    ) || (i.condition_code() != iced_x86::ConditionCode::None
        && (0..i.op_count())
            .all(|k| i.op_kind(k) != OpKind::Register || !i.op_register(k).is_st()));
    // A segment, control or debug register operand can fault.
    let gprs =
        (0..i.op_count()).all(|k| i.op_kind(k) != OpKind::Register || i.op_register(k).is_gpr());
    // The words a frame access may touch without a fault: from `ESP`'s push
    // slot up when `ESP` is exact, else from the record up (above every
    // `ESP` the function had since it pushed the record).
    let floor = m.esp().map(|sp| sp - 4).or(record).unwrap_or(i32::MAX);
    let exact = used.iter().all(|u| {
        if u.segment() == iced_x86::Register::FS {
            return u.base() == iced_x86::Register::None
                && u.index() == iced_x86::Register::None
                && u.displacement() == 0;
        }
        let scale = u.scale().max(1);
        let disp = u.displacement() as u32 as i32;
        // `ESP` is the thread's stack pointer whatever E2 knows of its
        // offset: the words from its push slot up are the committed stack.
        if u.base() == iced_x86::Register::ESP && u.index() == iced_x86::Register::None {
            return disp >= -4 && m.get(ESP).stack();
        }
        matches!(
            memory::resolve(m, u.base(), u.index(), scale, disp),
            memory::Addr::Exact(at) if at >= floor
        )
    });
    !(integer && gprs && exact && !memory::string_op(i))
}

/// Whether `i` is a repeated string operation (the CFG gives it a
/// self-edge; [`step`] covers all its repetitions at once).
pub(super) fn repeated(i: &Instruction) -> bool {
    memory::string_op(i) && memory::rep(i)
}

/// The record's start while it is registered on this path.
fn record(found: &Found, m: &Machine) -> Option<i32> {
    matches!(m.phase, Phase::Registered(_)).then_some(found.record).flatten()
}

fn inside(record: i32, at: i32) -> bool {
    (record..record + super::RECORD_SIZE).contains(&at)
}

/// Whether `n` is read as a memory operand's base or index by `i`.
fn address_reg(i: &Instruction, n: usize) -> bool {
    let r = |reg: iced_x86::Register| gpr(reg) == Some(n);
    (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
        && (r(i.memory_base()) || r(i.memory_index()))
}

/// Whether `i` reads `ESP` as a value (`push esp`, `mov eax, esp`), not as
/// the stack pointer of a push, a pop or an address.
fn esp_as_value(i: &Instruction) -> bool {
    let rmw_dst = |k: u32| k == 0 && i.mnemonic() != Mnemonic::Push;
    (0..i.op_count()).any(|k| {
        i.op_kind(k) == OpKind::Register
            && i.op_register(k) == iced_x86::Register::ESP
            && !rmw_dst(k)
    })
}

/// Whether a value that may be an address in the record leaves the
/// registers at `i`, where the proof stops following it: written to memory
/// (other than the publish's `FS` word), to a register it does not track
/// (`movd xmm0, eax`), or held in an argument register at a call. Reloaded,
/// or returned by the callee, it would
/// be `Unknown` — "no stack address" — so [`RecordDisjoint::NonStack`]
/// holds only for a function where this never happens (E4b). A value may be
/// an address in the record when it is one exactly, an index on one, some
/// stack address, or the registration's own pointer.
///
/// [`RecordDisjoint::NonStack`]: super::RecordDisjoint::NonStack
fn escapes(
    found: &Found,
    m: &Machine,
    i: &Instruction,
    reads: &[usize],
    used: &[UsedMemory],
    odd_write: bool,
) -> bool {
    let Some(rec) = found.record else { return true };
    let may = |v: Val| match v {
        Val::Frame(at) | Val::FrameIndexed(at) => inside(rec, at),
        Val::StackAny | Val::RecordPtr => true,
        _ => false,
    };
    let call = matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
    if call {
        // The registers a callee may take arguments in (thiscall, fastcall,
        // an LTCG convention in `EAX`); it clobbers them, so it is their only
        // reader. The non-volatile ones it must preserve: reading them as
        // arguments is outside the conventions the whole proof assumes
        // (as is writing through a record pointer it was not passed).
        return [0, 1, 2].into_iter().any(|n| may(m.get(n)));
    }
    let fs = used.iter().any(|u| u.segment() == iced_x86::Register::FS);
    let stores = used.iter().any(|u| !matches!(u.access(), OpAccess::Read | OpAccess::CondRead));
    if !(odd_write || (stores && !fs)) {
        return false;
    }
    reads.iter().any(|&n| {
        let value = if n == ESP { esp_as_value(i) } else { !address_reg(i, n) };
        value && may(m.get(n))
    })
}

/// Reads of registers: no chain value and no record address may reach
/// ordinary code while the record is registered. `allowed` is the restore's
/// source.
fn uses(
    found: &mut Found,
    m: &Machine,
    i: &Instruction,
    reads: &[usize],
    allowed: Option<usize>,
) -> Proof<()> {
    let pc = i.ip();
    for &n in reads.iter().filter(|&&n| Some(n) != allowed) {
        let v = m.get(n);
        match m.phase {
            Phase::Pre if v.chain() => {
                // The old head may only go into a stack word of the record.
                let store = i.mnemonic() == Mnemonic::Push
                    || (i.mnemonic() == Mnemonic::Mov
                        && i.op0_kind() == OpKind::Memory
                        && i.op1_kind() == OpKind::Register);
                if !store || address_reg(i, n) {
                    return Err(R::ChainValueUse { pc });
                }
                found.trace.chain_stores.insert(pc);
            }
            Phase::Registered(_) if v.chain() => return Err(R::ChainValueUse { pc }),
            Phase::Registered(_) if v == Val::RecordPtr => return Err(R::SlotEscape { pc }),
            Phase::Registered(_) if n == ESP => {
                if esp_as_value(i)
                    && let (Some(rec), Some(at)) = (found.record, v.frame())
                    && inside(rec, at)
                {
                    return Err(R::SlotEscape { pc });
                }
            }
            Phase::Registered(_) if !address_reg(i, n) => {
                if let (Some(rec), Some(at)) = (found.record, v.frame())
                    && inside(rec, at)
                {
                    return Err(R::SlotEscape { pc });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Publish the record at `value` (inline form).
fn register(ctx: &Ctx<'_>, found: &mut Found, m: &mut Machine, pc: u64, value: Val) -> Proof<()> {
    let fault = |fault| R::BadRegistration { pc, fault };
    let rec = value.frame().ok_or(fault(RegistrationFault::NotFrame))?;
    let word = |off: i32| m.words.get(&(rec + off)).copied();
    if word(0) != Some(Val::OldHead) {
        return Err(fault(RegistrationFault::Next));
    }
    if word(super::in_record(&ctx.place, ctx.place.handler_disp))
        != Some(Val::Const(ctx.handler_va as u32))
    {
        return Err(fault(RegistrationFault::Handler));
    }
    if word(super::in_record(&ctx.place, ctx.place.state_disp)) != Some(Val::Const(u32::MAX)) {
        return Err(fault(RegistrationFault::InitialState));
    }
    // The record must be where the fact puts it: from `EBP`, which the
    // prologue set (the frame pointer the funclets receive), or from `ESP`
    // at entry for a frame without a frame pointer.
    let placed = match ctx.place.base {
        RecordBase::Ebp => m.get(EBP) == Val::Frame(rec - ctx.place.next_disp),
        RecordBase::EntryEsp => rec == ctx.place.next_disp,
        _ => false,
    };
    if !placed {
        return Err(R::LayoutMismatch { pc });
    }
    registered(ctx, found, m, pc, rec, RegistrationForm::Inline)
}

/// The record at `rec` is published by `form`, which must be the prologue
/// form rdex reports.
fn registered(
    ctx: &Ctx<'_>,
    found: &mut Found,
    m: &mut Machine,
    pc: u64,
    rec: i32,
    form: RegistrationForm,
) -> Proof<()> {
    let base = ctx.image.base();
    let fact = match (form, ctx.form) {
        (RegistrationForm::Inline, PrologForm::Inline) => true,
        (RegistrationForm::Helper { helper }, PrologForm::Helper { rva, .. }) => {
            base.checked_add(u64::from(rva)) == Some(helper)
        }
        _ => false,
    };
    if !fact {
        return Err(R::LayoutMismatch { pc });
    }
    if m.phase != Phase::Pre
        || found.record.is_some_and(|r| r != rec)
        || found.form.is_some_and(|f| f != form)
    {
        return Err(R::BadRegistration { pc, fault: RegistrationFault::Again });
    }
    found.record = Some(rec);
    found.form = Some(form);
    found.registrations.insert(pc);
    m.phase = Phase::Registered(State::Known(-1));
    m.words.clear();
    // An address of the record still in a register is poison from now on.
    m.retag(|v| v.frame().filter(|&at| inside(rec, at)).map(|_| Val::RecordPtr));
    Ok(())
}

/// After the step: no register received a record address, and the stack
/// stays below a registered record (above it, the path has left the frame
/// without restoring the head).
fn after(found: &Found, before: &Machine, m: &Machine, i: &Instruction) -> Proof<()> {
    let pc = i.ip();
    let Some(rec) = record(found, m) else { return Ok(()) };
    for n in (0..8).filter(|&n| n != ESP) {
        if m.get(n) != before.get(n)
            && let Some(at) = m.get(n).frame()
            && inside(rec, at)
        {
            return Err(R::SlotEscape { pc });
        }
    }
    if m.esp().is_some_and(|sp| sp > rec) {
        return Err(R::MissingRestore { pc });
    }
    Ok(())
}
