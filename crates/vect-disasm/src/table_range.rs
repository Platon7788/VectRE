//! Proven local range of a directly indexed, unsigned-guarded jump table.
use crate::Disassembler;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};

mod remap;
mod rva;
pub use remap::GuardedRemap;
pub use rva::GuardedRvaTable;

/// Most instructions between the guard and the jump (`push ebx; push esi`
/// MSVC schedules there).
pub const MAX_BETWEEN: usize = 4;

/// A range proven by the immediate fall-through of an unsigned range guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedTable {
    /// Absolute address of the first pointer slot.
    pub table: u64,
    /// Number of admitted slots, not the number of distinct destinations.
    pub slots: usize,
    /// Address of the guarding branch.
    pub guard: u64,
    /// First instruction on the admitted path.
    pub fall: u64,
}

impl Disassembler {
    /// Recognize `cmp selector,k; ja[e] default; [between…]; [mov index,selector];
    /// jmp [table+index*ptr]`. Only adjacent instructions with an unchanged
    /// register/frame selector qualify. Up to [`MAX_BETWEEN`] instructions may
    /// sit after the guard (`cmp ecx,0Ah; ja L; push ebx; push esi; jmp
    /// [ecx*4+T]`): they fall through and write neither the index nor the
    /// selector register; a frame-slot selector admits none (a push moves the
    /// slot). The caller must additionally reject other entries into the
    /// admitted path.
    pub fn guarded_jump_table(&self, bytes: &[(u64, &[u8])]) -> Option<GuardedTable> {
        let mut v = Vec::new();
        for &(addr, raw) in bytes {
            let i = Decoder::with_ip(self.bits(), raw, addr, DecoderOptions::NONE).decode();
            if i.is_invalid() || i.len() != raw.len() {
                return None;
            }
            v.push(i);
        }
        let j = v.last()?;
        if j.mnemonic() != Mnemonic::Jmp
            || j.op0_kind() != OpKind::Memory
            || j.memory_base() != Register::None
            || j.memory_index() == Register::None
            || j.segment_prefix() != Register::None
            || j.memory_index_scale() != self.bits() / 8
        {
            return None;
        }
        let [cmp, branch, rest @ .., _] = v.as_slice() else { return None };
        // The last instruction before the jump loads the index from the
        // selector, or the selector is the index itself.
        let loads = |i: &Instruction| {
            i.mnemonic() == Mnemonic::Mov
                && i.op0_kind() == OpKind::Register
                && i.op0_register() == j.memory_index()
                && match (cmp.op0_kind(), i.op1_kind()) {
                    (OpKind::Register, OpKind::Register) => cmp.op0_register() == i.op1_register(),
                    (OpKind::Memory, OpKind::Memory) => same_frame_slot(cmp, i),
                    _ => false,
                }
        };
        let (between, load) = match rest {
            [between @ .., load] if loads(load) => (between, Some(load)),
            _ => (rest, None),
        };
        if between.len() > MAX_BETWEEN
            || (!between.is_empty() && cmp.op0_kind() != OpKind::Register)
            || between.iter().any(|i| {
                i.flow_control() != FlowControl::Next
                    || writes(i, j.memory_index())
                    || writes(i, cmp.op0_register())
            })
        {
            return None;
        }
        if v.windows(2).any(|w| w[0].next_ip() != w[1].ip())
            || cmp.mnemonic() != Mnemonic::Cmp
            || !matches!(branch.mnemonic(), Mnemonic::Ja | Mnemonic::Jae)
            || (branch.near_branch_target() >= branch.next_ip()
                && branch.near_branch_target() <= j.ip())
        {
            return None;
        }
        let selector_matches = load.is_some()
            || (cmp.op0_kind() == OpKind::Register && cmp.op0_register() == j.memory_index());
        let width = match cmp.op0_kind() {
            OpKind::Register => cmp.op0_register().size(),
            OpKind::Memory => cmp.memory_size().size(),
            _ => return None,
        };
        if !selector_matches || width != j.memory_index().size() || !is_immediate(cmp.op1_kind()) {
            return None;
        }
        let bound = cmp.immediate(1);
        let count = if branch.mnemonic() == Mnemonic::Ja { bound.checked_add(1)? } else { bound };
        if count == 0 || count > 4096 {
            return None;
        }
        Some(GuardedTable {
            table: j.memory_displacement64(),
            slots: count as usize,
            guard: branch.ip(),
            fall: branch.next_ip(),
        })
    }
}

/// Whether `i` may write any part of `reg` (`Register::None`: never).
fn writes(i: &Instruction, reg: Register) -> bool {
    if reg == Register::None {
        return false;
    }
    let mut factory = InstructionInfoFactory::new();
    factory.info(i).used_registers().iter().any(|u| {
        u.register().full_register() == reg.full_register()
            && matches!(
                u.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
    })
}

fn same_frame_slot(a: &Instruction, b: &Instruction) -> bool {
    matches!(a.memory_base(), Register::EBP | Register::RBP | Register::ESP | Register::RSP)
        && a.memory_base() == b.memory_base()
        && a.memory_index() == Register::None
        && b.memory_index() == Register::None
        && a.memory_displacement64() == b.memory_displacement64()
        && a.memory_size().size() == b.memory_size().size()
        && a.segment_prefix() == b.segment_prefix()
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}
