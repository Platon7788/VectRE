//! Proven local range of a directly indexed, unsigned-guarded jump table.
use crate::Disassembler;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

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
    /// Recognize `cmp selector,k; ja[e] default; [mov index,selector]; jmp [table+index*ptr]`.
    /// Only adjacent instructions with an unchanged register/frame selector qualify.
    /// The caller must additionally reject other entries into the admitted path.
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
        let (cmp, branch, load) = match v.as_slice() {
            [cmp, branch, jump] if jump.ip() == j.ip() => (cmp, branch, None),
            [cmp, branch, load, _] => (cmp, branch, Some(load)),
            _ => return None,
        };
        if v.windows(2).any(|w| w[0].next_ip() != w[1].ip())
            || cmp.mnemonic() != Mnemonic::Cmp
            || !matches!(branch.mnemonic(), Mnemonic::Ja | Mnemonic::Jae)
            || (branch.near_branch_target() >= branch.next_ip()
                && branch.near_branch_target() <= j.ip())
        {
            return None;
        }
        let selector_matches = if let Some(load) = load {
            load.mnemonic() == Mnemonic::Mov
                && load.op0_kind() == OpKind::Register
                && load.op0_register() == j.memory_index()
                && match (cmp.op0_kind(), load.op1_kind()) {
                    (OpKind::Register, OpKind::Register) => {
                        cmp.op0_register() == load.op1_register()
                    }
                    (OpKind::Memory, OpKind::Memory) => same_frame_slot(cmp, load),
                    _ => false,
                }
        } else {
            cmp.op0_kind() == OpKind::Register && cmp.op0_register() == j.memory_index()
        };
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
