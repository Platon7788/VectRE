//! Exact instruction shapes of bounded MSVC x64 RVA tables, optionally remapped.

use super::same_frame_slot;
use crate::Disassembler;
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

// Small, bounded proof path. Larger tables still get ordinary discovery hints.
const MAX_SELECTORS: u64 = 256;
type Bytes<'a> = (u64, &'a [u8]);

/// A local instruction-shape witness, not a proof of immutable storage or entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedRvaTable {
    /// Exact address computed by the RIP-relative LEA and added to DWORD RVAs.
    pub base: u64,
    /// Absolute address of the first unsigned DWORD RVA slot.
    pub table: u64,
    /// Absolute address of the optional map from selectors to BYTE slots.
    pub selector_table: Option<u64>,
    /// Number of original values admitted by the unsigned comparison.
    pub selectors: usize,
    /// Address of the range-check branch.
    pub guard: u64,
    /// First instruction reached by the guard's admitted fall-through.
    pub fall: u64,
}

impl Disassembler {
    /// Recognize contiguous unsigned `cmp`/`ja[e]`, the same DWORD selector
    /// extended into a register, a fixed RIP-relative base, an optional BYTE
    /// map, a zero-extending DWORD load, and the full-width `add`/`jmp`.
    /// Callers must also prove entry through the guard, ownership, and every
    /// read from immutable storage. No coverage claim follows from the shape.
    pub fn guarded_rva_jump_table(&self, bytes: &[(u64, &[u8])]) -> Option<GuardedRvaTable> {
        if self.bits() != 64 || !matches!(bytes.len(), 7 | 8) {
            return None;
        }
        if bytes.windows(2).any(|s| s[0].0.checked_add(s[0].1.len() as u64) != Some(s[1].0)) {
            return None;
        }
        let body = bytes.iter().copied().map(decode).collect::<Option<Vec<_>>>()?;
        let [cmp, branch, extend, lea, optional @ .., load, add, jump] = body.as_slice() else {
            return None;
        };
        let end = jump.ip().checked_add(jump.len() as u64)?;
        if !matches!(cmp.code(), Code::Cmp_EAX_imm32 | Code::Cmp_rm32_imm32 | Code::Cmp_rm32_imm8)
            || !matches!(cmp.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)
            || !matches!(branch.mnemonic(), Mnemonic::Ja | Mnemonic::Jae)
            || branch.op0_kind() != OpKind::NearBranch64
            || (cmp.ip()..end).contains(&branch.near_branch_target())
            || extend.code() != Code::Movsxd_r64_rm32
            || !matched_selector(cmp, extend)
        {
            return None;
        }
        // On the admitted path every value is small and nonnegative, so
        // sign-extension of the checked DWORD and zero-extension agree.
        let count =
            u64::from(cmp.immediate(1) as u32) + u64::from(branch.mnemonic() == Mnemonic::Ja);
        if !(1..=MAX_SELECTORS).contains(&count) {
            return None;
        }
        let ix = extend.op0_register();
        let br = lea.op0_register();
        let dst = load.op0_register().full_register();
        if !plain64(ix)
            || !plain64(br)
            || !plain64(dst)
            || ix == br
            || dst == br
            || lea.code() != Code::Lea_r64_m
            || lea.memory_base() != Register::RIP
            || load.code() != Code::Mov_r32_rm32
            || !load.op0_register().is_gpr32()
            || !indexed(load, br, ix, 4)
            || add.code() != Code::Add_r64_rm64
            || add.op0_kind() != OpKind::Register
            || add.op1_kind() != OpKind::Register
            || add.op0_register() != dst
            || add.op1_register() != br
            || jump.code() != Code::Jmp_rm64
            || jump.op0_kind() != OpKind::Register
            || jump.op0_register() != dst
        {
            return None;
        }
        let base = lea.ip_rel_memory_address();
        let selector_table = match optional {
            [] => None,
            [map]
                if map.code() == Code::Movzx_r32_rm8
                    && map.op0_register().full_register() == ix
                    && indexed(map, br, ix, 1) =>
            {
                Some(absolute_rva(base, map)?)
            }
            _ => return None,
        };
        Some(GuardedRvaTable {
            base,
            table: absolute_rva(base, load)?,
            selector_table,
            selectors: count as usize,
            guard: branch.ip(),
            fall: branch.next_ip(),
        })
    }
}

fn decode((addr, raw): Bytes<'_>) -> Option<Instruction> {
    let first = *raw.first()?;
    let opcode = if (0x40..=0x4f).contains(&first) { *raw.get(1)? } else { first };
    // Refuse legacy/address-size/segment prefixes, including after REX. The
    // supported instructions never need a second REX byte.
    if matches!(opcode, 0x26 | 0x2e | 0x36 | 0x3e | 0x40..=0x4f | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3)
    {
        return None;
    }
    let i = Decoder::with_ip(64, raw, addr, DecoderOptions::NONE).decode();
    (!i.is_invalid() && i.len() == raw.len()).then_some(i)
}

fn matched_selector(cmp: &Instruction, extend: &Instruction) -> bool {
    match (cmp.op0_kind(), extend.op1_kind()) {
        (OpKind::Register, OpKind::Register) => {
            let reg = cmp.op0_register();
            reg.is_gpr32() && reg != Register::ESP && reg == extend.op1_register()
        }
        (OpKind::Memory, OpKind::Memory) => {
            matches!(cmp.memory_base(), Register::RSP | Register::RBP)
                && cmp.memory_size().size() == 4
                && same_frame_slot(cmp, extend)
        }
        _ => false,
    }
}

fn plain64(reg: Register) -> bool {
    reg.is_gpr64() && reg != Register::RSP
}

fn indexed(i: &Instruction, base: Register, index: Register, scale: u32) -> bool {
    i.op1_kind() == OpKind::Memory
        && i.memory_base() == base
        && i.memory_index() == index
        && i.memory_index_scale() == scale
}

fn absolute_rva(base: u64, insn: &Instruction) -> Option<u64> {
    // This form encodes a nonnegative RVA as a signed SIB displacement.
    // Do not reinterpret a negative displacement as a positive table offset.
    let rva = i32::try_from(insn.memory_displacement64()).ok()?;
    base.checked_add(u64::try_from(rva).ok()?)
}
