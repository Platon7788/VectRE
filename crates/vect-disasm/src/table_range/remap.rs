//! The exact 32-bit instruction shape of an MSVC compressed switch table.
use super::MAX_BETWEEN;
use crate::Disassembler;
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

const MAX_SELECTORS: u64 = 4096;
const X86_END: u64 = 1 << 32;
const SLOT: u64 = 4;
type Bytes<'a> = (u64, &'a [u8]);

/// The two table bases and selector bound of an unsigned-guarded x86 switch.
/// This is only an instruction-shape witness, not a complete target proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedRemap {
    /// Absolute base of the final 32-bit pointer table.
    pub table: u64,
    /// Absolute base of the unsigned byte-index table.
    pub selector_table: u64,
    /// Count of admitted original selectors, not pointer slots or targets.
    pub selectors: usize,
    /// Address of the unsigned guard branch.
    pub guard: u64,
    /// First instruction reached by the guard's admitted fall-through.
    pub fall: u64,
}

impl Disassembler {
    /// Recognize adjacent unprefixed 32-bit instructions:
    /// `cmp selector,k; ja[e] default; movzx index,byte [selector+S];`
    /// followed by zero or more single-byte `push r32` instructions and
    /// `jmp dword [index*4+T]`. The guard's other arm must leave the entire
    /// recognized sequence, and the final index is exactly the map output.
    ///
    /// The caller must separately prove exclusive entry through the guard,
    /// validate the selector bytes and admitted pointer entries, and prove
    /// both complete storage ranges are read-only at execution. The only
    /// admitted write is a scheduled `push r32`; it writes the stack, whose
    /// address is not proven disjoint by this decoder. Immutable table
    /// storage, not a guessed stack address, excludes a table rewrite on a
    /// non-faulting path. The indexed pointer span must not wrap at 32 bits.
    pub fn guarded_remapped_jump_table(&self, bytes: &[(u64, &[u8])]) -> Option<GuardedRemap> {
        if self.bits() != 32 {
            return None;
        }
        let [cmp, branch, map, saved @ .., jump] = bytes else { return None };
        if saved.len() > MAX_BETWEEN
            || bytes.windows(2).any(|p| instruction_end(p[0]) != Some(p[1].0))
            || saved.iter().any(|&b| !matches!(b.1, [0x50..=0x57]))
        {
            return None;
        }
        let end = instruction_end(*jump)?;
        let (cmp, branch, map, jump) =
            (decode(*cmp)?, decode(*branch)?, decode(*map)?, decode(*jump)?);
        let selector = cmp.op0_register();
        let index = map.op0_register();
        if !matches!(cmp.code(), Code::Cmp_EAX_imm32 | Code::Cmp_rm32_imm32 | Code::Cmp_rm32_imm8)
            || cmp.op0_kind() != OpKind::Register
            || !plain_gpr(selector)
            || !matches!(cmp.op1_kind(), OpKind::Immediate32 | OpKind::Immediate8to32)
            || !matches!(branch.mnemonic(), Mnemonic::Ja | Mnemonic::Jae)
            || branch.op0_kind() != OpKind::NearBranch32
            || (cmp.ip()..end).contains(&branch.near_branch_target())
            || map.code() != Code::Movzx_r32_rm8
            || map.op0_kind() != OpKind::Register
            || !plain_gpr(index)
            || map.op1_kind() != OpKind::Memory
            || map.memory_base() != selector
            || map.memory_index() != Register::None
            || !absolute_displacement(&map)
            || jump.code() != Code::Jmp_rm32
            || jump.op0_kind() != OpKind::Memory
            || jump.memory_base() != Register::None
            || jump.memory_index() != index
            || jump.memory_index_scale() != SLOT as u32
            || !absolute_displacement(&jump)
        {
            return None;
        }

        // The compare uses the 32-bit bit pattern of either immediate form;
        // imm8 is sign extended by the instruction before that comparison.
        let bound = u64::from(cmp.immediate(1) as u32);
        let selectors = bound + u64::from(branch.mnemonic() == Mnemonic::Ja);
        let selector_table = u64::from(map.memory_displacement32());
        let table = u64::from(jump.memory_displacement32());
        if !(1..=MAX_SELECTORS).contains(&selectors)
            || selector_table + selectors > X86_END
            || table + SLOT > X86_END
        {
            return None;
        }
        Some(GuardedRemap {
            table,
            selector_table,
            selectors: usize::try_from(selectors).ok()?,
            guard: branch.ip(),
            fall: branch.next_ip(),
        })
    }
}

fn plain_gpr(reg: Register) -> bool {
    reg.is_gpr32() && reg != Register::ESP
}

fn absolute_displacement(insn: &Instruction) -> bool {
    insn.memory_displ_size() == 4 && insn.memory_segment() == Register::DS
}

fn instruction_end((addr, raw): Bytes<'_>) -> Option<u64> {
    let end = addr.checked_add(raw.len() as u64)?;
    (end < X86_END).then_some(end)
}

fn decode((addr, raw): Bytes<'_>) -> Option<Instruction> {
    // Reject even semantically redundant legacy prefixes. These exact
    // encodings need none, and segment/address-size changes are not proven.
    if matches!(
        *raw.first()?,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
    ) {
        return None;
    }
    let insn = Decoder::with_ip(32, raw, addr, DecoderOptions::NONE).decode();
    (!insn.is_invalid() && insn.len() == raw.len()).then_some(insn)
}
