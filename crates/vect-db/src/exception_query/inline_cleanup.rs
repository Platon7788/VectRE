//! A bounded witness for the inline MSVC x86 cleanup-only frame.
//!
//! First supported form: one straight-line normal block, a three-word
//! registration anchored at EBP, and a leaf unwind action. Unknown control
//! flow, indirect accesses, and other frame layouts do not get a certificate.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use rdex::facts::{UnwindAction, X86CxxFrame};
use vect_decomp::c_print::{CBookkeeping, CBookkeepingAccess as Access};
use vect_image::Image;
use vect_ir::Cfg;

const MAX_INSTRUCTIONS: usize = 96;
const MAX_ACTIONS: usize = 16;
const OLD_FP: i32 = -4; // EBP relative to entry ESP, after push EBP.
const HEAD: i32 = -12; // saved FS:[0], relative to the new EBP.
const HANDLER: i32 = -8;
const STATE: i32 = -4;
const RET_ADDR: i32 = 4;

pub(super) fn prove(image: &Image, cfg: &Cfg, frame: &X86CxxFrame) -> Option<Vec<CBookkeeping>> {
    let codes = normal_block(image, cfg)?;
    let (setup, body, end) = split(&codes)?;
    let [save_bp, set_bp, a, b, c, save_head, publish]: &[Instruction; 7] =
        setup.try_into().ok()?;
    let [load_head, unpublish, set_sp, restore_bp, ret]: &[Instruction; 5] = end.try_into().ok()?;
    if push_reg(save_bp) != Some(Register::EBP)
        || !mov_reg(set_bp, Register::EBP, Register::ESP)
        || !mov_reg(set_sp, Register::ESP, Register::EBP)
        || !matches!(restore_bp.mnemonic(), Mnemonic::Pop)
        || !reg_op(restore_bp, 0, Register::EBP)
        || !near_return(ret)
        || !register_to_head(publish, Register::ESP)
        || !head_to_register_from_frame(load_head)
        || !register_to_head(unpublish, Register::ECX)
    {
        return None;
    }

    // Both observed compiler orders read the old head and push -1 and the
    // handler. The pushes keep their relative order; none can be substituted.
    let setup_words = [a, b, c];
    let old = setup_words.iter().copied().find(|i| last_head_read(i).is_some())?;
    let scratch = last_head_read(old)?;
    let [initial, handler]: [&Instruction; 2] = setup_words
        .into_iter()
        .filter(|i| i.ip() != old.ip())
        .collect::<Vec<_>>()
        .try_into()
        .ok()?;
    let handler_at = image.base().checked_add(u64::from(frame.handler_rva))?;
    if push_reg(save_head) != Some(scratch)
        || push_imm(initial) != Some(u32::MAX)
        || push_imm(handler).map(u64::from) != Some(handler_at)
        || !known_handler(image, frame, handler_at)
        || !readonly_metadata(image, frame)
        || !frame.try_blocks.is_empty()
        || !valid_unwind(image, frame)
    {
        return None;
    }

    let tag = |i: &Instruction, access| CBookkeeping { pc: i.ip(), access };
    let frame_off = |offset| i64::from(OLD_FP + offset);
    let mut keys = vec![
        tag(old, Access::HeadLoad),
        tag(initial, Access::FrameStore(frame_off(STATE))),
        tag(handler, Access::FrameStore(frame_off(HANDLER))),
        tag(save_head, Access::FrameStore(frame_off(HEAD))),
        tag(publish, Access::HeadStore),
        tag(load_head, Access::FrameLoad(frame_off(HEAD))),
        tag(unpublish, Access::HeadStore),
    ];
    let mut initial_head_live = true;
    let mut info = InstructionInfoFactory::new();
    for inst in body {
        if let Some(state) = state_write(inst) {
            if !valid_state(state, frame.unwind_map.len()) {
                return None;
            }
            keys.push(tag(inst, Access::FrameStore(frame_off(STATE))));
        } else if !plain_op(image, inst) {
            return None;
        }
        if initial_head_live {
            for r in info.info(inst).used_registers() {
                if r.register().full_register32() != scratch {
                    continue;
                }
                if r.register() != scratch || r.access() != OpAccess::Write {
                    return None; // A chain value reaches ordinary code.
                }
                initial_head_live = false;
            }
        }
    }
    // In particular, do not erase a saved head that could be the EAX return.
    (!initial_head_live).then_some(keys)
}

fn split(codes: &[Instruction]) -> Option<(&[Instruction], &[Instruction], &[Instruction])> {
    let (setup, rest) = codes.split_at_checked(7)?;
    let (body, end) = rest.split_at_checked(rest.len().checked_sub(5)?)?;
    Some((setup, body, end))
}

fn normal_block(image: &Image, cfg: &Cfg) -> Option<Vec<Instruction>> {
    if cfg.len() != 1 {
        return None;
    }
    let block = cfg.block(cfg.entry()?);
    if !block.succs.is_empty() {
        return None;
    }
    let len = usize::try_from(block.end.checked_sub(block.start)?).ok()?;
    if len == 0 || len > MAX_INSTRUCTIONS * 15 {
        return None;
    }
    let bytes = image.bytes_at(block.start, len)?;
    let decoder = Decoder::with_ip(32, &bytes, block.start, DecoderOptions::NONE);
    let mut codes = Vec::new();
    for i in decoder {
        if codes.len() >= MAX_INSTRUCTIONS || !in_code(image, &i) {
            return None;
        }
        codes.push(i);
    }
    (codes.last()?.next_ip() == block.end).then_some(codes)
}

fn in_code(image: &Image, i: &Instruction) -> bool {
    !i.is_invalid()
        && image
            .sections()
            .iter()
            .any(|s| s.executable && s.start <= i.ip() && i.next_ip() <= s.end)
}

fn reg_op(i: &Instruction, op: u32, reg: Register) -> bool {
    i.op_kind(op) == OpKind::Register && i.op_register(op) == reg
}

fn mov_reg(i: &Instruction, dst: Register, src: Register) -> bool {
    i.mnemonic() == Mnemonic::Mov && reg_op(i, 0, dst) && reg_op(i, 1, src)
}

fn reg32(r: Register) -> bool {
    matches!(
        r,
        Register::EAX
            | Register::ECX
            | Register::EDX
            | Register::EBX
            | Register::ESI
            | Register::EDI
    )
}

fn push_reg(i: &Instruction) -> Option<Register> {
    (i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Register).then(|| i.op0_register())
}

fn imm(i: &Instruction, op: u32) -> Option<u32> {
    matches!(i.op_kind(op), OpKind::Immediate32 | OpKind::Immediate8to32)
        .then(|| i.immediate(op) as u32)
}

fn push_imm(i: &Instruction) -> Option<u32> {
    (i.mnemonic() == Mnemonic::Push).then(|| imm(i, 0)).flatten()
}

fn near_return(i: &Instruction) -> bool {
    i.mnemonic() == Mnemonic::Ret && i.flow_control() == FlowControl::Return && i.len() == 1
}

fn mem(i: &Instruction, op: u32, segment: Register, base: Register) -> bool {
    i.op_kind(op) == OpKind::Memory
        && i.memory_segment() == segment
        && i.memory_base() == base
        && i.memory_index() == Register::None
        && i.memory_size().size() == 4
}

fn head(i: &Instruction, op: u32) -> bool {
    mem(i, op, Register::FS, Register::None)
        && i.memory_displ_size() == 4
        && i.memory_displacement64() == 0
}

fn base_offset(i: &Instruction, op: u32, r: Register) -> Option<i32> {
    mem(i, op, if r == Register::EBP { Register::SS } else { Register::DS }, r)
        .then(|| i.memory_displacement64() as u32 as i32)
}

fn last_head_read(i: &Instruction) -> Option<Register> {
    let r = i.op0_register();
    (i.mnemonic() == Mnemonic::Mov
        && matches!(r, Register::EAX | Register::ECX | Register::EDX)
        && reg_op(i, 0, r)
        && head(i, 1))
    .then_some(r)
}

fn register_to_head(i: &Instruction, r: Register) -> bool {
    i.mnemonic() == Mnemonic::Mov && head(i, 0) && reg_op(i, 1, r)
}

fn head_to_register_from_frame(i: &Instruction) -> bool {
    i.mnemonic() == Mnemonic::Mov
        && reg_op(i, 0, Register::ECX)
        && base_offset(i, 1, Register::EBP) == Some(HEAD)
}

fn state_write(i: &Instruction) -> Option<i32> {
    if i.mnemonic() != Mnemonic::Mov || base_offset(i, 0, Register::EBP) != Some(STATE) {
        return None;
    }
    imm(i, 1).map(|state| state as i32)
}

fn valid_state(state: i32, count: usize) -> bool {
    state == -1 || usize::try_from(state).is_ok_and(|s| s < count)
}

fn argument(offset: i32) -> bool {
    // This witness allocates no other locals. Allows direct aligned arguments
    // only; the frame pointer and return-address words are not arguments.
    offset > RET_ADDR && offset <= 0x10000 && offset % 4 == 0
}

fn fixed_data(image: &Image, i: &Instruction, op: u32, write: bool) -> bool {
    if !mem(i, op, Register::DS, Register::None) || i.memory_displ_size() != 4 {
        return false;
    }
    let Some(pe) = image.pe() else { return false };
    let addr = i.memory_displacement64();
    if write && image.imports_slice().iter().any(|entry| addr.abs_diff(entry.iat_addr) < 4) {
        return false;
    }
    let Some(rva) = addr.checked_sub(image.base()) else { return false };
    let Ok(rva) = u32::try_from(rva) else { return false };
    pe.sections().iter().any(|s| {
        // IMAGE_SCN_MEM_{EXECUTE,READ,WRITE}; no self-modifying target or
        // mapped padding past the declared contents.
        let flags = s.characteristics;
        let right = if write { 0x8000_0000 } else { 0x4000_0000 };
        flags & right != 0
            && flags & 0x2000_0000 == 0
            && rva >= s.rva
            && rva - s.rva <= s.virtual_size.max(s.raw_size).min(s.mapped_size).saturating_sub(4)
            && s.virtual_size.max(s.raw_size).min(s.mapped_size) >= 4
    })
}

fn plain_op(image: &Image, i: &Instruction) -> bool {
    let reg = |op| i.op_kind(op) == OpKind::Register && reg32(i.op_register(op));
    let read = |op| {
        base_offset(i, op, Register::EBP).is_some_and(argument) || fixed_data(image, i, op, false)
    };
    let write = |op| {
        base_offset(i, op, Register::EBP).is_some_and(argument) || fixed_data(image, i, op, true)
    };
    match i.mnemonic() {
        Mnemonic::Mov => {
            (reg(0) && (reg(1) || imm(i, 1).is_some() || read(1))) || (write(0) && reg(1))
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::Xor | Mnemonic::And | Mnemonic::Or => {
            reg(0) && (reg(1) || imm(i, 1).is_some())
        }
        Mnemonic::Nop => i.len() == 1,
        _ => false,
    }
}

fn decode(image: &Image, addr: u64) -> Option<Instruction> {
    let bytes = image.bytes_at(addr, 15)?;
    let i = Decoder::with_ip(32, &bytes, addr, DecoderOptions::NONE).decode();
    in_code(image, &i).then_some(i)
}

fn readonly_metadata(image: &Image, frame: &X86CxxFrame) -> bool {
    // Security of the proof, not another metadata reader: rdex already
    // supplies decoded states/actions. Check backing of the x86 v3 header and
    // pUnwindMap array so a permitted global store cannot change those facts.
    let info = image.base() + u64::from(frame.func_info_rva);
    if !image.is_read_only(info, 36) || frame.unwind_map.len() > MAX_ACTIONS {
        return false;
    }
    let Some(ptr) = image.bytes_at(info + 8, 4) else { return false };
    let Ok(ptr) = ptr.as_ref().try_into() else { return false };
    let unwind = u64::from(u32::from_le_bytes(ptr));
    image.is_read_only(unwind, frame.unwind_map.len() as u64 * 8)
}

fn known_handler(image: &Image, frame: &X86CxxFrame, addr: u64) -> bool {
    // Finding FuncInfo does not identify the thunk's destination. Require
    // this actual entry to route to the ordinary VCRuntime import.
    let Some(mut load) = decode(image, addr) else { return false };
    for _ in 0..8 {
        if load.mnemonic() != Mnemonic::Nop || load.len() != 1 {
            break;
        }
        let Some(next) = decode(image, load.next_ip()) else { return false };
        load = next;
    }
    if load.mnemonic() != Mnemonic::Mov
        || !reg_op(&load, 0, Register::EAX)
        || imm(&load, 1).map(u64::from) != Some(image.base() + u64::from(frame.func_info_rva))
    {
        return false;
    }
    let Some(mut jump) = decode(image, load.next_ip()) else { return false };
    if jump.mnemonic() != Mnemonic::Jmp {
        return false;
    }
    if jump.op0_kind() == OpKind::NearBranch32 {
        let Some(thunk) = decode(image, jump.near_branch_target()) else { return false };
        jump = thunk;
    }
    if jump.mnemonic() != Mnemonic::Jmp
        || !mem(&jump, 0, Register::DS, Register::None)
        || jump.memory_displ_size() != 4
    {
        return false;
    }
    let slot = jump.memory_displacement64();
    let mut imports = image.imports_slice().iter().filter(|i| i.iat_addr == slot);
    imports.next().is_some_and(|i| {
        !i.delay
            && i.dll.eq_ignore_ascii_case("vcruntime140.dll")
            && i.name.as_deref() == Some("__CxxFrameHandler3")
    }) && imports.next().is_none()
}

fn valid_unwind(image: &Image, frame: &X86CxxFrame) -> bool {
    let actions = &frame.unwind_map;
    !actions.is_empty()
        && actions.len() <= MAX_ACTIONS
        && actions.iter().enumerate().all(|(state, e)| {
            valid_state(e.to_state, state)
                && match e.action {
                    UnwindAction::None => true,
                    UnwindAction::Funclet { action_rva } => {
                        leaf_cleanup(image, image.base() + u64::from(action_rva)).is_some()
                    }
                    _ => false,
                }
        })
}

fn leaf_cleanup(image: &Image, addr: u64) -> Option<()> {
    // MSVC v3 funclets receive their parent's EBP. Accept only the observed
    // object address plus a direct leaf destructor, not an arbitrary call.
    let lea = decode(image, addr)?;
    if lea.mnemonic() != Mnemonic::Lea
        || !reg_op(&lea, 0, Register::ECX)
        || lea.op1_kind() != OpKind::Memory
        || lea.memory_base() != Register::EBP
        || lea.memory_index() != Register::None
        || !argument(lea.memory_displacement64() as u32 as i32)
    {
        return None;
    }
    let jump = decode(image, lea.next_ip())?;
    if jump.mnemonic() != Mnemonic::Jmp
        || jump.flow_control() != FlowControl::UnconditionalBranch
        || jump.op0_kind() != OpKind::NearBranch32
    {
        return None;
    }
    let read = decode(image, jump.near_branch_target())?;
    let dst = read.op0_register();
    let write = decode(image, read.next_ip())?;
    let ret = decode(image, write.next_ip())?;
    (read.mnemonic() == Mnemonic::Mov
        && reg_op(&read, 0, dst)
        && matches!(dst, Register::EAX | Register::ECX | Register::EDX)
        && base_offset(&read, 1, Register::ECX) == Some(0)
        && write.mnemonic() == Mnemonic::Mov
        && fixed_data(image, &write, 0, true)
        && reg_op(&write, 1, dst)
        && near_return(&ret))
    .then_some(())
}
