//! Q0 fixture-only native/SSA anchors, collected before opening reference PDB.
use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    CodeSize, Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, OpAccess, OpKind,
    Register,
};
use vect_analysis::CodeSource;
use vect_db::queries::{Function, functions, stack_purge, vir_ssa};
use vect_db::{Database, ImageInput, PageSource, frame, frame_facts};
use vect_decomp::frame::{Frame, Rel, SlotKind};
use vect_ir::{OpCode, Operand, SsaFunc, SsaOp};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Base {
    Sp,
    Bp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Access {
    pub(super) pc: u64,
    pub(super) base: Base,
    pub(super) disp: i64,
    pub(super) offset: i64,
    pub(super) bytes: u16,
}

/// Read only candidates on the already selected stripped fixture. Coordinates
/// are frame offsets from entry SP; the caller must still check PDB lifetime,
/// object/role, and reuse versus other source rows when comparing the anchor.
/// In particular, a valid anchor does not prove that a later projected class
/// describes the *same* local throughout the entire function.
pub(super) fn observe<'db>(db: &'db Database, img: ImageInput, f: Function<'db>) -> Vec<Access> {
    let image = img.parsed(db);
    if img.pdb(db).is_some() || img.cache_epoch(db).is_some() || image.is_dump() {
        return Vec::new();
    }
    let bits = image.bits();
    if !matches!(bits, 32 | 64) {
        return Vec::new();
    }

    // Frame::rel uses precisely the *post-pass* vir_ssa ValueId space.
    let Ok(ssa) = vir_ssa(db, img, f) else { return Vec::new() };
    let fr = frame(db, img, f);
    let frame = &fr.value;
    if !fr.done || !frame.balanced || frame.realign.is_some() {
        return Vec::new();
    }
    // A later frame restore can hide a wrong intermediate x86 ESP. Refuse a
    // whole fixture function with any unproved purge instead of treating a
    // balanced exit as a proof at every intermediate instruction.
    if bits == 32 && !x86_purges_known(db, img, ssa) {
        return Vec::new();
    }

    let mut by_pc = BTreeMap::<u64, Vec<Touch>>::new();
    let mut nonwhole = BTreeSet::new();
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        let Some(touch) = ssa_touch(ssa, frame, op) else { continue };
        note_split_slot(frame, touch, &mut nonwhole);
        // Keep unknown touches here: an unmodelled second effect at a PC
        // must not disappear and leave behind an apparently unique proof.
        by_pc.entry(op.addr).or_default().push(touch);
    }

    let pages = PageSource::new(db, img);
    let mut info = InstructionInfoFactory::new();
    by_pc
        .into_iter()
        .filter_map(|(pc, touches)| {
            if !image.is_executable(pc) {
                return None;
            }
            let bytes = (1..=15).rev().find_map(|n| pages.bytes_at(pc, n))?;
            let native = native_access(bits, pc, bytes.as_ref(), &mut info)?;
            let offset = whole_touch(native, &touches)?;
            let slot = frame.slots.binary_search_by_key(&offset, |s| s.offset).ok()?;
            let slot = &frame.slots[slot];
            if slot.kind != SlotKind::Local
                || slot.opaque()
                || slot.size != u32::from(native.bytes)
                || nonwhole.contains(&offset)
            {
                return None;
            }
            Some(Access { pc, base: native.base, disp: native.disp, offset, bytes: native.bytes })
        })
        .collect()
}

fn x86_purges_known(db: &Database, img: ImageInput, ssa: &SsaFunc) -> bool {
    let mut found = None;
    ssa.blocks.iter().flat_map(|b| &b.ops).all(|op| match op.code {
        OpCode::Call => {
            let Some(Operand::Const { value: target, .. }) = op.inputs.first() else {
                return false;
            };
            if found.get_or_insert_with(|| functions(db, img)).binary_search(target).is_err() {
                return false;
            }
            let callee = Function::new(db, *target);
            stack_purge(db, img, callee).is_some() && frame_facts(db, img, callee).sp_balanced
        }
        OpCode::CallInd => false,
        _ => true,
    })
}

#[derive(Clone, Copy)]
enum Direction {
    Read,
    Write,
    ReadWrite,
}

#[derive(Clone, Copy)]
struct Native {
    direction: Direction,
    base: Base,
    disp: i64,
    bytes: u16,
}

fn native_access(
    bits: u32,
    pc: u64,
    bytes: &[u8],
    info: &mut InstructionInfoFactory,
) -> Option<Native> {
    let insn = Decoder::with_ip(bits, bytes, pc, DecoderOptions::NONE).decode();
    if insn.is_invalid()
        || insn.flow_control() != FlowControl::Next
        || insn.memory_index() != Register::None
        || insn.segment_prefix() != Register::None
    {
        return None;
    }
    let base = match (bits, insn.memory_base()) {
        (32, Register::ESP) | (64, Register::RSP) => Base::Sp,
        (32, Register::EBP) | (64, Register::RBP) => Base::Bp,
        _ => return None,
    };
    let mut explicit = (0..insn.op_count()).filter(|&i| insn.op_kind(i) == OpKind::Memory);
    let operand = explicit.next()?;
    if explicit.next().is_some() {
        return None;
    }
    let analyzed = info.info(&insn);
    // In particular, do not treat an explicit push/pop operand as the
    // synthetic implicit stack effect, or accept address-only LEA.
    let [mem] = analyzed.used_memory() else { return None };
    let address_size = if bits == 32 { CodeSize::Code32 } else { CodeSize::Code64 };
    if mem.address_size() != address_size
        || mem.base() != insn.memory_base()
        || mem.index() != Register::None
        || mem.memory_size() != insn.memory_size()
    {
        return None;
    }
    let direction = match analyzed.op_access(operand) {
        OpAccess::Read => Direction::Read,
        OpAccess::Write => Direction::Write,
        OpAccess::ReadWrite => Direction::ReadWrite,
        _ => return None,
    };
    let bytes = u16::try_from(insn.memory_size().size()).ok()?;
    if !matches!(bytes, 1 | 2 | 4 | 8) {
        return None;
    }
    let raw = insn.memory_displacement64();
    let disp = if bits == 32 { i64::from(raw as u32 as i32) } else { raw as i64 };
    Some(Native { direction, base, disp, bytes })
}

#[derive(Clone, Copy)]
struct Touch {
    write: bool,
    offset: Option<i64>,
    bytes: Option<u16>,
}

fn ssa_touch(ssa: &SsaFunc, frame: &Frame, op: &SsaOp) -> Option<Touch> {
    let write = match op.code {
        OpCode::Load => false,
        OpCode::Store => true,
        _ => return None,
    };
    if op.inputs.len() != 1 + usize::from(write) || op.output.is_some() == write {
        return Some(Touch { write, offset: None, bytes: None });
    }
    let offset = match op.inputs.first() {
        Some(Operand::Value(v)) => match frame.rel.get(v.index()) {
            Some(Rel::Known(k)) => Some(*k),
            _ => None,
        },
        _ => None,
    };
    let bytes = if write {
        match op.inputs.get(1) {
            Some(Operand::Const { size, .. }) => Some(*size),
            Some(Operand::Value(v)) => ssa.values.get(v.index()).map(|d| d.size),
            None => None,
        }
    } else {
        op.output.and_then(|v| ssa.values.get(v.index())).map(|d| d.size)
    };
    Some(Touch { write, offset, bytes })
}

fn whole_touch(native: Native, touches: &[Touch]) -> Option<i64> {
    let offset = touches.first()?.offset?;
    let (mut reads, mut writes) = (0, 0);
    for touch in touches {
        if touch.offset != Some(offset) || touch.bytes != Some(native.bytes) {
            return None;
        }
        if touch.write {
            writes += 1;
        } else {
            reads += 1;
        }
    }
    match (native.direction, reads, writes) {
        (Direction::Read, 1, 0) | (Direction::Write, 0, 1) | (Direction::ReadWrite, 1, 1) => {
            Some(offset)
        }
        _ => None,
    }
}

/// Reject partial/multiple-width accesses elsewhere to the same whole slot,
/// not just at the selected PC. Frame slots already represent a sorted,
/// disjoint union; only candidate starts in this set can lose eligibility.
fn note_split_slot(frame: &Frame, touch: Touch, nonwhole: &mut BTreeSet<i64>) {
    let Some(start) = touch.offset else { return };
    let Some(width) = touch.bytes.filter(|&n| n != 0) else {
        if let Some(slot) = frame.slots.iter().find(|s| {
            s.offset <= start
                && s.offset.checked_add(i64::from(s.size)).is_some_and(|end| start < end)
        }) {
            nonwhole.insert(slot.offset);
        }
        return;
    };
    let Some(end) = start.checked_add(i64::from(width)) else { return };
    let first = frame.slots.partition_point(|s| {
        s.offset.checked_add(i64::from(s.size)).is_some_and(|slot_end| slot_end <= start)
    });
    for slot in frame.slots[first..].iter().take_while(|slot| slot.offset < end) {
        if slot.offset != start || slot.size != u32::from(width) {
            nonwhole.insert(slot.offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_operand_uses_full_platform_bp_and_no_override() {
        let mut info = InstructionInfoFactory::new();
        // movsd xmm0,[ebp-8] / [rbp-8]. These are fixed synthetic decoder
        // fixtures, never executed or discovered in any external binary.
        let movsd = [0xf2, 0x0f, 0x10, 0x45, 0xf8];
        for bits in [32, 64] {
            let a = native_access(bits, 0x1000, &movsd, &mut info).expect("exact native operand");
            assert!(matches!(a.direction, Direction::Read));
            assert_eq!((a.base, a.disp, a.bytes), (Base::Bp, -8, 8));
        }
        for bytes in [
            &[0x67, 0xf2, 0x0f, 0x10, 0x45, 0xf8][..], // address override
            &[0x64, 0xf2, 0x0f, 0x10, 0x45, 0xf8],     // FS
            &[0xf2, 0x0f, 0x10, 0x44, 0x84, 0x08],     // indexed
            &[0x48, 0x8d, 0x45, 0xf8],                 // lea
            &[0xff, 0x55, 0xf8],                       // call [rbp-8]
        ] {
            assert!(native_access(64, 0x1000, bytes, &mut info).is_none());
        }
        let raw_sp = [0xf2, 0x0f, 0x10, 0x44, 0x24, 0x08];
        let a = native_access(64, 0x1000, &raw_sp, &mut info).expect("plain RSP");
        assert_eq!((a.base, a.disp, a.bytes), (Base::Sp, 8, 8));
    }

    #[test]
    fn matching_native_and_ssa_requires_one_whole_read_write_pair() {
        let m = Native { direction: Direction::ReadWrite, base: Base::Bp, disp: -8, bytes: 8 };
        let r = Touch { write: false, offset: Some(-16), bytes: Some(8) };
        let w = Touch { write: true, ..r };
        assert_eq!(whole_touch(m, &[r, w]), Some(-16));
        assert_eq!(whole_touch(m, &[r, w, w]), None);
        assert_eq!(whole_touch(m, &[r, Touch { offset: None, ..w }]), None);
        assert_eq!(whole_touch(m, &[r, Touch { bytes: Some(4), ..w }]), None);
    }
}
