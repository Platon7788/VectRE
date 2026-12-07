//! N4: what the neighbour table reads while the folder's snapshot lives,
//! beyond the export tables.
//!
//! **Stubs.** A protector redirects a call of an import to a stub in memory
//! outside every module: `jmp [cell]`, `jmp rel32` or (x86) `push imm32;
//! ret`, up to [`HOPS`] of them, the cell holding the address the loader
//! resolved. A stub that lands exactly on a neighbour's export start is
//! that export ([`stubs`]); one landing anywhere else in a module (a hook),
//! or on code that does more than jump, is nothing. Only captured
//! executable runs outside every module are read, a [`CHUNK`] at a time,
//! [`MAX_STUB_BYTES`] in all and at most [`MAX_STUBS`] stubs; a candidate
//! whose first jump lands inside a module but on no export is dropped
//! without a read, so a large run of protector code costs one pass over its
//! bytes. Cells and hops are read as the process held them.
//!
//! **What an undecorated export frees.** A decorated name states its purge;
//! `WaitForSingleObject` states nothing. Its body does: the `ret N` of every
//! return, through tail jumps ([`vect_analysis::inherit_effect`]). Read only
//! for exports a stub or the image's own code (`call rel32` / `jmp rel32`)
//! reaches, at most [`MAX_BODIES`] of them, each body bounded by its
//! module's executable section ([`freed`]).

use std::borrow::Cow;

use rdex::facts::{MemoryTrait, Permission, ProcessSnapshot};

/// Bytes of all executable runs outside the modules read for stubs.
pub const MAX_STUB_BYTES: u64 = 256 << 20;
/// Bytes of a run read at once.
pub const CHUNK: usize = 1 << 20;
/// Stubs kept.
pub const MAX_STUBS: usize = 1 << 16;
/// Exports whose bodies are read for what they free.
pub const MAX_BODIES: usize = 4096;
/// Jumps a stub may chain.
const HOPS: usize = 3;

/// The executable runs of `snap`'s captured memory outside every module
/// (`modules`: base, size), as `memory` gives their rights, within
/// [`MAX_STUB_BYTES`]; a note for what was skipped.
fn stub_rows(
    snap: &ProcessSnapshot,
    memory: &dyn MemoryTrait,
    modules: &[(u64, u64)],
    notes: &mut Vec<String>,
) -> Vec<(u64, u64)> {
    let in_module =
        |lo: u64, hi: u64| modules.iter().any(|&(b, s)| lo < b.saturating_add(s) && b < hi);
    let (mut out, mut total, mut skipped) = (Vec::new(), 0u64, 0usize);
    for &(lo, hi) in snap.captured_ranges() {
        let mut at = lo;
        while at < hi {
            let Some((stop, perms)) = super::sections::run_at(memory, at, hi) else { break };
            let (base, size) = (at, stop - at);
            at = stop;
            if !perms.contains(Permission::EXEC) || in_module(base, stop) {
                continue;
            }
            if total + size > MAX_STUB_BYTES {
                skipped += 1;
                continue;
            }
            total += size;
            out.push((base, size));
        }
    }
    if skipped > 0 {
        notes.push(skipped_note(skipped));
    }
    out
}

/// The note for `skipped` executable runs past [`MAX_STUB_BYTES`].
fn skipped_note(skipped: usize) -> String {
    format!(
        "neighbours: {skipped} executable runs outside the modules not read for stubs (over {MAX_STUB_BYTES} bytes in all)"
    )
}

/// Where the stub at `at` lands: an address `is_export` accepts, after at
/// most [`HOPS`] jumps through `memory`; `None` on anything else, or on a
/// landing `in_module` that is no export.
fn land(
    memory: &dyn MemoryTrait,
    x64: bool,
    at: u64,
    is_export: &dyn Fn(u64) -> bool,
    in_module: &dyn Fn(u64) -> bool,
) -> Option<u64> {
    let width = if x64 { 8 } else { 4 };
    let mut at = at;
    for _ in 0..HOPS {
        let mut code = [0u8; 6];
        memory.read(at, &mut code).ok()?;
        let d32 = |i: usize| i32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
        at = match code[..2] {
            [0xFF, 0x25] => {
                let cell = if x64 {
                    at.wrapping_add(6).wrapping_add_signed(i64::from(d32(2)))
                } else {
                    u64::from(d32(2) as u32)
                };
                let mut v = [0u8; 8];
                memory.read(cell, &mut v[..width]).ok()?;
                u64::from_le_bytes(v)
            }
            [0xE9, ..] => at.wrapping_add(5).wrapping_add_signed(i64::from(d32(1))),
            [0x68, ..] if !x64 && code[5] == 0xC3 => u64::from(d32(1) as u32),
            _ => return None,
        };
        if is_export(at) {
            return Some(at);
        }
        if in_module(at) {
            return None;
        }
    }
    None
}

/// The stubs of `snap` outside every module: (stub, export), by stub.
/// `modules` (base, size) by base.
pub(super) fn stubs(
    snap: &ProcessSnapshot,
    memory: &dyn MemoryTrait,
    x64: bool,
    modules: &[(u64, u64)],
    is_export: &dyn Fn(u64) -> bool,
    notes: &mut Vec<String>,
) -> Vec<(u64, u64)> {
    let in_module = |a: u64| {
        let i = modules.partition_point(|&(b, _)| b <= a);
        i.checked_sub(1).is_some_and(|i| a - modules[i].0 < modules[i].1)
    };
    let mut out = Vec::new();
    let mut bytes = vec![0u8; CHUNK + 5];
    for (base, size) in stub_rows(snap, memory, modules, notes) {
        let end = base + size;
        let mut lo = base;
        while lo < end {
            // A chunk and the four bytes after it, so a candidate at its
            // end is whole.
            let len = usize::try_from((end - lo).min(CHUNK as u64 + 5)).unwrap_or(CHUNK);
            if memory.read(lo, &mut bytes[..len]).is_err() {
                break;
            }
            let starts = len.min(CHUNK);
            for i in 0..starts {
                let w = &bytes[i..len.min(i + 6)];
                let first = match w {
                    [0xFF, 0x25, ..] => true,
                    [0xE9, a, b, c, d, ..] => {
                        let rel = i32::from_le_bytes([*a, *b, *c, *d]);
                        let to = (lo + i as u64 + 5).wrapping_add_signed(i64::from(rel));
                        is_export(to) || !in_module(to)
                    }
                    [0x68, _, _, _, _, 0xC3] => !x64,
                    _ => false,
                };
                if !first {
                    continue;
                }
                let at = lo + i as u64;
                if let Some(to) = land(memory, x64, at, is_export, &in_module) {
                    out.push((at, to));
                    if out.len() == MAX_STUBS {
                        notes.push(format!(
                            "neighbours: more than {MAX_STUBS} stubs; the rest not read"
                        ));
                        return out;
                    }
                }
            }
            lo += starts as u64;
        }
    }
    out
}

/// The targets of `call rel32` / `jmp rel32` in the executable ranges `code`
/// of the image that `is_export` accepts — byte patterns, not decoded
/// instructions: a false one only reads one more body.
pub(super) fn called_from(
    memory: &dyn MemoryTrait,
    code: &[(u64, u64)],
    is_export: &dyn Fn(u64) -> bool,
) -> Vec<u64> {
    let mut out = Vec::new();
    for &(lo, hi) in code {
        let Ok(len) = usize::try_from(hi - lo) else { continue };
        let mut bytes = vec![0u8; len];
        if memory.read(lo, &mut bytes).is_err() {
            continue;
        }
        for (i, w) in bytes.windows(5).enumerate() {
            if !matches!(w[0], 0xE8 | 0xE9) {
                continue;
            }
            let rel = i32::from_le_bytes([w[1], w[2], w[3], w[4]]);
            let to = (lo + i as u64 + 5).wrapping_add_signed(i64::from(rel));
            if is_export(to) {
                out.push(to);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Code bytes of the snapshot's executable module sections.
pub(super) struct Code<'a> {
    pub(super) memory: &'a dyn MemoryTrait,
    pub(super) code: &'a [(u64, u64)],
}

impl vect_analysis::CodeSource for Code<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let end = addr.checked_add(len as u64)?;
        if !self.code.iter().any(|&(lo, hi)| lo <= addr && end <= hi) {
            return None;
        }
        let mut b = vec![0u8; len];
        self.memory.read(addr, &mut b).ok()?;
        Some(Cow::Owned(b))
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.code.iter().any(|&(lo, hi)| lo <= addr && addr < hi)
    }
}

/// What the body at `entry` frees of its caller's stack: every `ret N`
/// agreeing, through tail jumps ([`vect_analysis::inherit_effect`]), each
/// function bounded by the section `code` holding it.
pub(super) fn freed(
    memory: &dyn MemoryTrait,
    code: &[(u64, u64)],
    bits: u32,
    entry: u64,
) -> Option<u32> {
    let src = Code { memory, code };
    let dis = vect_disasm::Disassembler::new(bits).ok()?;
    let lifter = vect_lift::x86::X86Lifter::new(bits);
    let exits = |at: u64| {
        let &(_, end) = code.iter().find(|&&(lo, hi)| lo <= at && at < hi)?;
        let cfg = vect_analysis::recover_cfg(&src, &dis, at, Some(end));
        let low = vect_analysis::lift_function(&src, &dis, &cfg, &lifter);
        if !low.refused.is_empty() {
            return None;
        }
        let starts: Vec<u64> = cfg.blocks().map(|(_, b)| b.start).collect();
        Some(vect_analysis::own_exits(&low, &|a| starts.contains(&a)))
    };
    match vect_analysis::inherit_effect(entry, &exits) {
        vect_analysis::StackEffect::Purge(p) => Some(p),
        _ => None,
    }
}

#[cfg(test)]
mod note_tests {
    #[test]
    fn the_skipped_note_reads_as_one_sentence() {
        let note = super::skipped_note(2);
        assert!(!note.contains("  "), "{note:?}");
        assert!(note.contains("not read for stubs (over 268435456 bytes in all)"), "{note:?}");
    }
}
