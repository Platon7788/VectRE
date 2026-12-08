//! What lies outside an image at an address: the export tables of the other
//! modules of the dump folder a PE file was taken from (N1).
//!
//! A protector replaces `call [__imp_X]` by a direct `call X`, so a module of
//! a dump folder calls its neighbours at their export addresses, and a single
//! PE knows no name there. The folder already holds the answer: the export
//! table of each module the process had mapped.
//!
//! **Read only from the folder the passport already reads** ([`of_snapshot`]):
//! the PE file lies beside a dump manifest, rdex opens the folder through
//! its door (`DumpFolder::load`: a link or a folder it cannot list refuses
//! the folder, `PE0280`) and lists a module with this file's name at this
//! file's base. No other file becomes readable by a plain open: nothing from
//! paths recorded in a file, no search on this machine, no network.
//!
//! **The tables are untrusted.** rdex bounds each one (`MAX_EXPORT_ENTRIES`,
//! `MAX_EXPORT_NAME_LENGTH`); here a total bound on names and their bytes
//! applies across modules ([`MAX_NAMES`], [`MAX_NAME_BYTES`]). A module whose
//! range overlaps the image or another module is refused whole: an address
//! there would have two owners. An export counts as code only inside an
//! executable section of its module (`NeighbourExport::code`).
//!
//! The snapshot holds thousands of handles while it lives: the table is read
//! once and the snapshot dropped. Its digest ([`Neighbours::digest`]) is a
//! hash of what was read, so a changed neighbour changes the key of every
//! answer that used it.

use rdex::facts::{
    MemoryTrait, OriginSet, PeExport, PeExportTarget, PeExportsError, ProcessSnapshot, TebWidth,
    mapped_sections, read_pe_exports_from_memory_typed,
};

use super::neighbour_names::{LossyExport, lossy_exports};
use sha2::{Digest, Sha256};

/// Names across all neighbours, aliases included.
pub const MAX_NAMES: usize = 1 << 20;
/// Bytes of those names.
pub const MAX_NAME_BYTES: usize = 64 << 20;

/// `IMAGE_SCN_MEM_EXECUTE` and `IMAGE_SCN_CNT_CODE`.
const EXECUTABLE: u32 = 0x2000_0000 | 0x0000_0020;

/// One exported address of a neighbour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighbourExport {
    /// Its address in the process.
    pub addr: u64,
    /// Every name the table gives it, the first in table order first.
    /// `#N` (its ordinal) when none does.
    pub names: Vec<String>,
    /// It lies in an executable section of its module.
    pub code: bool,
    /// Bytes of its caller's stack its body frees (`ret N` on every return,
    /// through tails), read for an undecorated export a stub or the image's
    /// own code reaches (`neighbour_stubs`); `None` otherwise or not read.
    pub freed: Option<u32>,
    /// It never returns: a known name its body does not contradict, or a
    /// body every path of which ends in such a call (`neighbour_noreturn`);
    /// read for code exports with a known name and for those a stub or the
    /// image's own code reaches.
    pub noreturn: bool,
}

/// A module of the folder other than the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighbourModule {
    /// The process's name for it (`Core.dll`).
    pub name: String,
    pub base: u64,
    pub size: u64,
    /// By address, one entry per address.
    exports: Vec<NeighbourExport>,
    /// The table as rdex read it (empty when only the lossy reread read it):
    /// what rdex asks of a process's module (`ExportsOf`, EH-FLOW E.9).
    table: Vec<PeExport>,
}

impl NeighbourModule {
    /// The exports, by address.
    #[must_use]
    pub fn exports(&self) -> &[NeighbourExport] {
        &self.exports
    }

    /// The export table as rdex read it; empty when rdex refused it (a
    /// name that is not UTF-8, read again lossily for [`Self::exports`]).
    #[must_use]
    pub fn table(&self) -> &[PeExport] {
        &self.table
    }

    fn contains(&self, addr: u64) -> bool {
        self.base <= addr && addr - self.base < self.size
    }
}

/// The other modules of the folder, by base; empty for an image not taken
/// from a dump folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Neighbours {
    modules: Vec<NeighbourModule>,
    /// Stubs outside every module and the export each lands on, by stub.
    stubs: Vec<(u64, u64)>,
    notes: Vec<String>,
    digest: [u8; 32],
}

impl Neighbours {
    /// The module whose range holds `addr`.
    #[must_use]
    pub fn module_at(&self, addr: u64) -> Option<&NeighbourModule> {
        let i = self.modules.partition_point(|m| m.base <= addr);
        self.modules[..i].last().filter(|m| m.contains(addr))
    }

    /// The export at exactly `addr`, with its module.
    #[must_use]
    pub fn export_at(&self, addr: u64) -> Option<(&NeighbourModule, &NeighbourExport)> {
        let m = self.module_at(addr)?;
        let i = m.exports.binary_search_by_key(&addr, |e| e.addr).ok()?;
        Some((m, &m.exports[i]))
    }

    /// The export a stub outside every module at `addr` lands on
    /// (`neighbour_stubs`).
    #[must_use]
    pub fn stub_at(&self, addr: u64) -> Option<u64> {
        let i = self.stubs.binary_search_by_key(&addr, |&(s, _)| s).ok()?;
        Some(self.stubs[i].1)
    }

    /// Every stub and the export it lands on, by stub.
    #[must_use]
    pub fn stubs(&self) -> &[(u64, u64)] {
        &self.stubs
    }

    /// Every module, by base.
    #[must_use]
    pub fn modules(&self) -> &[NeighbourModule] {
        &self.modules
    }

    /// What was refused or bounded while reading, a line each.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// SHA-256 over every module's name, base, size and exports (address,
    /// names, code) as read; all zeros when nothing was read.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// No neighbour was read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
}

/// The neighbours of the `bits`-bit image `own` (base, size) in the
/// snapshot `snap` of its folder, in the world `world` of the image (both
/// worlds of a WOW64 process otherwise).
pub(crate) fn of_snapshot(
    snap: &ProcessSnapshot,
    world: Option<TebWidth>,
    bits: u32,
    own: (u64, u64),
) -> Neighbours {
    let memory = match world {
        Some(w) => snap.memory_in(w, OriginSet::IMAGE),
        None => snap.memory(OriginSet::IMAGE),
    };
    let in_world = |m: &&rdex::facts::SnapshotModule| world.is_none() || m.world == world;
    let mut listed: Vec<(&str, u64, u64)> = snap
        .modules()
        .iter()
        .filter(in_world)
        .filter(|m| m.size > 0)
        .map(|m| (m.name.as_str(), m.base, m.size))
        .collect();
    listed.sort_by_key(|&(_, base, _)| base);
    let (kept, mut notes) = without_overlaps(&listed, own);
    let (mut names, mut bytes) = (0usize, 0usize);
    let mut modules = Vec::with_capacity(kept.len());
    let mut module_code: Vec<(u64, u64)> = Vec::new();
    for (name, base, size) in kept {
        let mut table: Vec<PeExport> = Vec::new();
        let exports: Vec<LossyExport> = match read_pe_exports_from_memory_typed(&memory, base) {
            Ok(e) => {
                let lossy = e
                    .iter()
                    .filter_map(|e| match e.target {
                        PeExportTarget::Address { rva } => {
                            Some((rva, e.ordinal, e.names().map(str::to_owned).collect()))
                        }
                        _ => None,
                    })
                    .collect();
                table = e;
                lossy
            }
            // One name that is not UTF-8 refuses the whole table in rdex:
            // read it again, under the same bounds (`neighbour_names`).
            Err(PeExportsError::NameNotUtf8 { .. }) => match lossy_exports(&memory, base, size) {
                Ok(e) => e,
                Err(e) => {
                    notes.push(format!("neighbour {name} at {base:#x}: export directory: {e}"));
                    continue;
                }
            },
            Err(e) => {
                notes.push(format!("neighbour {name} at {base:#x}: export directory: {e}"));
                continue;
            }
        };
        let code = code_ranges(&memory, base);
        module_code.extend(&code);
        let mut out: Vec<NeighbourExport> = Vec::new();
        for (rva, ordinal, mut these) in exports {
            if rva == 0 || u64::from(rva) >= size {
                continue;
            }
            if these.is_empty() {
                these.push(format!("#{ordinal}"));
            }
            names += these.len();
            bytes += these.iter().map(String::len).sum::<usize>();
            if names > MAX_NAMES || bytes > MAX_NAME_BYTES {
                notes.push(format!(
                    "neighbours: more than {MAX_NAMES} names or {MAX_NAME_BYTES} bytes of names; \
                     {name} and the modules after it are not read"
                ));
                return finish(modules, Vec::new(), notes);
            }
            let addr = base + u64::from(rva);
            let code = code.iter().any(|&(lo, hi)| lo <= addr && addr < hi);
            out.push(NeighbourExport { addr, names: these, code, freed: None, noreturn: false });
        }
        out.sort_by_key(|e| e.addr);
        // Two slots at one address: one entry, every name.
        out.dedup_by(|later, first| {
            if later.addr != first.addr {
                return false;
            }
            first.names.append(&mut later.names);
            first.code |= later.code;
            true
        });
        modules.push(NeighbourModule { name: name.to_owned(), base, size, exports: out, table });
    }
    let spans: Vec<(u64, u64)> = listed.iter().map(|&(_, b, s)| (b, s)).collect();
    let folder = Folder { snap, world, bits, own };
    let stubs = read_stubs(folder, &spans, &mut modules, &module_code, &mut notes);
    finish(modules, stubs, notes)
}

/// What [`read_stubs`] reads from: the snapshot, the image's world, its
/// bits, its base and size.
struct Folder<'a> {
    snap: &'a ProcessSnapshot,
    world: Option<TebWidth>,
    bits: u32,
    own: (u64, u64),
}

/// N4 ([`super::neighbour_stubs`]): the stubs outside every module (`spans`)
/// and what the undecorated exports they or the image reach free.
fn read_stubs(
    Folder { snap, world, bits, own }: Folder<'_>,
    spans: &[(u64, u64)],
    modules: &mut [NeighbourModule],
    module_code: &[(u64, u64)],
    notes: &mut Vec<String>,
) -> Vec<(u64, u64)> {
    use super::neighbour_stubs as ns;
    let (current, image) = match world {
        Some(w) => (snap.memory_in(w, OriginSet::CURRENT), snap.memory_in(w, OriginSet::IMAGE)),
        None => (snap.memory(OriginSet::CURRENT), snap.memory(OriginSet::IMAGE)),
    };
    let starts: Vec<u64> =
        modules.iter().flat_map(|m| m.exports.iter().filter(|e| e.code).map(|e| e.addr)).collect();
    let is_export = |a: u64| starts.binary_search(&a).is_ok();
    let stubs = ns::stubs(snap, &current, bits == 64, spans, &is_export, notes);
    let mut reached: Vec<u64> = stubs.iter().map(|&(_, e)| e).collect();
    reached.extend(ns::called_from(&image, &code_ranges(&image, own.0), &is_export));
    reached.sort_unstable();
    reached.dedup();
    let mut named: Vec<u64> = modules
        .iter()
        .flat_map(|m| m.exports.iter())
        .filter(|e| e.code && e.names.iter().any(|n| vect_analysis::is_noreturn_import(n)))
        .map(|e| e.addr)
        .collect();
    named.sort_unstable();
    let bodies = super::neighbour_noreturn::Bodies {
        memory: &image,
        cells: &current,
        code: module_code,
        bits,
    };
    let never = bodies.never_return(&named, &reached);
    for e in modules.iter_mut().flat_map(|m| m.exports.iter_mut()) {
        e.noreturn = never.binary_search(&e.addr).is_ok();
    }
    let mut bodies = 0usize;
    for m in modules.iter_mut() {
        for e in &mut m.exports {
            let undecorated = !e.names.iter().any(|n| n.starts_with('?'));
            if !undecorated || reached.binary_search(&e.addr).is_err() {
                continue;
            }
            if bodies == ns::MAX_BODIES {
                notes.push(format!(
                    "neighbours: more than {} undecorated exports reached; the rest not read \
                     for what they free",
                    ns::MAX_BODIES
                ));
                return stubs;
            }
            bodies += 1;
            e.freed = ns::freed(&image, module_code, bits, e.addr);
        }
    }
    stubs
}

/// `listed` (name, base, size; by base) without the image `own` (the
/// module at its base) and
/// without every module whose range overlaps the image or another module,
/// and a line for each refused.
fn without_overlaps<'a>(
    listed: &[(&'a str, u64, u64)],
    own: (u64, u64),
) -> (Vec<(&'a str, u64, u64)>, Vec<String>) {
    let end = |base: u64, size: u64| base.saturating_add(size);
    let overlaps = |a: (u64, u64), b: (u64, u64)| a.0 < end(b.0, b.1) && b.0 < end(a.0, a.1);
    let (mut kept, mut notes) = (Vec::new(), Vec::new());
    for (i, &(name, base, size)) in listed.iter().enumerate() {
        // The image itself, by its base: its size in the snapshot is the
        // process's, which the file's header may state otherwise.
        if base == own.0 {
            continue;
        }
        let clash = overlaps((base, size), own)
            || listed
                .iter()
                .enumerate()
                .any(|(j, &(_, b, s))| j != i && b != own.0 && overlaps((base, size), (b, s)));
        if clash {
            notes.push(format!(
                "neighbour {name} at {base:#x} (+{size:#x}) refused: its range overlaps the image \
                 or another module"
            ));
        } else {
            kept.push((name, base, size));
        }
    }
    (kept, notes)
}

/// The executable sections of the module mapped at `base`; none when its
/// section table cannot be read.
fn code_ranges(memory: &dyn MemoryTrait, base: u64) -> Vec<(u64, u64)> {
    let Ok(sections) = mapped_sections(memory, base) else { return Vec::new() };
    sections
        .iter()
        .filter(|s| s.characteristics & EXECUTABLE != 0)
        .map(|s| {
            let lo = base + u64::from(s.rva);
            (lo, lo + u64::from(s.mapped_size))
        })
        .collect()
}

fn finish(modules: Vec<NeighbourModule>, stubs: Vec<(u64, u64)>, notes: Vec<String>) -> Neighbours {
    let digest = if modules.is_empty() {
        [0; 32]
    } else {
        let mut h = Sha256::new();
        let mut part = |b: &[u8]| {
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        };
        for m in &modules {
            part(m.name.as_bytes());
            part(&m.base.to_le_bytes());
            part(&m.size.to_le_bytes());
            for e in &m.exports {
                part(&e.addr.to_le_bytes());
                part(&[u8::from(e.code)]);
                part(&[u8::from(e.noreturn)]);
                part(&e.freed.map_or([0xFF; 5], |p| {
                    let mut b = [0u8; 5];
                    b[1..].copy_from_slice(&p.to_le_bytes());
                    b
                }));
                for n in &e.names {
                    part(n.as_bytes());
                }
            }
        }
        for (stub, export) in &stubs {
            part(&stub.to_le_bytes());
            part(&export.to_le_bytes());
        }
        h.finalize().into()
    };
    Neighbours { modules, stubs, notes, digest }
}

#[cfg(test)]
mod tests {
    /// rdex itself drops modules it cannot place; this is the second guard.
    #[test]
    fn ranges_with_two_owners_are_refused_and_the_image_is_left_out() {
        let own = (0x40_0000, 0x4000);
        let listed = [
            ("app.exe", 0x40_0000, 0x5000),
            ("inside.dll", 0x40_1000, 0x1000),
            ("a.dll", 0x1000_0000, 0x4000),
            ("b.dll", 0x1000_2000, 0x4000),
            ("c.dll", 0x2000_0000, 0x4000),
        ];
        let (kept, notes) = super::without_overlaps(&listed, own);
        assert_eq!(kept, vec![("c.dll", 0x2000_0000, 0x4000)]);
        assert_eq!(notes.len(), 3, "{notes:?}");
    }
}
