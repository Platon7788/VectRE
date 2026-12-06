//! Q0 fixture-only translation from owned PDB locals to stripped-C frame facts.
use std::collections::BTreeSet;
use std::fmt::Write;
use std::ops::Range;

use vect_decomp::c_print::{DeclPlace, TypeObservation};
use vect_symbols::{
    PdbCodeRange, PdbFrameEvidence, PdbLocal, PdbLocalLifetime, PdbLocalLocation, PdbLocalRole,
    PdbLocalStorage, PdbProcedureLocals, TpiGraph,
};

use super::type_frame_access::{Access, Base};
use super::type_params::observed_class;
use super::type_score::{Class, Evidence};
use super::type_truth::{self, TypeDesc};

#[derive(Debug)]
pub(super) struct LocalEvidence {
    pub(super) local_index: usize,
    pub(super) truth: Evidence,
    pub(super) inferred: Evidence,
    pub(super) inferred_id: Option<String>,
}

/// The caller has already bound the native procedure and excluded OMAP.
/// entry_va is the matched machine entry, not a PDB path- or name-based guess.
pub(super) fn project(
    proc: &PdbProcedureLocals,
    graph: &TpiGraph,
    bits: u32,
    entry_va: u64,
    observations: Option<&[TypeObservation]>,
    accesses: &[Access],
) -> Vec<LocalEvidence> {
    let scope = Scope::of(proc, entry_va);
    let native: Vec<_> = accesses
        .iter()
        .filter(|a| {
            scope.as_ref().is_some_and(|s| s.native.contains(&a.pc))
                && a.offset.checked_sub(a.disp).is_some()
        })
        .collect();
    let truth: Vec<_> =
        proc.locals.iter().map(|l| type_truth::class(graph, l.type_index)).collect();
    let claims = competing_claims(proc, &truth, bits, &native);
    proc.locals
        .iter()
        .enumerate()
        .filter(|(_, l)| l.role == PdbLocalRole::Local)
        .map(|(local_index, local)| {
            let actual = truth[local_index];
            let truth = actual.map_or_else(|e| unknown(e.token()), |d| Evidence::Known(d.class));
            let joined = if local.compiler_generated == Some(true) {
                Err("compiler_generated_local")
            } else if local.optimized_out == Some(true) {
                Err("optimized_out_local")
            } else if local.unavailable_ranges != 0 {
                Err("incomplete_local_ranges")
            } else {
                actual.map_err(|e| e.token()).and_then(|d| {
                    let ctx = Join {
                        scope: scope.as_ref().ok_or("unsupported_procedure_extent")?,
                        bits,
                        frame: proc.frame,
                        native: &native,
                        claims: &claims,
                        observations: observations.ok_or("unmeasured_body")?,
                    };
                    ctx.local(local_index, local, d)
                })
            };
            let (inferred, inferred_id) = joined.map_or_else(
                |reason| (unknown(reason), None),
                |(o, witness_id)| (observed_class(o.ty), Some(witness_id)),
            );
            LocalEvidence { local_index, truth, inferred, inferred_id }
        })
        .collect()
}

fn unknown(reason: &str) -> Evidence {
    Evidence::Unknown(reason.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Home {
    base: Base,
    disp: i64,
}

/// CodeView's two-bit selector is architecture-dependent. In particular
/// IA32 selector 1 is VFRAME, not ESP. Only concrete native SP/BP cases
/// participate here. The caller separately checks an explicit lifetime and
/// an actual native reference using this same base and displacement.
/// Mapping: LLVM CodeView SymbolRecordMapping.cpp, decodeFramePtrReg.
fn home(
    bits: u32,
    frame: PdbFrameEvidence,
    role: PdbLocalRole,
    storage: PdbLocalStorage,
) -> Option<Home> {
    let (base, disp) = match storage {
        PdbLocalStorage::RegisterRelative { register, displacement } => {
            let base = match (bits, register) {
                (32, 21) | (64, 335) => Base::Sp,
                (32, 22) | (64, 334) => Base::Bp,
                _ => return None,
            };
            (base, displacement)
        }
        PdbLocalStorage::FramePointerRelative(displacement) => {
            let PdbFrameEvidence::Recorded(frame) = frame else { return None };
            let selector = match role {
                PdbLocalRole::Local => frame.encoded_local_base,
                PdbLocalRole::Parameter => frame.encoded_parameter_base,
                PdbLocalRole::Unspecified => return None,
            };
            let base = match (bits, selector) {
                (64, 1) => Base::Sp,
                (32 | 64, 2) => Base::Bp,
                _ => return None,
            };
            (base, displacement)
        }
        _ => return None,
    };
    Some(Home { base, disp: i64::from(disp) })
}

type Witness = (u64, &'static str, i64, i64, u16);

fn witness_id(offset: i64, anchors: &BTreeSet<Witness>) -> String {
    let mut id = format!("frame:{offset}:[");
    for (i, (pc, base, disp, k, bytes)) in anchors.iter().enumerate() {
        if i != 0 {
            id.push(',');
        }
        write!(id, "{pc}:{base}:{disp}:{k}:{bytes}").expect("write structural witness");
    }
    id.push(']');
    id
}

struct Scope {
    section: u16,
    section_bytes: Range<u32>,
    native: Range<u64>,
}

impl Scope {
    fn of(proc: &PdbProcedureLocals, entry: u64) -> Option<Self> {
        if proc.entry.section == 0 || proc.code_size == 0 {
            return None;
        }
        let section_end = proc.entry.offset.checked_add(proc.code_size)?;
        let native_end = entry.checked_add(u64::from(proc.code_size))?;
        Some(Self {
            section: proc.entry.section,
            section_bytes: proc.entry.offset..section_end,
            native: entry..native_end,
        })
    }

    fn interval(&self, range: &PdbCodeRange) -> Option<Range<u64>> {
        if range.section != self.section
            || range.start < self.section_bytes.start
            || range.end > self.section_bytes.end
            || range.start >= range.end
        {
            return None;
        }
        let start =
            self.native.start.checked_add(u64::from(range.start - self.section_bytes.start))?;
        let end = self.native.start.checked_add(u64::from(range.end - self.section_bytes.start))?;
        Some(start..end)
    }

    fn lifetime(&self, loc: &PdbLocalLocation) -> Option<Vec<Range<u64>>> {
        // FullScope has no checked lexical extent in PdbLocal right now;
        // Proc debug-start/end markers are not object lifetime evidence.
        let PdbLocalLifetime::Ranges(raw) = &loc.lifetime else { return None };
        let mut spans: Vec<_> =
            raw.iter().map(|range| self.interval(range)).collect::<Option<_>>()?;
        spans.sort_unstable_by_key(|r| (r.start, r.end));
        if spans.is_empty() || spans.windows(2).any(|p| p[0].end > p[1].start) {
            return None;
        }
        Some(spans)
    }
}

struct Join<'a> {
    scope: &'a Scope,
    bits: u32,
    frame: PdbFrameEvidence,
    native: &'a [&'a Access],
    claims: &'a BTreeSet<(i64, Option<i64>, usize)>,
    observations: &'a [TypeObservation],
}

impl<'a> Join<'a> {
    fn local(
        &self,
        index: usize,
        local: &PdbLocal,
        object: TypeDesc,
    ) -> Result<(&'a TypeObservation, String), &'static str> {
        let bytes = u16::try_from(object.bytes).map_err(|_| "non_whole_scalar_truth")?;
        if object.class == Class::Aggregate
            || !matches!(bytes, 1 | 2 | 4 | 8)
            || (object.class == Class::Ptr && u32::from(bytes) * 8 != self.bits)
        {
            return Err("non_whole_scalar_truth");
        }
        let ranges = local
            .locations
            .iter()
            .map(|l| self.scope.lifetime(l))
            .collect::<Option<Vec<_>>>()
            .ok_or("unproved_local_lifetime")?;
        let homes: Vec<_> = local
            .locations
            .iter()
            .map(|loc| home(self.bits, self.frame, local.role, loc.storage))
            .collect();
        let mut offset = None;
        let mut anchors = BTreeSet::new();
        let mut unattributed = BTreeSet::new();
        for a in self.native {
            let actual = Home { base: a.base, disp: a.disp };
            let (mut matched, mut competing, mut partial) = (false, false, false);
            for ((loc, spans), candidate) in local.locations.iter().zip(&ranges).zip(&homes) {
                let idx = spans.partition_point(|r| r.end <= a.pc);
                if spans.get(idx).is_some_and(|r| r.contains(&a.pc)) {
                    matched |= *candidate == Some(actual);
                    competing |= *candidate != Some(actual);
                    partial |= loc.piece_offset.is_some() || loc.may_have_no_name;
                }
            }
            if !matched {
                unattributed.insert(a.offset);
                continue;
            }
            if partial {
                return Err("partial_or_unidentified_local_home");
            }
            if competing {
                return Err("competing_local_home_at_pc");
            }
            if a.bytes != bytes {
                return Err("non_whole_local_access");
            }
            if offset.is_some_and(|k| k != a.offset) {
                return Err("competing_native_frame_offsets");
            }
            offset = Some(a.offset);
            let pc = a.pc.checked_sub(self.scope.native.start).ok_or("invalid_local_pc")?;
            let base = if a.base == Base::Sp { "sp" } else { "bp" };
            anchors.insert((pc, base, a.disp, a.offset, a.bytes));
        }
        let offset = offset.ok_or("no_exact_native_frame_access")?;
        // The printed declaration covers the whole body. Another touch to
        // its slot can be an unrelated temporary even without a second PDB
        // record. The instruction just before a range can also be the
        // initializer, but Access has no def-use proof to distinguish them.
        if unattributed.contains(&offset) {
            return Err("unproved_frame_access_lifetime");
        }
        let end = offset.checked_add(i64::from(bytes)).ok_or("invalid_frame_extent")?;
        if self
            .claims
            .iter()
            .take_while(|(start, _, _)| *start < end)
            .any(|(_, stop, other)| *other != index && stop.is_none_or(|stop| stop > offset))
        {
            return Err("ambiguous_source_frame_alias");
        }
        let mut matched = None;
        for o in self.observations {
            let DeclPlace::Frame { offset: at, storage_bytes } = o.place else { continue };
            if storage_bytes == 0 {
                if at >= offset && at < end {
                    return Err("competing_frame_observations");
                }
                continue;
            }
            let stop = at.checked_add(i64::from(storage_bytes)).ok_or("invalid_frame_extent")?;
            if at >= end || stop <= offset {
                continue;
            }
            if matched.is_some() || at != offset || storage_bytes != bytes {
                return Err("competing_frame_observations");
            }
            matched = Some(o);
        }
        matched.map(|o| (o, witness_id(offset, &anchors))).ok_or("no_projected_frame_declaration")
    }
}

/// A projection describes a slot for the entire C body, not its type at one
/// PC. For every other reference row (including parameters, legacy and pieces)
/// overapproximate physical homes at all observed SP/BP biases. Disjoint PDB
/// lifetimes alone cannot authorize two different source rows to score using
/// that same projected declaration. An opaque program/unmapped register base
/// is a possible alias; it never becomes a positive direct claim.
fn competing_claims(
    proc: &PdbProcedureLocals,
    types: &[Result<TypeDesc, type_truth::Unresolved>],
    bits: u32,
    accesses: &[&Access],
) -> BTreeSet<(i64, Option<i64>, usize)> {
    let (mut sp, mut bp) = (BTreeSet::new(), BTreeSet::new());
    for a in accesses {
        let biases = if a.base == Base::Sp { &mut sp } else { &mut bp };
        if let Some(bias) = a.offset.checked_sub(a.disp) {
            biases.insert(bias);
        }
    }
    let mut claims = BTreeSet::new();
    for (index, local) in proc.locals.iter().enumerate() {
        let width = types[index].ok().map(|d| i64::from(d.bytes));
        for l in &local.locations {
            let mut add = |b: &BTreeSet<i64>, disp: i64| {
                for bias in b {
                    if let Some(at) = bias.checked_add(disp) {
                        claims.insert((at, width.and_then(|w| at.checked_add(w)), index));
                    }
                }
            };
            if let Some(h) = home(bits, proc.frame, local.role, l.storage) {
                add(if h.base == Base::Sp { &sp } else { &bp }, h.disp);
            } else {
                match l.storage {
                    PdbLocalStorage::Register(_) => {}
                    PdbLocalStorage::BasePointerRelative(d) if bits == 32 => add(&bp, i64::from(d)),
                    PdbLocalStorage::FramePointerRelative(d)
                    | PdbLocalStorage::BasePointerRelative(d) => {
                        add(&sp, i64::from(d));
                        add(&bp, i64::from(d));
                    }
                    PdbLocalStorage::Program(_) | PdbLocalStorage::RegisterRelative { .. } => {
                        claims.insert((i64::MIN, None, index));
                    }
                }
            }
        }
    }
    claims
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use vect_decomp::c_print::DeclType;
    use vect_symbols::{
        PdbCodeOffset, PdbFrameProcedure, PdbLocalOrigin, PdbProcedurePrototype, TpiRec,
    };

    fn test_proc() -> PdbProcedureLocals {
        PdbProcedureLocals {
            module: 0,
            record: 20,
            name: "source_fn".into(),
            entry: PdbCodeOffset { section: 1, offset: 0x40 },
            code_size: 0x20,
            debug_start_offset: 1,
            debug_end_offset: 0x1f,
            prototype: PdbProcedurePrototype::Tpi(0x1000),
            frame: PdbFrameEvidence::Missing,
            locals: vec![PdbLocal {
                record: 50,
                scope: 20,
                name: "source_x".into(),
                type_index: 0x41,
                origin: PdbLocalOrigin::Local,
                role: PdbLocalRole::Local,
                optimized_out: Some(false),
                compiler_generated: Some(false),
                unavailable_ranges: 0,
                locations: vec![PdbLocalLocation {
                    storage: PdbLocalStorage::RegisterRelative { register: 22, displacement: -8 },
                    lifetime: PdbLocalLifetime::Ranges(vec![PdbCodeRange {
                        section: 1,
                        start: 0x44,
                        end: 0x48,
                    }]),
                    piece_offset: None,
                    may_have_no_name: false,
                }],
            }],
        }
    }

    fn graph() -> TpiGraph {
        TpiGraph::from_parts(
            4,
            BTreeMap::from([(0x41, TpiRec::Float { size: 8 })]),
            BTreeMap::new(),
        )
    }

    fn obs(offset: i64) -> TypeObservation {
        TypeObservation {
            place: DeclPlace::Frame { offset, storage_bytes: 8 },
            ty: DeclType::Float { bytes: 8 },
        }
    }

    fn access(pc: u64, offset: i64) -> Access {
        Access { pc, base: Base::Bp, disp: -8, offset, bytes: 8 }
    }

    #[test]
    fn only_a_valid_exact_pc_and_whole_access_can_attest_a_local() {
        let mut p = test_proc();
        let g = graph();
        let o = [obs(-12)];
        let at = access(0x1004, -12);
        let got = project(&p, &g, 32, 0x1000, Some(&o), &[at]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].inferred, Evidence::Known(Class::Float(64)));
        assert_eq!(got[0].inferred_id.as_deref(), Some("frame:-12:[4:bp:-8:-12:8]"));
        for bad in [access(0x1003, -12), access(0x1008, -12), Access { bytes: 4, ..at }] {
            let got = project(&p, &g, 32, 0x1000, Some(&o), &[bad]);
            assert!(matches!(got[0].inferred, Evidence::Unknown(_)));
        }
        p.locals[0].locations[0].lifetime = PdbLocalLifetime::FullScope;
        let got = project(&p, &g, 32, 0x1000, Some(&o), &[at]);
        assert_eq!(got[0].inferred, unknown("unproved_local_lifetime"));
    }

    #[test]
    fn an_unattributed_touch_to_the_same_slot_invalidates_a_body_wide_declaration() {
        let mut p = test_proc();
        let g = graph();
        let o = [obs(-12)];
        p.locals[0].locations[0].lifetime = PdbLocalLifetime::Ranges(vec![
            PdbCodeRange { section: 1, start: 0x44, end: 0x48 },
            PdbCodeRange { section: 1, start: 0x50, end: 0x58 },
        ]);
        let at = access(0x1004, -12);
        let later = access(0x1010, -12);
        let unrelated = Access { disp: -16, ..access(0x1008, -20) };
        let good = project(&p, &g, 32, 0x1000, Some(&o), &[later, unrelated, at]);
        assert_eq!(good[0].inferred, Evidence::Known(Class::Float(64)));
        assert_eq!(
            good[0].inferred_id.as_deref(),
            Some("frame:-12:[4:bp:-8:-12:8,16:bp:-8:-12:8]")
        );

        for pc in [0x1003, 0x1008, 0x1018] {
            // Same normalized slot through another native base, immediately
            // before the range, at a gap start, or just after the final range.
            let other = Access { base: Base::Sp, disp: 8, ..access(pc, -12) };
            let got = project(&p, &g, 32, 0x1000, Some(&o), &[later, other, at]);
            assert_eq!(got[0].truth, Evidence::Known(Class::Float(64)));
            assert_eq!(
                got[0].inferred,
                unknown("unproved_frame_access_lifetime"),
                "off-lifetime same-offset access at {pc:#x}",
            );
            assert!(got[0].inferred_id.is_none());
        }
    }

    #[test]
    fn two_projected_offsets_and_shared_source_home_are_not_silently_preferred() {
        let mut p = test_proc();
        let g = graph();
        let o = [obs(-12), obs(-24)];
        let at = access(0x1004, -12);
        let got = project(&p, &g, 32, 0x1000, Some(&o), &[at, access(0x1005, -24)]);
        assert_eq!(got[0].inferred, unknown("competing_native_frame_offsets"));

        let mut other = p.locals[0].clone();
        other.record = 51;
        other.role = PdbLocalRole::Parameter;
        other.locations[0].piece_offset = Some(0);
        other.locations[0].lifetime =
            PdbLocalLifetime::Ranges(vec![PdbCodeRange { section: 1, start: 0x48, end: 0x50 }]);
        p.locals.push(other);
        let got = project(&p, &g, 32, 0x1000, Some(&o), &[at]);
        assert_eq!(got.len(), 1, "parameter is a veto, not a local score row");
        assert_eq!(got[0].inferred, unknown("ambiguous_source_frame_alias"));
    }

    #[test]
    fn wrong_section_and_overlapping_measured_declarations_remain_unknown() {
        let mut p = test_proc();
        let g = graph();
        let at = access(0x1004, -12);
        let got = project(&p, &g, 32, 0x1000, Some(&[obs(-12), obs(-8)]), &[at]);
        assert_eq!(got[0].inferred, unknown("competing_frame_observations"));
        p.locals[0].locations[0].lifetime =
            PdbLocalLifetime::Ranges(vec![PdbCodeRange { section: 2, start: 0x44, end: 0x48 }]);
        let got = project(&p, &g, 32, 0x1000, Some(&[obs(-12)]), &[at]);
        assert_eq!(got[0].inferred, unknown("unproved_local_lifetime"));
    }

    fn recorded_frame(selector: u8) -> PdbFrameEvidence {
        PdbFrameEvidence::Recorded(PdbFrameProcedure {
            record: 32,
            frame_bytes: 8,
            callee_saved_register_bytes: 0,
            padding_bytes: 0,
            padding_offset: 0,
            encoded_local_base: selector,
            // Deliberately different: local must not use the parameter selector.
            encoded_parameter_base: 2,
        })
    }

    #[test]
    fn only_a_recorded_physical_implicit_base_joins_checked_ranges() {
        let mut p = test_proc();
        let g = graph();
        let o = [obs(-12)];
        let at = Access { base: Base::Sp, ..access(0x1004, -12) };
        p.locals[0].locations[0].storage = PdbLocalStorage::FramePointerRelative(-8);
        for frame in [PdbFrameEvidence::Missing, PdbFrameEvidence::Refused, recorded_frame(3)] {
            p.frame = frame;
            let got = project(&p, &g, 64, 0x1000, Some(&o), &[at]);
            assert_eq!(got[0].truth, Evidence::Known(Class::Float(64)));
            assert_eq!(got[0].inferred, unknown("no_exact_native_frame_access"));
        }
        p.frame = recorded_frame(1);
        let x64 = project(&p, &g, 64, 0x1000, Some(&o), &[at]);
        assert_eq!(x64[0].inferred, Evidence::Known(Class::Float(64)));
        assert_eq!(x64[0].inferred_id.as_deref(), Some("frame:-12:[4:sp:-8:-12:8]"));
        let x86 = project(&p, &g, 32, 0x1000, Some(&o), &[at]);
        assert_eq!(
            x86[0].inferred,
            unknown("no_exact_native_frame_access"),
            "IA32 VFRAME is not ESP"
        );
        p.frame = recorded_frame(2);
        let bp = project(&p, &g, 32, 0x1000, Some(&o), &[Access { base: Base::Bp, ..at }]);
        assert_eq!(bp[0].inferred, Evidence::Known(Class::Float(64)));
        p.locals[0].locations[0].lifetime = PdbLocalLifetime::FullScope;
        let got = project(&p, &g, 32, 0x1000, Some(&o), &[Access { base: Base::Bp, ..at }]);
        assert_eq!(got[0].inferred, unknown("unproved_local_lifetime"));
    }

    #[test]
    fn witness_is_an_exact_relocated_set_and_changes_without_a_class_change() {
        let p = test_proc();
        let g = graph();
        let o = [obs(-12)];
        let a = access(0x1004, -12);
        let b = access(0x1006, -12);
        let original = project(&p, &g, 32, 0x1000, Some(&o), &[b, a, a]);
        let reversed = project(&p, &g, 32, 0x1000, Some(&o), &[a, b]);
        let rebased =
            project(&p, &g, 32, 0x2000, Some(&o), &[access(0x2004, -12), access(0x2006, -12)]);
        assert_eq!(
            original[0].inferred_id.as_deref(),
            Some("frame:-12:[4:bp:-8:-12:8,6:bp:-8:-12:8]")
        );
        assert_eq!(original[0].inferred_id, reversed[0].inferred_id);
        assert_eq!(original[0].inferred_id, rebased[0].inferred_id);
        let moved = project(&p, &g, 32, 0x1000, Some(&o), &[a, access(0x1005, -12)]);
        assert_eq!(original[0].inferred, moved[0].inferred);
        assert_ne!(original[0].inferred_id, moved[0].inferred_id);
    }
}
