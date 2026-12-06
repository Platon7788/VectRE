//! One immutable stripped observation, followed by one independent reference join.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};
use vect_db::queries::{Function, cfg, functions};
use vect_db::{observe_decompiled_types, warm_closure};
use vect_decomp::c_print::{DeclPlace, TypeObservation};
use vect_symbols::{
    PdbLocal, PdbLocalLifetime, PdbLocalOrigin, PdbLocalRole, PdbLocalStorage, PdbProcedureLocals,
    TpiGraph, TpiProto,
};

use super::super::{fixtures, ownership, snapshot};
use super::{type_frame_access, type_locals, type_params, type_score, type_truth};
use type_score::{Category, Census, Evidence, Id, TypeRow};

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(super) struct Inventory {
    pe_sha256: String,
    pdb_sha256: String,
    reference_sha256: String,
    pub(super) direct: usize,
    pub(super) prototypes: usize,
    pub(super) prototype_parameters: usize,
    pub(super) explicit_parameter_records: usize,
    pub(super) explicit_locals: usize,
    pub(super) generated_locals: usize,
    pub(super) legacy_role_unknown: usize,
}

struct BlindBody {
    declarations: Vec<TypeObservation>,
    accesses: Vec<type_frame_access::Access>,
}

struct BlindImage {
    bits: u32,
    base: u64,
    bodies: BTreeMap<u64, BlindBody>,
}

fn observe_without_reference(pe: &[u8]) -> Result<BlindImage, String> {
    let (db, image) = vect_db::open(pe).map_err(|e| e.to_string())?;
    if image.pdb(&db).is_some() || image.cache_epoch(&db).is_some() {
        return Err("type observer must begin with neither PDB nor persistent cache".into());
    }
    let parsed = image.parsed(&db);
    let (base, bits) = (parsed.base(), parsed.bits());
    let mut bodies = BTreeMap::new();
    let addrs: BTreeSet<_> = functions(&db, image).iter().copied().collect();
    for pc in addrs {
        let rva = pc.checked_sub(base).ok_or("discovered PC below image base")?;
        let f = Function::new(&db, pc);
        if cfg(&db, image, f).is_empty() {
            continue;
        }
        let _ = warm_closure(&db, image, pc);
        let (printed, declarations) = observe_decompiled_types(&db, image, f)
            .ok_or("blind observer refused a stripped fixture")?;
        if !printed.done {
            continue;
        }
        let accesses = if declarations.iter().any(|d| matches!(d.place, DeclPlace::Frame { .. })) {
            type_frame_access::observe(&db, image, f)
        } else {
            Vec::new()
        };
        bodies.insert(rva, BlindBody { declarations, accesses });
    }
    // Neither the database nor any query input survives this function.
    Ok(BlindImage { bits, base, bodies })
}

#[derive(Debug)]
struct Key<'a> {
    image: &'a str,
    profile: &'a str,
    source: &'a str,
    name: &'a str,
    module: usize,
    record: u32,
    rva: u64,
}

impl Key<'_> {
    fn id(&self, category: Category, variable: String, slot: String) -> Id {
        Id {
            profile: self.profile.into(),
            image: self.image.into(),
            source: self.source.into(),
            module: self.module,
            procedure: self.record,
            rva: self.rva,
            function: self.name.into(),
            category,
            variable,
            slot,
        }
    }
}

pub(super) fn collect_image(
    corpus: &Path,
    target: &str,
    source: &snapshot::Snapshot,
    census: &mut Census,
) -> Result<Inventory, String> {
    let named = source.targets.get(target).ok_or("not a corpus image with source truth")?;
    let build = corpus.join("build");
    let pe = fixtures::read(&build.join(format!("{target}.exe"))).map_err(|e| e.to_string())?;
    let blind = observe_without_reference(&pe)?;

    // Open the paired symbols only after the actual stripped observations
    // are immutable. Never use a PDB path recorded inside the PE or PDB.
    let pdb = fixtures::read(&build.join(format!("{target}.pdb"))).map_err(|e| e.to_string())?;
    let units = ownership::observe(&pe, &pdb, target, &source.units(target)?)?;
    let mut inventory = Inventory {
        pe_sha256: snapshot::sha256(&pe),
        pdb_sha256: snapshot::sha256(&pdb),
        ..Inventory::default()
    };
    let native = vect_symbols::pdb_procedure_locals(&pdb).map_err(|e| e.to_string())?;
    let mut records = BTreeMap::new();
    for proc in &native {
        if records.insert((proc.module, proc.record), proc).is_some() {
            return Err(format!("duplicate native procedure #{}:{}", proc.module, proc.record));
        }
    }

    let mut joined = Vec::new();
    let mut audit = Sha256::new();
    let (split, _) = target.rmatch_indices('-').nth(1).ok_or("bad compiler profile")?;
    let profile = &target[split + 1..];
    for unit in &units {
        let tu = &named[&unit.source];
        for proc in &unit.procedures {
            let ownership::Evidence::Direct(rva) = proc.evidence else { continue };
            if !tu.contains_key(&proc.name) {
                continue;
            }
            let key = Key {
                profile,
                image: target,
                source: &unit.source,
                name: &proc.name,
                module: unit.module,
                record: proc.record,
                rva,
            };
            inventory.direct += 1;
            let &meta = records.get(&(unit.module, proc.record)).ok_or_else(|| {
                format!("missing native metadata for source-owned procedure {key:?}")
            })?;
            if meta.name != proc.name
                || meta.entry != proc.entry
                || meta.code_size != proc.code_size
            {
                return Err(format!("PDB readers disagree on exact procedure {key:?}"));
            }
            observe_audit(&mut audit, format_args!("{key:?}:{meta:?}"));
            joined.push((key, meta));
        }
    }
    if inventory.direct == 0 {
        return Err(format!("no exact source-owned procedure in {target}"));
    }
    inventory.reference_sha256 = audit.finalize().iter().map(|b| format!("{b:02x}")).collect();

    let mut local_roots = BTreeSet::new();
    let mut proto_roots = BTreeSet::new();
    for (_, proc) in &joined {
        local_roots.extend(proc.locals.iter().map(|local| local.type_index));
        proto_roots.extend(proc.prototype.tpi_index());
    }
    let local_roots: Vec<_> = local_roots.into_iter().collect();
    let proto_roots: Vec<_> = proto_roots.into_iter().collect();
    let (graph, proto) = vect_symbols::pdb_tpi_for_procedures(&pdb, &local_roots, &proto_roots)
        .map_err(|e| e.to_string())?;
    if u32::from(graph.ptr_width()) * 8 != blind.bits {
        return Err("TPI graph pointer width differs from stripped image machine".into());
    }
    for (key, meta) in &joined {
        let prototype = meta
            .prototype
            .tpi_index()
            .and_then(|index| proto.get(&index).map(|p| (index, p)))
            .ok_or_else(|| {
                format!("unverifiable parameter denominator for {key:?}: {:?}", meta.prototype)
            })?;
        join(key, meta, prototype, &graph, &blind, census, &mut inventory)?;
    }
    let rows = census.rows().keys().filter(|id| id.image == target);
    let (param, local, legacy) = rows.fold((0, 0, 0), |(p, l, u), id| match id.category {
        Category::Param => (p + 1, l, u),
        Category::Local => (p, l + 1, u),
        Category::Legacy => (p, l, u + 1),
    });
    if (param, local, legacy)
        != (
            inventory.prototype_parameters,
            inventory.explicit_locals,
            inventory.legacy_role_unknown,
        )
    {
        return Err(format!(
            "Q0 row count in {target} differs from native parameter/local/legacy denominators"
        ));
    }
    Ok(inventory)
}

fn observe_audit(digest: &mut Sha256, value: std::fmt::Arguments<'_>) {
    let line = value.to_string();
    digest.update((line.len() as u64).to_le_bytes());
    digest.update(line);
}

fn join(
    key: &Key<'_>,
    meta: &PdbProcedureLocals,
    (index, prototype): (u32, &TpiProto),
    graph: &TpiGraph,
    blind: &BlindImage,
    census: &mut Census,
    audit: &mut Inventory,
) -> Result<(), String> {
    let body = blind.bodies.get(&key.rva);
    let declarations = body.map(|b| b.declarations.as_slice());
    let accesses = body.map_or(&[][..], |b| b.accesses.as_slice());
    let entry = blind.base.checked_add(key.rva).ok_or("source entry address overflow")?;
    audit.prototypes += 1;
    audit.prototype_parameters += prototype.args.len();
    let inferred = type_params::project(prototype, graph, blind.bits, declarations);
    if inferred.len() != prototype.args.len() {
        return Err(format!("ABI projection changed the PDB parameter denominator of {key:?}"));
    }
    for (ordinal, (&reference, observed)) in prototype.args.iter().zip(inferred).enumerate() {
        census.insert(
            key.id(Category::Param, String::new(), format!("arg:{ordinal}")),
            TypeRow {
                truth: class(graph, reference),
                truth_id: format!("TPI prototype {index:#x} arg {ordinal} type {reference:#x}"),
                inferred: observed.inferred,
                inferred_id: observed.inferred_id,
            },
        )?;
    }
    for local in &meta.locals {
        match local.role {
            PdbLocalRole::Local => {
                audit.explicit_locals += 1;
                audit.generated_locals += usize::from(local.compiler_generated == Some(true));
            }
            // TPI already counted the declaration; the optional debugger
            // home record is audit data, not a second parameter.
            PdbLocalRole::Parameter => audit.explicit_parameter_records += 1,
            PdbLocalRole::Unspecified => {
                let row = legacy_type_row(local, graph)?;
                census.insert(
                    key.id(
                        Category::Legacy,
                        local.name.clone(),
                        format!("record:{:#x}", local.record),
                    ),
                    row,
                )?;
                audit.legacy_role_unknown += 1;
            }
        }
    }
    let projected = type_locals::project(meta, graph, blind.bits, entry, declarations, accesses);
    let expected: Vec<_> = meta
        .locals
        .iter()
        .enumerate()
        .filter_map(|(i, row)| (row.role == PdbLocalRole::Local).then_some(i))
        .collect();
    if projected.iter().map(|row| row.local_index).ne(expected) {
        return Err(format!("local projection changed the PDB denominator of {key:?}"));
    }
    for row in projected {
        let local = &meta.locals[row.local_index];
        census.insert(
            key.id(Category::Local, local.name.clone(), format!("record:{:#x}", local.record)),
            TypeRow {
                truth: row.truth,
                truth_id: format!(
                    "PDB local record {:#x} scope {:#x} type {:#x}",
                    local.record, local.scope, local.type_index
                ),
                inferred: row.inferred,
                inferred_id: row.inferred_id,
            },
        )?;
    }
    Ok(())
}

// Legacy records can be debugger homes for parameters, actual locals or both
// across disjoint uses of one storage. Neither the record kind nor the sign of
// an offset establishes role or PC lifetime. Retain the exact reference with
// a separate Unknown row; never merge its denominator with either known role.
fn legacy_type_row(local: &PdbLocal, graph: &TpiGraph) -> Result<TypeRow, String> {
    let [location] = local.locations.as_slice() else {
        return Err(format!("invalid legacy storage list for PDB record {:#x}", local.record));
    };
    let kind = match (local.origin, location.storage, &location.lifetime) {
        (
            PdbLocalOrigin::BasePointerRelative,
            PdbLocalStorage::BasePointerRelative(_),
            PdbLocalLifetime::Unspecified,
        ) => "S_BPREL32",
        (
            PdbLocalOrigin::RegisterRelative,
            PdbLocalStorage::RegisterRelative { .. },
            PdbLocalLifetime::Unspecified,
        ) => "S_REGREL32",
        _ => return Err(format!("unexpected legacy storage for PDB record {:#x}", local.record)),
    };
    Ok(TypeRow {
        truth: class(graph, local.type_index),
        truth_id: format!(
            "PDB {kind} record {:#x} scope {:#x} type {:#x} location {location:?}",
            local.record, local.scope, local.type_index
        ),
        inferred: Evidence::Unknown("legacy_role_or_lifetime_unproved".into()),
        inferred_id: None,
    })
}

fn class(graph: &TpiGraph, index: u32) -> Evidence {
    match type_truth::class(graph, index) {
        Ok(desc) => Evidence::Known(desc.class),
        Err(reason) => Evidence::Unknown(reason.token().into()),
    }
}
