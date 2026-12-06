//! Q0 compiler reference vs. blind declaration census.
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use super::{fixtures, snapshot, stable_corpus_dir};

#[path = "types/corpus.rs"]
mod corpus;
#[path = "types/type_binding.rs"]
mod type_binding;
#[path = "types/type_frame_access.rs"]
mod type_frame_access;
#[path = "types/type_locals.rs"]
mod type_locals;
#[path = "types/type_params.rs"]
mod type_params;
#[path = "types/type_record.rs"]
mod type_record;
#[path = "types/type_score.rs"]
mod type_score;
#[path = "types/type_truth.rs"]
mod type_truth;

use type_score::{Category, Census, Class, Counts, Evidence, Mode, Verdict, summarize};

const PROFILES: [&str; 6] = ["x64-O1", "x64-O2", "x64-Od", "x86-O1", "x86-O2", "x86-Od"];
const INVENTORY_HEADER: &str = "# Q0 1.5 reference inventory v2\n";

#[test]
fn corpus_stripped_types_agree_with_the_record() {
    let root = stable_corpus_dir();
    let repo = root.parent().unwrap();
    let source = snapshot::Snapshot::read(repo).expect("source snapshot for the MSVC matrix");
    let originals = super::regular_files(&root.join("src"), "c");
    let expected = super::expected_images(originals.iter().map(|p| super::stem(p)));
    let build = super::regular_files(&root.join("build"), "exe");
    super::check_images(&build.iter().map(|p| super::stem(p).to_owned()).collect(), &expected)
        .unwrap();
    let expected_source: BTreeSet<_> = expected
        .iter()
        .map(String::as_str)
        .filter(|s| !matches!(*s, "traps-x86-Od" | "traps-x64-Od"))
        .collect();
    assert_eq!(source.targets.keys().map(String::as_str).collect::<BTreeSet<_>>(), expected_source);

    let mut census = Census::default();
    let inventory: BTreeMap<_, _> = expected_source
        .iter()
        .map(|&image| {
            let audit = corpus::collect_image(&root, image, &source, &mut census)
                .unwrap_or_else(|e| panic!("Q0 types in {image}: {e}"));
            (image, audit)
        })
        .collect();

    let report = summarize(&census);
    assert!(report.profiles.keys().copied().eq(PROFILES));
    for (profile, categories) in report
        .profiles
        .iter()
        .map(|(&p, c)| (p, *c))
        .chain(std::iter::once(("all", report.overall)))
    {
        print_counts(profile, "parameters", categories.param);
        print_counts(profile, "locals", categories.local);
        print_counts(profile, "legacy-unspecified", categories.legacy);
    }
    for (image, audit) in &inventory {
        println!("Q0_TYPES_REFERENCE\t{image}\t{}", serde_json::to_string(audit).unwrap());
    }
    let inventory = serde_json::to_string(&inventory).unwrap();
    let record = repo.join("crates/vect-db/tests/types.recorded");
    verify_record(&record, &inventory, &census).unwrap_or_else(|e| panic!("Q0 type ratchet: {e}"));
}

fn print_counts(profile: &str, category: &str, count: Counts) {
    let precision = count.precision().map(|r| [r.numerator, r.denominator]);
    let recall = count.recall().map(|r| [r.numerator, r.denominator]);
    println!(
        "Q0_TYPES\t{}",
        serde_json::json!({
            "profile": profile, "category": category, "correct": count.correct,
            "wrong": count.wrong, "unknown": count.unknown, "total": count.total(),
            "precision": precision, "recall": recall,
        })
    );
}

fn verify_record(path: &Path, inventory: &str, observed: &Census) -> Result<(), String> {
    let update = std::env::var("VECTRE_Q0_TYPES_RECORD").as_deref() == Ok("1");
    let bootstrap = std::env::var("VECTRE_Q0_TYPES_BOOTSTRAP").as_deref() == Ok("1");
    if update && bootstrap {
        return Err("initial type baseline and inference refresh are separate operations".into());
    }
    match fixtures::read(path) {
        Ok(bytes) => {
            if bootstrap {
                return Err("a type baseline already exists; bootstrap cannot replace it".into());
            }
            let record = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            let (old_inventory, old_census) = record
                .strip_prefix(INVENTORY_HEADER)
                .and_then(|r| r.split_once('\n'))
                .ok_or("invalid inventory header")?;
            if old_inventory != inventory {
                return Err("the exact PDB/PE reference inventory changed; a type inference refresh must not replace its denominator".into());
            }
            let baseline = type_record::decode(old_census)?;
            let mode = if update { Mode::Refresh } else { Mode::Strict };
            type_score::check(&baseline, observed, mode)?;
        }
        Err(e) if bootstrap && e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    if update || bootstrap {
        let rows = type_record::encode(observed)?;
        fixtures::replace_record(path, &format!("{INVENTORY_HEADER}{inventory}\n{rows}"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

#[test]
fn corpus_type_channels_join_the_real_own_fixtures() {
    let root = stable_corpus_dir();
    let source = snapshot::Snapshot::read(root.parent().unwrap()).unwrap();
    let mut census = Census::default();
    let structs = corpus::collect_image(&root, "structs-x64-Od", &source, &mut census).unwrap();
    let cond = corpus::collect_image(&root, "cond-x64-Od", &source, &mut census).unwrap();
    let float = corpus::collect_image(&root, "float-x64-O2", &source, &mut census).unwrap();
    assert!(structs.prototype_parameters > 0);
    assert!(cond.prototype_parameters > 0);
    assert!(float.explicit_locals > 0);
    assert!(structs.legacy_role_unknown + cond.legacy_role_unknown > 0);
    let arg = |image: &str, function: &str| {
        census
            .rows()
            .iter()
            .find(|(k, _)| {
                k.image == image
                    && k.function == function
                    && k.category == Category::Param
                    && k.slot == "arg:0"
            })
            .unwrap()
            .1
    };
    assert_eq!(arg("structs-x64-Od", "weigh").verdict(), Verdict::Correct);
    let sign = arg("cond-x64-Od", "sign");
    assert_eq!(sign.truth, Evidence::Known(Class::Int { signed: true, bits: 32 }));
    assert!(matches!(sign.verdict(), Verdict::Unknown { .. }));
    assert!(sign.inferred_id.is_some(), "a wrong type must not erase the existing ABI binding");
    let local = census
        .rows()
        .iter()
        .find(|(k, _)| {
            k.image == "float-x64-O2"
                && k.function == "average"
                && k.category == Category::Local
                && k.slot == "record:0x11c"
        })
        .unwrap()
        .1;
    assert_eq!(local.truth, Evidence::Known(Class::Float(64)));
    let record = type_record::encode(&census).unwrap();
    let baseline = type_record::decode(&record).unwrap();
    type_score::check(&baseline, &census, Mode::Strict).unwrap();

    // Both mutants preserve actual source records and the existing ABI/frame
    // binding. A refresh must not hide a worsened type behind a smaller set.
    let mut erased = Census::default();
    let mut pointer = Census::default();
    for (id, row) in census.rows() {
        let mut unknown = row.clone();
        unknown.inferred = Evidence::Unknown("mutant erased the observed type".into());
        erased.insert(id.clone(), unknown).unwrap();
        let mut mutant = row.clone();
        if id.image == "cond-x64-Od" && id.function == "sign" && id.slot == "arg:0" {
            mutant.inferred = Evidence::Known(Class::Ptr);
            assert_eq!(mutant.verdict(), Verdict::Wrong);
        }
        pointer.insert(id.clone(), mutant).unwrap();
    }
    assert!(type_score::check(&baseline, &erased, Mode::Refresh).is_err());
    assert!(type_score::check(&baseline, &pointer, Mode::Refresh).is_err());
}

#[test]
fn legacy_type_denominator_keeps_native_storage_and_role_ambiguity() {
    let root = stable_corpus_dir();
    let source = snapshot::Snapshot::read(root.parent().unwrap()).unwrap();
    let mut census = Census::default();
    let bp = corpus::collect_image(&root, "float-x86-Od", &source, &mut census).unwrap();
    let reg = corpus::collect_image(&root, "float-x64-O2", &source, &mut census).unwrap();
    assert!(bp.legacy_role_unknown > 0 && reg.legacy_role_unknown > 0);
    for (image, name, slot, kind, truth, storage) in [
        (
            "float-x86-Od",
            "s",
            "record:0x118",
            "S_BPREL32",
            Class::Float(64),
            "BasePointerRelative(-12)",
        ),
        (
            "float-x64-O2",
            "a",
            "record:0x178",
            "S_REGREL32",
            Class::Ptr,
            "RegisterRelative { register: 335, displacement: 8 }",
        ),
    ] {
        let (_, row) = census
            .rows()
            .iter()
            .find(|(k, _)| {
                k.image == image && k.function == "average" && k.variable == name && k.slot == slot
            })
            .unwrap_or_else(|| {
                panic!("missing independently decoded {kind} row {image}/average/{name}")
            });
        assert_eq!(row.truth, Evidence::Known(truth));
        assert!(row.truth_id.contains(kind) && row.truth_id.contains(storage), "{row:?}");
        assert_eq!(
            row.inferred,
            Evidence::Unknown("legacy_role_or_lifetime_unproved".into()),
            "legacy debug storage is not proof of a matched typed source variable"
        );
    }
    let report = summarize(&census);
    let params = report.overall.param.total();
    let locals = report.overall.local.total();
    assert_eq!(params, bp.prototype_parameters + reg.prototype_parameters);
    assert_eq!(locals, bp.explicit_locals + reg.explicit_locals);
    assert_eq!(report.overall.legacy.total(), bp.legacy_role_unknown + reg.legacy_role_unknown);
    let record = type_record::encode(&census).unwrap();
    let baseline = type_record::decode(&record).unwrap();
    type_score::check(&baseline, &census, Mode::Strict).unwrap();
}
