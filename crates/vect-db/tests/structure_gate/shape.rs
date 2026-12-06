//! Q0 printed-C census. The measured database sees only the committed PE.

#[path = "shape_fixtures.rs"]
mod fixtures;
#[path = "shape_ownership.rs"]
mod ownership;
#[path = "shape_pairs.rs"]
mod pairs;
#[path = "shape_snapshot.rs"]
mod snapshot;
#[path = "types.rs"]
mod types;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};
use vect_db::queries::{Function, cfg, functions};
use vect_db::{Database, ImageInput, decompile, warm_closure};
use vect_decomp::{CPrintedShape, c_printed_shape};

#[derive(Serialize)]
struct ImageRows {
    image: String,
    image_base: u64,
    pe_sha256: String,
    rows: Vec<FunctionRow>,
}

#[derive(Serialize)]
struct FunctionRow {
    rva: u64,
    #[serde(flatten)]
    reading: Reading,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Reading {
    NoCfg,
    Unprinted,
    Partial,
    Complete { counts: Counts },
    Uncountable { reason: String },
}

#[derive(Serialize)]
struct Counts {
    logical_and: usize,
    logical_or: usize,
    ternary: usize,
    for_loops: usize,
    while_loops: usize,
    do_loops: usize,
    if_depth: usize,
    gotos: usize,
    parentheses: usize,
    casts: usize,
    locals: usize,
    copies: usize,
}

impl From<CPrintedShape> for Counts {
    fn from(value: CPrintedShape) -> Self {
        let s = value.shape;
        let r = value.readability;
        Self {
            logical_and: s.logical_and,
            logical_or: s.logical_or,
            ternary: s.ternary,
            for_loops: s.for_loops,
            while_loops: s.while_loops,
            do_loops: s.do_loops,
            if_depth: s.if_depth,
            gotos: s.gotos,
            parentheses: s.parentheses,
            casts: r.casts,
            locals: r.locals,
            copies: r.copies,
        }
    }
}

fn stripped(path: &Path) -> (Database, ImageInput, String) {
    let file = fixtures::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let pe_sha256 = Sha256::digest(&file).iter().map(|b| format!("{b:02x}")).collect();
    let (db, img) = vect_db::open(&file).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(img.pdb(&db).is_none());
    assert!(img.cache_epoch(&db).is_none());
    (db, img, pe_sha256)
}

fn reading(db: &Database, img: ImageInput, addr: u64) -> Reading {
    let f = Function::new(db, addr);
    if cfg(db, img, f).is_empty() {
        return Reading::NoCfg;
    }
    let _ = warm_closure(db, img, addr);
    let output = decompile(db, img, f);
    if output.value.text.is_empty() {
        return Reading::Unprinted;
    }
    if !output.done {
        return Reading::Partial;
    }
    match c_printed_shape(&output.value.text, &format!("sub_{addr:X}")) {
        Ok(measured) => Reading::Complete { counts: measured.into() },
        Err(e) => Reading::Uncountable { reason: e.to_string() },
    }
}

fn measure_image(path: &Path) -> ImageRows {
    let (db, img, pe_sha256) = stripped(path);
    let base = img.parsed(&db).base();
    let mut addrs = functions(&db, img).to_vec();
    addrs.sort_unstable();
    addrs.dedup();
    assert!(!addrs.is_empty(), "{}: no function discovered without PDB", path.display());
    let rows = addrs
        .into_iter()
        .map(|addr| FunctionRow {
            rva: addr.checked_sub(base).expect("discovered corpus address below image"),
            reading: reading(&db, img, addr),
        })
        .collect();
    ImageRows {
        image: path.file_stem().unwrap().to_str().unwrap().into(),
        image_base: base,
        pe_sha256,
        rows,
    }
}

fn regular_files(dir: &Path, extension: &str) -> Vec<PathBuf> {
    fixtures::check_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("corpus entry"))
        .filter(|entry| {
            entry.file_type().expect("corpus file type").is_file()
                && entry.path().extension().is_some_and(|ext| ext == extension)
        })
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

fn stem(path: &Path) -> &str {
    path.file_stem().and_then(|s| s.to_str()).expect("UTF-8 corpus fixture stem")
}

fn expected_images(unit_names: impl Iterator<Item = impl AsRef<str>>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    // Independent coverage check on the declared MSVC matrix (see corpus/README.md).
    for unit in unit_names {
        for arch in ["x86", "x64"] {
            for opt in ["Od", "O1", "O2"] {
                names.insert(format!("{}-{arch}-{opt}", unit.as_ref()));
            }
        }
    }
    for arch in ["x86", "x64"] {
        for opt in ["Od", "O2"] {
            names.insert(format!("lua-{arch}-{opt}"));
        }
        names.insert(format!("traps-{arch}-Od"));
    }
    names
}

fn check_images(found: &BTreeSet<String>, expected: &BTreeSet<String>) -> Result<(), String> {
    if found == expected {
        return Ok(());
    }
    Err(format!(
        "Q0 corpus fixture inventory differs; missing: {:?}; unexpected: {:?}",
        expected.difference(found).collect::<Vec<_>>(),
        found.difference(expected).collect::<Vec<_>>()
    ))
}

#[test]
fn q0_inventory_rejects_missing_or_unexpected_compiler_profiles() {
    let expected = expected_images(["cond"].into_iter());
    assert_eq!(expected.len(), 12);
    assert!(check_images(&expected, &expected).is_ok());
    let mut changed = expected.clone();
    changed.remove("cond-x64-O1");
    changed.insert("unregistered-x64-Od".into());
    let error = check_images(&changed, &expected).unwrap_err();
    assert!(error.contains("cond-x64-O1") && error.contains("unregistered-x64-Od"));
}

#[test]
fn stripped_cond_shape_reads_the_actual_product_without_a_pdb() {
    // PE/PDB identity and RVA 0x1210 for sign are already independently
    // established on this fixture. Do not pass that RVA to discovery.
    let path = stable_corpus_dir().join("build/cond-x64-Od.exe");
    let observed = measure_image(&path);
    let row = observed.rows.iter().find(|row| row.rva == 0x1210).expect("discover sign");
    let Reading::Complete { counts } = &row.reading else {
        panic!("sign did not yield a complete C measurement");
    };
    assert!(counts.if_depth > 0 && counts.locals > 0);
    assert_eq!((counts.gotos, counts.for_loops, counts.while_loops, counts.do_loops), (0, 0, 0, 0));
}

#[test]
fn corpus_printed_c_shapes_from_stripped_images() {
    let root = stable_corpus_dir();
    let originals = regular_files(&root.join("src"), "c");
    assert!(!originals.is_empty(), "missing corpus translation units");
    let images = regular_files(&root.join("build"), "exe");
    let stems = images.iter().map(|p| stem(p).to_owned()).collect();
    check_images(&stems, &expected_images(originals.iter().map(|p| stem(p)))).unwrap();
    let reports: Vec<_> = images.iter().map(|path| measure_image(path)).collect();
    let mut counts = [0; 5];
    let mut uncountable = Vec::new();
    for image in &reports {
        for row in &image.rows {
            let i = match &row.reading {
                Reading::NoCfg => 0,
                Reading::Unprinted => 1,
                Reading::Partial => 2,
                Reading::Complete { .. } => 3,
                Reading::Uncountable { reason } => {
                    if uncountable.len() < 24 {
                        uncountable.push(format!("{} RVA {:#x}: {reason}", image.image, row.rva));
                    }
                    4
                }
            };
            counts[i] += 1;
        }
    }
    println!(
        "Q0 stripped C: {} images; {} discovered; no-cfg {}, unprinted {}, partial {}, complete {}, uncountable {}",
        reports.len(),
        counts.iter().sum::<usize>(),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4]
    );
    if std::env::var("VECTRE_Q0_PRINTED_JSON").as_deref() == Ok("1") {
        println!("Q0_PRINTED\t{}", serde_json::to_string(&reports).expect("serialize Q0 census"));
    }
    assert!(counts[3] > 0, "Q0 has no measured C");
    assert_eq!(counts[4], 0, "complete C was not measured:\n{}", uncountable.join("\n"));
    pairs::verify(&root, &reports).unwrap_or_else(|error| panic!("Q0 source pairing: {error}"));
}

fn stable_corpus_dir() -> PathBuf {
    // Same location as common::corpus_dir, without `..` in the path used
    // for the plain-directory walk. The manifest directory is compile-time.
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap().join("corpus")
}
