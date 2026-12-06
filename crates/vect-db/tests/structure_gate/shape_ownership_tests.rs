use super::*;
use crate::common::corpus::corpus_dir;
use sha2::{Digest, Sha256};

#[test]
fn exact_pe_pdb_and_known_compiland_are_both_required() {
    let root = corpus_dir();
    let pe = std::fs::read(root.join("build/cond-x64-Od.exe")).unwrap();
    let pdb = std::fs::read(root.join("build/cond-x64-Od.pdb")).unwrap();
    let wrong = std::fs::read(root.join("build/cond-x86-Od.pdb")).unwrap();
    let source = std::fs::read(root.join("src/cond.c")).unwrap();
    let hash: [u8; 32] = Sha256::digest(&source).into();
    let known = BTreeMap::from([("cond.c".into(), hash)]);
    let found = observe(&pe, &pdb, "cond-x64-Od", &known).expect("owned compiland");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].source, "cond.c");
    assert!(
        found[0]
            .procedures
            .iter()
            .any(|p| { p.name == "sign" && p.evidence == Evidence::Direct(0x1210) })
    );
    assert!(observe(&pe, &wrong, "cond-x64-Od", &known).unwrap_err().contains("identity"));
    assert!(observe(&pe, &pdb, "cond-x64-O1", &known).unwrap_err().contains("module"));
    let changed = BTreeMap::from([("cond.c".into(), [0; 32])]);
    assert!(observe(&pe, &pdb, "cond-x64-Od", &changed).unwrap_err().contains("checksum"));
    let same_basename = BTreeMap::from([("other/cond.c".into(), hash)]);
    assert!(observe(&pe, &pdb, "cond-x64-Od", &same_basename).unwrap_err().contains("source"));
}
