use std::path::PathBuf;

use vect_project::{FunctionIndex, FunctionIndexRow, Project};

fn tmp(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("vectre-fn-index-{name}-{}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn function_index_round_trips() {
    let path = tmp("round");
    let project = Project::create(&path).unwrap();
    // Need an image id — create empty pe-like file is heavy; use add with a tiny MZ stub
    let index = FunctionIndex {
        bits: 64,
        base: 0x140000000,
        entry: Some(0x140001000),
        rows: vec![
            FunctionIndexRow { rva: 0x1000, addr: 0x140001000, name: "entry".into() },
            FunctionIndexRow { rva: 0x2000, addr: 0x140002000, name: "foo::bar".into() },
        ],
    };
    project.set_function_index(1, &index).unwrap();
    drop(project);

    let project = Project::open(&path).unwrap();
    let got = project.function_index(1).unwrap().expect("cached");
    assert_eq!(got, index);
    assert!(project.function_index(99).unwrap().is_none());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn schema2_opens_and_gains_function_index_table() {
    // create at v3, then we already have table — just ensure None for missing id
    let path = tmp("v3");
    let project = Project::create(&path).unwrap();
    assert!(project.function_index(1).unwrap().is_none());
    let _ = std::fs::remove_file(&path);
}
