//! Битые и неполные папки: отказ с кодом или строка диагностики с кодом,
//! никогда не паника. В конце — случайные манифесты (proptest).

use proptest::prelude::*;

use super::*;

fn refusal(dir: &Path) -> String {
    match open(dir) {
        Err(ImageError::NotASnapshot(why)) => why,
        Err(other) => panic!("not a folder refusal: {other}"),
        Ok(_) => panic!("{} opened", dir.display()),
    }
}

#[test]
fn a_folder_without_a_manifest_or_with_a_broken_one_is_refused_by_code() {
    let dir = folder("no-manifest");
    write(&dir, "regions_manifest.json", b"{}");
    assert!(refusal(&dir).starts_with("RGN0001"), "{}", refusal(&dir));

    write(&dir, "dump_manifest.json", b"{ not json");
    assert!(refusal(&dir).starts_with("RGN0002"));

    write_json(&dir, "dump_manifest.json", &json!({"main": {"file": "x"}}));
    assert!(refusal(&dir).starts_with("RGN0003"), "no schema_version");

    write_json(&dir, "dump_manifest.json", &json!({"schema_version": 1, "sidecars": []}));
    assert!(refusal(&dir).starts_with("RGN0004"), "{}", refusal(&dir));

    write_json(
        &dir,
        "dump_manifest.json",
        &json!({"schema_version": 1, "process": {"bitness": 32}, "sidecars": []}),
    );
    assert!(refusal(&dir).starts_with("RGN0005"), "nothing to map");
}

#[test]
fn broken_pieces_are_reported_by_code_and_the_rest_opens() {
    let dir = v1("broken");
    // Регион без файла, короткий файл, путь наружу, неизвестные права,
    // регион поверх модуля, регионы друг на друге, за 4 ГБ, не адрес.
    write(&dir, "short.bin", &[0xAB; 0x800]);
    let mut regions = v1_regions();
    let list = regions["regions"].as_array_mut().unwrap();
    let r = |base: &str, size: u64, prot: &str, file: &str| {
        json!({"base": base, "size": size, "protection": prot, "file": file,
               "category": "DataMemoryWritable", "non_resident_bytes": 0, "hints": []})
    };
    list.push(r("0x00A00000", 0x1000, "RW", "missing.bin"));
    list.push(r("0x00A10000", 0x1000, "RW", "short.bin"));
    list.push(r("0x00A20000", 0x1000, "RW", "../escape.bin"));
    list.push(r("0x00A30000", 0x800, "Q?", "short.bin"));
    list.push(r("0x00400800", 0x800, "RW", "short.bin"));
    list.push(r("0x00900800", 0x800, "RW", "short.bin"));
    list.push(r("0xFFFFFC00", 0x800, "RW", "short.bin"));
    list.push(r("0xZZ", 0x800, "RW", "short.bin"));
    list.push(json!({"base": "0x00A40000", "size": 0x800, "protection": "RW",
                     "file": "short.bin", "non_resident_bytes": 512}));
    write_json(&dir, "regions_manifest.json", &regions);
    let image = open(&dir).unwrap();
    for code in [
        "RGN0010", "RGN0011", "RGN0012", "RGN0015", "RGN0016", "RGN0021", "RGN0022", "RGN0023",
        "RGN0024",
    ] {
        assert!(diag(&image, code).is_some(), "{code} in {:#?}", image.diagnostics());
    }
    // Короткий файл — отображено только то, что есть.
    assert!(image.bytes_at(0xA1_0000 + 0x7FF, 1).is_some());
    assert_eq!(image.bytes_at(0xA1_0000 + 0x800, 1), None);
    // Модуль поверх региона — байты модуля.
    let header = image.bytes_at(MAIN + 0x800, 4).unwrap();
    assert_ne!(&*header, &[0xAB; 4][..], "the module's bytes, not the region's");
    // Пересечение регионов — позже начавшийся обрезан, первый цел.
    assert_eq!(image.bytes_at(RW + 0x900, 1).as_deref(), Some(&[0x11][..]));
}

#[test]
fn a_module_running_into_the_next_one_is_cut_at_its_base() {
    let dir = v1("overlap");
    // DLL на 0x401000 — внутри app.exe (0x400000 + 0x4000).
    write(&dir, "lib.dll", &module(MAIN + 0x2000, vec![]));
    let image = open(&dir).unwrap();
    let line = diag(&image, "RGN0020").expect("module overlap");
    assert!(line.contains("app.exe"), "{line}");
    let app = image.modules().iter().find(|m| m.name == "app.exe").unwrap();
    assert_eq!(app.size, 0x2000);
    assert!(image.modules().iter().any(|m| m.base == MAIN + 0x2000));
}

#[test]
fn a_module_that_is_not_a_pe_is_skipped_and_a_missing_one_too() {
    let dir = v1("not-pe");
    write(&dir, "lib.dll", b"not a PE at all");
    let mut m = v1_manifest();
    m["sidecars"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "gone.dll", "file": "gone.dll", "status": "ok"}));
    write_json(&dir, "dump_manifest.json", &m);
    let image = open(&dir).unwrap();
    assert!(diag(&image, "RGN0013").is_some() && diag(&image, "RGN0011").is_some());
    assert_eq!(image.modules().len(), 1);
}

/// Случайное значение JSON небольшой глубины.
fn any_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u64>().prop_map(|n| json!(n)),
        "[0-9a-fx]{0,20}".prop_map(Value::String),
        Just(json!("0xFFFFFFFFFFFFFFFF")),
        Just(json!("../../x")),
        Just(json!("C:\\Windows\\x")),
        Just(json!("app.exe")),
    ];
    leaf.prop_recursive(2, 8, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map("[a-z_]{1,8}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// Путь к полю манифеста, которое заменяет случайное значение.
const FIELDS: &[&[&str]] = &[
    &["schema_version"],
    &["process"],
    &["process", "bitness"],
    &["image_base_main"],
    &["main"],
    &["main", "file"],
    &["sidecars"],
    &["loose_regions_manifest"],
    &["modules"],
    &["regions"],
];

fn set(v: &mut Value, path: &[&str], to: Value) {
    let (last, head) = path.split_last().unwrap();
    let mut at = v;
    for k in head {
        if !at[*k].is_object() {
            at[*k] = json!({});
        }
        at = &mut at[*k];
    }
    at[*last] = to;
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Любой манифест — образ или отказ с кодом, не паника; ключ — тоже.
    #[test]
    fn random_manifests_never_panic(field in 0..FIELDS.len(), value in any_json(), regions in any_json()) {
        let dir = v1("fuzz");
        let mut m = v1_manifest();
        set(&mut m, FIELDS[field], value);
        write_json(&dir, "dump_manifest.json", &m);
        write_json(&dir, "regions_manifest.json", &json!({"schema_version": 1, "regions": [regions]}));
        match open(&dir) {
            Ok(image) => { let _ = image.diagnostics(); }
            Err(ImageError::NotASnapshot(why)) => prop_assert!(why.starts_with("RGN"), "{why}"),
            Err(other) => prop_assert!(false, "{other}"),
        }
        let _ = vect_image::snapshot_identity(&dir);
    }
}
