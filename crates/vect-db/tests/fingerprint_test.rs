//! Отпечатки функций (FID-1) на образах корпуса: образ, перенесённый на
//! другую базу (все места релокаций поправлены, как это сделал бы
//! загрузчик), даёт те же мелкие и глубокие отпечатки у каждой функции —
//! нормализация вынимает всё, что зависит от адреса загрузки. И две
//! программы, собранные одним компилятором, делят функции CRT.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use vect_db::{code_relocations, fingerprints, pointer_relocations};

fn corpus(name: &str) -> Option<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    std::fs::read(path).ok()
}

fn read_u16(b: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn read_u32(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

/// Копия PE-файла, перенесённая на `delta`: `ImageBase` и каждое место
/// релокации (`rvas`, ширины `width`) увеличены на `delta`.
fn rebased(file: &[u8], delta: u64, rvas: &[u64], width: usize) -> Vec<u8> {
    let mut out = file.to_vec();
    let pe = read_u32(file, 0x3C);
    let sections = read_u16(file, pe + 6);
    let opt = pe + 24;
    let table = opt + read_u16(file, pe + 20);
    let (base_at, base_len) =
        if read_u16(file, opt) == 0x20B { (opt + 24, 8) } else { (opt + 28, 4) };
    let add = |out: &mut Vec<u8>, at: usize, len: usize| {
        let mut v = [0u8; 8];
        v[..len].copy_from_slice(&out[at..at + len]);
        let moved = u64::from_le_bytes(v).wrapping_add(delta).to_le_bytes();
        out[at..at + len].copy_from_slice(&moved[..len]);
    };
    add(&mut out, base_at, base_len);
    let file_offset = |rva: u64| {
        (0..sections).find_map(|i| {
            let s = table + i * 40;
            let (va, raw_len, raw) =
                (read_u32(file, s + 12), read_u32(file, s + 16), read_u32(file, s + 20));
            let rva = rva as usize;
            (va..va + raw_len).contains(&rva).then(|| raw + (rva - va))
        })
    };
    for &rva in rvas {
        let at = file_offset(rva).expect("every relocation site is in a section's raw data");
        add(&mut out, at, width);
    }
    out
}

/// Вход − база → (мелкий, глубокий) у функций с инструкциями.
fn by_rva(file: &[u8]) -> BTreeMap<u64, ([u8; 32], [u8; 32])> {
    let (db, img) = vect_db::open(file).unwrap();
    let base = img.parsed(&db).base();
    fingerprints(&db, img)
        .into_iter()
        .filter(|f| f.shallow.insns > 0)
        .map(|f| (f.entry - base, (f.shallow.hash, f.deep)))
        .collect()
}

fn same_after_rebase(name: &str, delta: u64) {
    let Some(file) = corpus(name) else { return };
    let (db, img) = vect_db::open(&file).unwrap();
    let image = img.parsed(&db);
    let (base, width) = (image.base(), if image.bits() == 64 { 8 } else { 4 });
    let code = &code_relocations(&db, img).sites;
    let mut rvas: Vec<u64> =
        code.iter().chain(&pointer_relocations(&db, img).sites).map(|s| s - base).collect();
    rvas.sort_unstable();
    assert!(!rvas.is_empty(), "{name}: the corpus links with relocations");
    let moved = rebased(&file, delta, &rvas, width);

    let before = by_rva(&file);
    let after = by_rva(&moved);
    assert!(before.len() > 100, "{name}: {} functions", before.len());
    assert_eq!(
        before.keys().collect::<BTreeSet<_>>(),
        after.keys().collect::<BTreeSet<_>>(),
        "{name}: discovery finds the same functions at the new base"
    );
    let differ: Vec<_> =
        before.iter().filter(|(rva, fp)| after[*rva] != **fp).map(|(rva, _)| *rva).collect();
    assert!(
        differ.is_empty(),
        "{name}: {} of {} functions changed: {differ:#x?}",
        differ.len(),
        before.len()
    );
    // Проверка, что проверка что-то проверяет: у x86 абсолютные адреса в
    // коде есть, и без маски они бы изменились.
    if width == 4 {
        assert!(code.len() > 50, "{name}: {} code sites", code.len());
    }
}

#[test]
fn an_x86_image_moved_to_another_base_keeps_every_fingerprint() {
    same_after_rebase("lua-x86-O2.exe", 0x1234_0000);
}

#[test]
fn an_x64_image_moved_to_another_base_keeps_every_fingerprint() {
    same_after_rebase("lua-x64-O2.exe", 0x7_0000_0000);
}

#[test]
fn two_programs_of_one_toolchain_share_crt_functions_but_not_everything() {
    let (Some(a), Some(b)) = (corpus("arrays-x64-O2.exe"), corpus("bits-x64-O2.exe")) else {
        return;
    };
    let (a, b) = (by_rva(&a), by_rva(&b));
    let in_b_shallow: BTreeSet<_> = b.values().map(|v| v.0).collect();
    let in_b_deep: BTreeSet<_> = b.values().map(|v| v.1).collect();
    let shared = a.values().filter(|v| in_b_shallow.contains(&v.0)).count();
    let shared_deep = a.values().filter(|v| in_b_deep.contains(&v.1)).count();
    assert!(shared * 2 > a.len(), "most of a small program is CRT: {shared} of {}", a.len());
    assert!(shared < a.len(), "the programs' own code differs");
    assert!(shared_deep <= shared, "deep identity implies shallow identity");
    assert!(shared_deep > 0);
}
