//! Цифровой отпечаток открытия образа — эталон интеграции rdex (план
//! `docs/superpowers/plans/2026-09-24-rdex-integration.md`, §1, коммит P0).
//!
//! Каждый шаг интеграции обещает «те же ответы». Здесь это проверяемо: по
//! каждому образу набора — SHA-256 `Debug`-строки каждого поля, что `Image`
//! отдаёт анализу (семена, границы `.pdata`, экспорты, импорты,
//! диагностика, секции, заголовок). Эталон записан на коде до P1;
//! расхождение называется полем и образом.
//!
//! ```text
//! cargo test -p vect-image --release --test rdex_parity -- --ignored --nocapture
//! VECTRE_PARITY_RECORD=1 cargo test -p vect-image --release --test rdex_parity -- --ignored
//! ```
//!
//! Набор: `corpus/build/*.exe`, образы System32 (обновление Windows меняет
//! их — эталон тогда перезаписывается на том же коде, до правки) и
//! маленькие настоящие дампы из `fuzz/seeds/minidump_open`. Отсутствующие
//! файлы пропускаются с `eprintln!`.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use vect_image::Image;

const SYSTEM: &[&str] = &[
    r"C:\Windows\System32\kernelbase.dll",
    r"C:\Windows\System32\ntdll.dll",
    r"C:\Windows\System32\shell32.dll",
    r"C:\Windows\System32\mshtml.dll",
    r"C:\Windows\System32\combase.dll",
    r"C:\Windows\System32\user32.dll",
    r"C:\Windows\SysWOW64\kernel32.dll",
];

/// Поля отпечатка, в порядке печати.
const FIELDS: &[&str] =
    &["header", "seed_entries", "function_bounds", "exports", "imports", "diagnostics", "sections"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn recorded_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rdex_parity.recorded")
}

/// Образы набора: (ключ эталона, путь). Ключ корпуса — относительный путь,
/// чтобы эталон не зависел от места клона.
fn images() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let corpus = root().join("corpus/build");
    match std::fs::read_dir(&corpus) {
        Ok(dir) => {
            let mut exes: Vec<PathBuf> = dir
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "exe"))
                .collect();
            exes.sort();
            for p in exes {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                out.push((format!("corpus/build/{name}"), p));
            }
        }
        Err(_) => {
            vect_image::test_input::missing(format_args!("{}: corpus not built", corpus.display()))
        }
    }
    for s in SYSTEM {
        out.push(((*s).to_owned(), PathBuf::from(s)));
    }
    let dumps = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/minidump_open");
    if let Ok(dir) = std::fs::read_dir(&dumps) {
        let mut ds: Vec<PathBuf> = dir
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "dmp"))
            .collect();
        ds.sort();
        for p in ds {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            out.push((format!("fuzz/seeds/minidump_open/{name}"), p));
        }
    }
    out
}

/// `fmt::Write` в хэш: `Debug` больших полей (mshtml — десятки тысяч
/// записей) не собирается в строку целиком.
struct HashWriter(Sha256);

impl fmt::Write for HashWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}

fn digest(value: &dyn fmt::Debug) -> String {
    let mut w = HashWriter(Sha256::new());
    write!(w, "{value:?}").expect("hashing never fails");
    w.0.finalize().iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Поле → хэш; ошибка открытия — одно поле `open`.
fn fingerprint(path: &Path) -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    let image = match Image::open_path(path) {
        Ok(image) => image,
        Err(e) => {
            out.insert("open", digest(&e.to_string()));
            return out;
        }
    };
    let header = (
        image.base(),
        image.bits(),
        image.entry_point(),
        image.is_dll(),
        image.end(),
        image.modules(),
    );
    out.insert("header", digest(&header));
    out.insert("seed_entries", digest(&image.seed_entries()));
    out.insert("function_bounds", digest(&image.function_bounds_slice()));
    out.insert("exports", digest(&image.exports_slice()));
    out.insert("imports", digest(&image.imports_slice()));
    out.insert("diagnostics", digest(&image.diagnostics()));
    out.insert("sections", digest(&image.sections()));
    out
}

fn load_recorded() -> BTreeMap<(String, String), String> {
    let Ok(text) = std::fs::read_to_string(recorded_path()) else {
        return BTreeMap::new();
    };
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut it = l.split('\t');
            Some(((it.next()?.to_owned(), it.next()?.to_owned()), it.next()?.to_owned()))
        })
        .collect()
}

#[test]
#[ignore = "baseline over corpus + System32; run explicitly in release (see module docs)"]
fn opening_every_image_gives_the_recorded_answers() {
    let record = std::env::var_os("VECTRE_PARITY_RECORD").is_some();
    let recorded = load_recorded();
    let mut lines = vec![
        "# rdex_parity: image\tfield\tsha256(Debug). Written by VECTRE_PARITY_RECORD=1.".to_owned(),
    ];
    let mut diverged: Vec<String> = Vec::new();
    let mut compared = 0usize;
    for (key, path) in images() {
        if !path.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", path.display()));
            continue;
        }
        let fp = fingerprint(&path);
        let fields: Vec<&str> =
            if fp.contains_key("open") { vec!["open"] } else { FIELDS.to_vec() };
        for field in fields {
            let hash = &fp[field];
            lines.push(format!("{key}\t{field}\t{hash}"));
            if record {
                continue;
            }
            match recorded.get(&(key.clone(), field.to_owned())) {
                Some(want) if want == hash => compared += 1,
                Some(_) => diverged.push(format!("{key}: {field} differs")),
                None => diverged.push(format!("{key}: {field} not in the baseline")),
            }
        }
    }
    if record {
        lines.push(String::new());
        std::fs::write(recorded_path(), lines.join("\n")).expect("write baseline");
        eprintln!("recorded {} fields into {}", lines.len() - 2, recorded_path().display());
        return;
    }
    eprintln!("rdex_parity: {compared} fields equal to the baseline, {} differ", diverged.len());
    assert!(
        diverged.is_empty(),
        "differs from the baseline:\n{}\n(a new field of a digested type, or a Windows update of \
         System32, changes a digest without changing an answer: check which, then re-record on \
         the unchanged code with VECTRE_PARITY_RECORD=1 before the edit — see the module docs)",
        diverged.join("\n")
    );
}
