//! Недостающий вход теста: образ System32, бинарь корпуса, MSVC.
//!
//! Тесты и ворота, которым нужен вход с машины, без него пропускаются —
//! обычный `cargo test` на чужой машине не краснеет. Но пропуск печатался и
//! выходил зелёным, и ворота без входов проходили «PASS», ничего не
//! проверив (RV-A, находка 17). `cargo xtask check`/`gates` ставят
//! [`STRICT_ENV`]`=1`, и тогда пропуск — паника с именем входа.
//!
//! Пропуск по содержимому входа (вход есть, а нужного в нём нет) — тоже
//! сюда (RV-F1): тест, который ничего не проверил, не должен быть зелёным.
//! Лучше выбрать вход, где нужное есть наверняка; когда это зависит от
//! хоста (таблица точек возобновления в `user32`), — [`missing`], если не
//! проверено ничего.
//!
//! Входы с машины владельца (папки дампов, корпус сигнатур) публичный код
//! не называет путём — только ключом `VECTRE_*`: [`local_input`] берёт его
//! из переменной окружения, иначе из Git-игнорируемого файла
//! [`LOCAL_FILE`] в корне репозитория (строки `KEY = value`, `#` —
//! комментарий).

use std::fmt::Display;
use std::path::{Path, PathBuf};

/// Переменная окружения строгого режима; `1` — пропуск запрещён.
pub const STRICT_ENV: &str = "VECTRE_GATES_STRICT";

/// Файл локальных входов тестов относительно корня репозитория.
pub const LOCAL_FILE: &str = "local-notes/test-inputs.txt";

/// Значение ключа `key`: переменная окружения `key` (даже пустая), иначе
/// строка `key = …` файла [`LOCAL_FILE`]; нет ни того, ни другого — `None`.
/// Значение — как у переменной: путь или список через `;`.
///
/// # Panics
/// Переменная не в Unicode; файл есть, но не читается или в нём
/// испорченная строка (паника называет файл и номер строки).
#[must_use]
pub fn local_input(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) => return Some(v),
        Err(std::env::VarError::NotUnicode(v)) => panic!("{key}: not Unicode: {v:?}"),
        Err(std::env::VarError::NotPresent) => {}
    }
    let file = local_file();
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => panic!("{}: {e}", file.display()),
    };
    let pairs = parse_local(&text).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    pairs.into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// [`local_input`], а нет ключа — [`missing`] с именем ключа и файла.
#[track_caller]
#[must_use]
pub fn local_input_or_missing(key: &str, what: impl Display) -> Option<String> {
    let v = local_input(key);
    if v.is_none() {
        missing(format_args!("{what}: set {key} in the environment or in {LOCAL_FILE}"));
    }
    v
}

/// Путь к [`LOCAL_FILE`]: корень репозитория — два уровня над этим
/// крейтом.
fn local_file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(LOCAL_FILE)
}

/// Разбор [`LOCAL_FILE`]: `KEY = value`, пустые строки и строки с `#` в
/// начале пропускаются, значение обрезается. Строка без `=`, пустой или
/// не `[A-Za-z0-9_]` ключ и повтор ключа — ошибка с номером строки.
fn parse_local(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {n}: expected `KEY = value`, got {line:?}"));
        };
        let k = k.trim();
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!("line {n}: bad key {k:?}"));
        }
        if out.iter().any(|(o, _)| o == k) {
            return Err(format!("line {n}: key {k} repeats"));
        }
        out.push((k.to_owned(), v.trim().to_owned()));
    }
    Ok(out)
}

/// Строгий ли режим (`VECTRE_GATES_STRICT=1`).
pub fn strict() -> bool {
    std::env::var_os(STRICT_ENV).is_some_and(|v| v == "1")
}

/// Входа `what` нет: в строгом режиме — паника, иначе строка `skipping: …`
/// в stderr, и вызывающий тест возвращается сам.
#[track_caller]
pub fn missing(what: impl Display) {
    if strict() {
        panic!(
            "{STRICT_ENV}=1: a required test input is missing: {what} \
             (build the corpus with `cargo xtask corpus`, or set {STRICT_ENV}=0 to skip)"
        );
    }
    eprintln!("skipping: {what}");
}

/// Есть ли файл `path`; нет — [`missing`] и `false`.
#[track_caller]
pub fn present(path: impl AsRef<Path>) -> bool {
    let path = path.as_ref();
    if path.is_file() {
        return true;
    }
    missing(format_args!("{} is not present", path.display()));
    false
}

/// RGN-3: байты сырого региона x86 для тестов хостов (CLI, MCP, GUI): две
/// функции — в начале (`push ebp; mov ebp, esp; call +3; pop ebp; ret`) и
/// та, которую она зовёт, по смещению [`REGION_CALLEE`]; дальше `int3` до
/// 4 КиБ. Обнаружение от начала региона находит обе.
#[must_use]
pub fn region_code32() -> Vec<u8> {
    let mut v = vec![0x55, 0x8B, 0xEC, 0xE8, 0x03, 0x00, 0x00, 0x00, 0x5D, 0xC3, 0xCC];
    v.extend_from_slice(&[0x55, 0x8B, 0xEC, 0x5D, 0xC3]);
    v.resize(0x1000, 0xCC);
    v
}

/// Смещение второй функции [`region_code32`].
pub const REGION_CALLEE: u64 = 0xB;

#[cfg(test)]
mod tests {
    use super::parse_local;

    #[test]
    fn local_file_lines_parse_into_trimmed_pairs() {
        let text = "# header\n\n  VECTRE_A = X:\\in\\a.dll \nVECTRE_B=one;two\r\n# note = no\nVECTRE_C =\n";
        let got = parse_local(text).unwrap();
        let want = [("VECTRE_A", r"X:\in\a.dll"), ("VECTRE_B", "one;two"), ("VECTRE_C", "")];
        assert_eq!(got.len(), want.len());
        for ((k, v), (wk, wv)) in got.iter().zip(want) {
            assert_eq!((k.as_str(), v.as_str()), (wk, wv));
        }
    }

    #[test]
    fn a_value_keeps_inner_equals_and_hashes() {
        let got = parse_local("K = a=b#c\n").unwrap();
        assert_eq!(got, [("K".to_owned(), "a=b#c".to_owned())]);
    }

    #[test]
    fn a_malformed_line_is_an_error_naming_it() {
        for (text, line) in [
            ("# ok\nno equals sign\n", "line 2"),
            ("= value\n", "line 1"),
            ("A B = x\n", "line 1"),
            ("A = 1\n\nA = 2\n", "line 3"),
        ] {
            let e = parse_local(text).unwrap_err();
            assert!(e.starts_with(line), "{text:?}: {e}");
        }
    }
}
