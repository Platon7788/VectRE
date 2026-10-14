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

use std::fmt::Display;
use std::path::Path;

/// Переменная окружения строгого режима; `1` — пропуск запрещён.
pub const STRICT_ENV: &str = "VECTRE_GATES_STRICT";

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
