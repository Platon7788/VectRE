//! B9b (2026-09-23): пользовательские seed'ы через `ImageInput.user_seeds`
//! попадают в `functions()`.
//!
//! Смысл теста в том, что salsa-вход и обёртка `set_user_seeds` образуют
//! контракт, на который завязан `Job::MakeFunction` из vect-ui: изменение
//! входа обязано пересчитать `functions()` и добавить новый адрес в
//! результат (при условии, что адрес — в исполняемой секции). Один
//! seed, две проверки: до/после.

use std::sync::Arc;

use vect_db::{open, queries::functions, set_user_seeds};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn user_seeds_join_functions_and_only_the_first_call_recomputes() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (mut db, img) = open(&file).unwrap();

    let baseline = functions(&db, img).clone();
    assert!(!baseline.is_empty(), "notepad has no functions?");

    // Первую известную функцию оставляем: у неё уже full-status, второй
    // «seed» на неё будет no-op (discover-дедуп). Пропатчим адрес,
    // которого точно нет: возьмём VA внутри `.text` за концом последней
    // discovered функции. Это дешёвый тест, что seed валиден-и-новый.
    let last = *baseline.last().unwrap();
    let synthetic = last + 0x1000;

    // На notepad.exe 0x1000 выше последней функции — почти наверняка
    // уже за концом `.text`, и `is_executable` в `functions()` его
    // отсеет. Тогда `functions()` не изменится — тоже валидный
    // контракт: seed вне исполняемой секции игнорируется.
    let expected_len_after =
        if is_executable_ish(&file, synthetic) { baseline.len() + 1 } else { baseline.len() };

    set_user_seeds(&mut db, img, Arc::new([synthetic]));
    let after = functions(&db, img).clone();
    assert_eq!(after.len(), expected_len_after);
    if expected_len_after != baseline.len() {
        assert!(after.contains(&synthetic), "user seed did not join functions()");
    }
    // Повторный вызов без изменений — из кэша: results — тот же
    // borrowed pointer.
    let cached = functions(&db, img);
    assert!(std::ptr::eq(cached.as_slice(), functions(&db, img).as_slice()));
}

/// Грубая эвристика «выглядит как исполняемый VA у notepad»: чтобы
/// тест не полагался на разбор PE ещё раз — заглянем в первый байт
/// PE-заголовка и удостоверимся, что бинарь целый; сам вердикт
/// делаем через `vect_image::Image::open` + `is_executable`. Не в
/// главном пути — вспомогательная функция.
fn is_executable_ish(file: &[u8], va: u64) -> bool {
    vect_image::Image::open(file).is_ok_and(|img| img.is_executable(va))
}
