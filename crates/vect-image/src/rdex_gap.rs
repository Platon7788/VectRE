//! Единственное место, где VectRE называет rdex **мимо** фасада
//! `rdex::facts` — и только то, чего в фасаде ещё нет и о чём подана
//! просьба в `docs/handoff/2026-09-23-remu64-requests.md`. Ограда
//! `tests/rdex_facade_only.rs` пропускает путь мимо фасада только в этом
//! файле и только в строке, где назван номер просьбы (`R18` …); как только
//! rdex реэкспортирует нужное, вызов переходит на `rdex::facts`, а строка
//! отсюда уходит.

/// Демангл MSVC / Itanium / Rust имени (`.?AVFoo@@` → `class Foo`) —
/// `rdex::demangle::any` с его потолками длины и стека. `None` — не имя
/// или демангер отказал. Просьба R18: `demangle::any` в фасаде.
pub fn demangle(name: &str) -> Option<String> {
    rdex::demangle::any(name).ok().map(|d| d.name) // R18: not in rdex::facts yet
}
