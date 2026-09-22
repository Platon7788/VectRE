//! Семена функций из таблиц загрузчика: TLS-callbacks, `GuardCFFunctionTable`
//! (address-taken code), `GuardEHContinuationTable`, `GuardLongJumpTargetTable`,
//! `SEHandlerTable` (SafeSEH, только PE32), scope- и C++-EH funclet-ы.
//!
//! Читает rdex (`pe_seeds::entry_points_with_diagnostics`) — он же держит
//! у себя host-oracle корпус (`tests/pe_seeds_host_oracle.rs`), поэтому
//! копии парсера здесь нет: только отображение `EntryKind` → [`SeedKind`]
//! и фильтр «не сеем то, что уже сеется отдельно» (EntryPoint/DllMain и
//! экспорты — их берёт `image.entry_point()`/`image.exports()`; IAT-slot
//! `GuardAddressTakenIatEntry` — данные, не код). Соответствует C3
//! ida-parity плана: заполняет пробел «616 из 14 700 функций vectre.exe,
//! видимых только через `GuardCFFunctionTable`».

use rdex::diagnostics::Severity;
use rdex::pe_exception::read_pe_exception_directory;
use rdex::pe_image::PeImage;
use rdex::pe_seeds::{EntryKind, entry_points_with_diagnostics};
use rdex::pointer_tables::{TableShape, pointer_tables_with_diagnostics};

use crate::directories::Read;

/// Откуда семя пришло. Отражает подмножество `rdex::pe_seeds::EntryKind` —
/// только «код», без служебных (EntryPoint/DllMain — уже семя `entry_point()`;
/// экспорт — уже семя `exports()`; IAT-slot — данные, не код). `Other`
/// собирает CxxFunclet и любые будущие варианты, чтобы `#[non_exhaustive]`
/// rdex не ломал нам сборку.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedKind {
    TlsCallback,
    GuardCf,
    GuardEhContinuation,
    GuardLongJumpTarget,
    SeHandler,
    ScopeFilter,
    ScopeHandler,
    /// Slot из таблицы указателей, найденной `rdex::pointer_tables`:
    /// vtable (MSVC / Itanium / Rust / COM), jump-table `switch`,
    /// FnSlice (`&[fn]`, C init array, TLS callback array). rdex
    /// признаёт shape и удерживает ceilinги на все таблицы; на нашей
    /// стороне это ещё один источник «взятых-по-адресу» функций,
    /// закрывающий типичные vtable-кластеры, где `data_pointer_seeds`
    /// не срабатывает из-за нетипичного пролога у метода.
    PointerTable,
    Other,
}

/// Одно семя: адрес по базе образа и его источник.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedEntry {
    pub addr: u64,
    pub kind: SeedKind,
}

/// Семена образа + причины отказа rdex-читателей директорий. По
/// возрастанию адреса, без дублей по `addr` (rdex уже так и отдаёт).
pub(crate) fn seeds_of_pe(pe: &PeImage) -> Read<SeedEntry> {
    let (seeds, diagnostics) = match entry_points_with_diagnostics(pe) {
        Ok(pair) => pair,
        Err(e) => return Read { items: Vec::new(), refused: Some(format!("seeds: {e:#}")) },
    };
    let mut items: Vec<SeedEntry> = seeds
        .into_iter()
        .filter_map(|s| {
            let kind = match s.kind {
                EntryKind::TlsCallback => SeedKind::TlsCallback,
                EntryKind::GuardCfFunction { .. } => SeedKind::GuardCf,
                EntryKind::GuardEhContinuation => SeedKind::GuardEhContinuation,
                EntryKind::GuardLongJumpTarget => SeedKind::GuardLongJumpTarget,
                EntryKind::SeHandler => SeedKind::SeHandler,
                EntryKind::ScopeFilter => SeedKind::ScopeFilter,
                EntryKind::ScopeHandler => SeedKind::ScopeHandler,
                // EntryPoint/DllMain/Export уже сеются через
                // `image.entry_point()` и `image.exports()`; IAT-slot —
                // данные, не код (`EntryKind::is_code()` == false).
                EntryKind::EntryPoint
                | EntryKind::DllMain
                | EntryKind::Export { .. }
                | EntryKind::GuardAddressTakenIatEntry => return None,
                // `CxxFunclet` и любые будущие варианты `#[non_exhaustive]`
                // enum'а: если это код (`is_code()`), пусть сеется в
                // общей корзине; discover_functions отфильтрует по
                // `sane_function`.
                _ if s.kind.is_code() => SeedKind::Other,
                _ => return None,
            };
            Some(SeedEntry { addr: s.va, kind })
        })
        .collect();
    // rdex сортирует по (va, kind) и дедуп по (va, kind); нам достаточно
    // дедупа по адресу (одному коду — одно семя).
    items.sort_unstable_by_key(|s| s.addr);
    items.dedup_by_key(|s| s.addr);
    // Диагностику rdex склеиваем в одну строку — как делают
    // `exports_of_pe`/`bounds_of_pe`: одна причина отказа = одна запись.
    let refused = if diagnostics.entries.is_empty() {
        None
    } else {
        Some(diagnostics.entries.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("; "))
    };
    Read { items, refused }
}

/// Семена из таблиц указателей (`rdex::pointer_tables`): каждый slot
/// vtable-подобной таблицы (MsvcVTable / ItaniumVTable / RustVTable /
/// ComVTable) или `FnSlice` идёт как `SeedKind::PointerTable` — там slot
/// это метод/callback, всегда начало функции. `JumpTable` (slots — цели
/// внутри своей функции), `Vtt` (данные) и `Unknown` (rdex сама
/// сомневается) сюда не попадают: seed внутрь чужой функции роняет
/// corpus_gate с «invented function» (проверено на lua-x64-O2, 300+
/// таких кандидатов из jump-таблиц). Причина refuse от rdex — одной
/// строкой в `refused`, тем же способом, что у [`seeds_of_pe`] и
/// `bounds_of_pe`. Не x86/x64 — пусто без ошибки (rdex сам вернёт
/// `PointerTablesError::UnsupportedMachine`, а нам того же значения
/// ноль лишних сит).
///
/// Дедуп по адресу делает вызывающий (`open_pe` сливает и сортирует все
/// семена в один вектор).
pub(crate) fn pointer_table_seeds_of_pe(pe: &PeImage) -> Read<SeedEntry> {
    // `pointer_tables` требует список функций (`.pdata`) для sanity: любой
    // slot, попадающий в известную функцию, идёт в seeds как есть; slot
    // между функциями — тоже (это ровно те vtable-методы, что нам нужны).
    let functions = match read_pe_exception_directory(pe) {
        Ok(v) if !v.is_empty() => v,
        // Без `.pdata` (x86, битая директория, или маленький фикстур-PE
        // без exception directory вовсе) — `pointer_tables` без
        // функций-опоры даёт слишком широкие результаты и роняет
        // PE0065 в diagnostics. Тихо пусто.
        _ => return Read { items: Vec::new(), refused: None },
    };
    let (tables, diagnostics) = match pointer_tables_with_diagnostics(pe, None, &functions) {
        Ok(pair) => pair,
        Err(e) => {
            return Read { items: Vec::new(), refused: Some(format!("pointer_tables: {e:?}")) };
        }
    };
    let mut items: Vec<SeedEntry> = Vec::new();
    for t in &tables {
        // Только shape-ы, где каждый slot гарантированно — начало
        // функции (а не jump-target внутри чужой функции и не data).
        //
        // - MsvcVTable / ItaniumVTable / ComVTable / RustVTable — все
        //   слоты это методы, каждый — начало функции.
        // - FnSlice — по определению массив `fn`.
        // - JumpTable — slots это jump-targets, обычно внутрь тела
        //   функции-владельца, не начала функций. CFG recovery в
        //   discovery подхватывает их сам как блоки текущей функции;
        //   если бы мы seed'или их как самостоятельные функции,
        //   corpus_gate падает с сотнями «invented function» (замерено
        //   на lua-x64-O2).
        // - Unknown / Vtt — rdex сама сомневается / это данные.
        let take = matches!(
            t.shape,
            TableShape::MsvcVTable { .. }
                | TableShape::ItaniumVTable { .. }
                | TableShape::ComVTable { .. }
                | TableShape::RustVTable { .. }
                | TableShape::FnSlice { .. }
        );
        if !take {
            continue;
        }
        for &slot in &t.slots {
            if slot != 0 {
                items.push(SeedEntry { addr: slot, kind: SeedKind::PointerTable });
            }
        }
    }
    items.sort_unstable_by_key(|s| s.addr);
    items.dedup_by_key(|s| s.addr);
    // Only `Refused` / `Degraded` diagnostics are user-facing failures;
    // `Note` entries (e.g. `PE0064` — the pointer_tables scan summary,
    // always emitted) are internal telemetry and would otherwise flood
    // Image::diagnostics on every open. We report only the loud ones.
    let loud: Vec<String> = diagnostics
        .entries
        .iter()
        .filter(|e| !matches!(e.severity, Severity::Note))
        .map(|e| e.to_string())
        .collect();
    let refused = if loud.is_empty() { None } else { Some(loud.join("; ")) };
    Read { items, refused }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Дамп/минидамп сюда не приходит — этот модуль вызывается только из
    /// `open_pe`. Юнит-тест: тип семени — компактный (`Copy`, 16 байт).
    #[test]
    fn seed_entry_is_copy_and_small() {
        fn is_copy<T: Copy>() {}
        is_copy::<SeedEntry>();
        assert!(std::mem::size_of::<SeedEntry>() <= 16);
    }

    /// Регрессия для интеграции с rdex T6b (`pointer_tables`): на
    /// корпусном `fptr-x64-Od.exe` — единственный образец корпуса, чьи
    /// исходники специально содержат таблицы `fn` — pointer_tables_seeds_of_pe
    /// не отказывает и находит хотя бы одну функцию среди slot'ов
    /// vtable / FnSlice. Все возвращённые адреса лежат в исполняемой
    /// секции образа: если хотя бы один promoted в data — регрессия
    /// shape-фильтра из commit'а с JumpTable exclusion.
    ///
    /// `fptr-x64-Od.exe` не собран — пропускаем без падения (условие
    /// то же, что у остальных corpus-тестов crate'а).
    #[test]
    fn pointer_table_seeds_are_all_executable_on_fptr_x64_od() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/build/fptr-x64-Od.exe");
        if !corpus.is_file() {
            eprintln!("skipping: {} is not built", corpus.display());
            return;
        }
        let bytes = std::fs::read(&corpus).expect("read fptr-x64-Od.exe");
        let pe = PeImage::load(&bytes).expect("parse PE");
        let read = pointer_table_seeds_of_pe(&pe);
        assert!(
            read.refused.is_none(),
            "pointer_table_seeds refused on fptr-x64-Od: {:?}",
            read.refused
        );
        assert!(
            !read.items.is_empty(),
            "fptr-x64-Od has no pointer-table slots — did rdex integration regress?"
        );
        // Каждый slot должен попадать в **исполняемую** секцию: наши
        // shape-фильтры сознательно отсеивают JumpTable/Vtt/Unknown,
        // чтобы data-slot не попал в seeds. Проверяем через PeImage.
        use crate::pe::Image;
        let image = Image::open(&bytes).expect("open");
        for s in &read.items {
            assert_eq!(s.kind, SeedKind::PointerTable, "wrong kind on {:#x}", s.addr);
            assert!(
                image.is_executable(s.addr),
                "slot {:#x} lands in data — vtable/FnSlice shape filter regressed",
                s.addr
            );
        }
    }
}
