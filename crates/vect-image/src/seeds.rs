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

use rdex::pe_image::PeImage;
use rdex::pe_seeds::{EntryKind, entry_points_with_diagnostics};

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
}
