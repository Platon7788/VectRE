//! Имена в режиме показа для заданий слота (LST-1): карта имён App (сырые
//! имена) → показанные (листинг, перекрёстки) или для C (без параметров),
//! с метками IAT-слотов или без. Раз на карту App и режим — кэш слота.
//! Каждый вид называет и адреса соседних модулей дампа (экспорт и
//! переходник на него) — картой `vect_db::neighbour_names`, той же, что у
//! `FoldedNames` CLI и MCP; свои имена образа — первыми.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use vect_db::NameDisplay;

use super::Opened;
use super::snapshot::import_labels;

type Names = BTreeMap<u64, String>;

/// Какая карта нужна заданию.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    /// Имена функций в режиме показа (чанки листинга, перекрёстки).
    Shown,
    /// [`Self::Shown`] и метки IAT-слотов `Dll!Name` (листинг и граф снимка).
    Merged,
    /// Для текста C: имя без параметров (`Foo::bar`) и метки IAT-слотов.
    MergedC,
}

/// Сколько карт держит слот: три вида на одну карту App и ещё столько же на
/// прежнюю, пока её задания не отработали.
const VIEWS_CAP: usize = 6;

/// Кэш слота (см. `Opened::name_views`). Исходный `Arc` держится в записи:
/// пока он жив, его адрес не переиспользуется, и сравнение по указателю
/// честно отвечает «та же карта».
#[derive(Default)]
pub(super) struct NameViewCache {
    views: Vec<(Arc<Names>, View, NameDisplay, Arc<Names>)>,
    imports: Vec<(NameDisplay, Arc<Names>)>,
}

pub(super) type NameViews = Arc<Mutex<NameViewCache>>;

/// Карта `view` для имён App `names` в режиме `mode`.
pub(super) fn name_view(
    slot: &Opened,
    names: &Arc<Names>,
    view: View,
    mode: NameDisplay,
) -> Arc<Names> {
    let neighbours = vect_db::neighbour_names(&slot.db, slot.img);
    if view == View::Shown && mode == NameDisplay::Mangled && neighbours.is_empty() {
        return Arc::clone(names);
    }
    let cache = || slot.name_views.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, _, _, hit)) = cache()
        .views
        .iter()
        .find(|(src, v, m, _)| Arc::ptr_eq(src, names) && *v == view && *m == mode)
    {
        return Arc::clone(hit);
    }
    let name = |raw: &str| match view {
        View::MergedC => vect_db::c_name(raw, mode).into_owned(),
        View::Shown | View::Merged => vect_db::shown_name(raw, mode).into_owned(),
    };
    let mut out: Names = names.iter().map(|(&a, raw)| (a, name(raw))).collect();
    for (&a, raw) in neighbours {
        out.entry(a).or_insert_with(|| name(raw));
    }
    if view != View::Shown {
        let c = view == View::MergedC;
        for (iat, token) in import_labels(slot) {
            out.entry(*iat).or_insert_with(|| import_token(token, mode, c));
        }
    }
    let out = Arc::new(out);
    let mut guard = cache();
    if guard.views.len() >= VIEWS_CAP {
        guard.views.remove(0);
    }
    guard.views.push((Arc::clone(names), view, mode, Arc::clone(&out)));
    out
}

/// Метки IAT-слотов в режиме `mode`: `Dll!` и имя импорта в показе.
pub(super) fn imports_shown(slot: &Opened, mode: NameDisplay) -> Arc<Names> {
    let mut guard = slot.name_views.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, hit)) = guard.imports.iter().find(|(m, _)| *m == mode) {
        return Arc::clone(hit);
    }
    let out: Arc<Names> = Arc::new(
        import_labels(slot).iter().map(|(&a, t)| (a, import_token(t, mode, false))).collect(),
    );
    guard.imports.push((mode, Arc::clone(&out)));
    out
}

/// `Dll!name` с именем в показе (`c` — без параметров, для C). Имя модуля
/// `!` не содержит — делим по первому.
fn import_token(token: &str, mode: NameDisplay, c: bool) -> String {
    let Some((dll, name)) = token.split_once('!') else {
        return token.to_owned();
    };
    let name = if c { vect_db::c_name(name, mode) } else { vect_db::shown_name(name, mode) };
    format!("{dll}!{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_tokens_follow_the_mode() {
        let t = "Core.dll!??0FString@@QAE@PBG@Z";
        assert_eq!(
            import_token(t, NameDisplay::Short, false),
            "Core.dll!FString::FString(ushort const *)"
        );
        assert_eq!(import_token(t, NameDisplay::Short, true), "Core.dll!FString::FString");
        assert_eq!(import_token(t, NameDisplay::Mangled, false), t);
        assert_eq!(
            import_token("KERNEL32.dll!GetProcAddress", NameDisplay::Full, false),
            "KERNEL32.dll!GetProcAddress"
        );
        assert_eq!(import_token("odd", NameDisplay::Short, false), "odd");
    }
}
