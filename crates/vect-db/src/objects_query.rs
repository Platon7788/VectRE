//! Перепись живых объектов C++ дампа (rdex K2) одним видом для MCP
//! (`objects`), CLI (`vectre objects`) и GUI (окно «Кучи», кнопка
//! переписи): объекты по классам — модуль, имя класса по типам модуля
//! ([`crate::types_near`]), vftable, сколько объектов в каком состоянии и на
//! какой ступени доказательства; отказы переписи по коду; почему типы дампа
//! не доказаны полными.
//!
//! Перепись дорогая (на дампе в 1,6 ГБ — десятки секунд release) и не
//! кэшируется: [`object_census`] — не запрос salsa, а чтение под пробой
//! отмены базы (`crate::cancel`), его зовут явно.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use rdex::facts::Census;
use vect_image::{GuestText, HeapWalk};

use crate::{Db, ImageInput};

/// Сколько классов показывает текст (в данных — все).
pub const CLASSES_SHOWN: usize = 64;

/// Ответ переписи образа.
#[derive(Debug, Clone)]
pub enum ObjectCensus {
    /// PE: объектов процесса у файла нет.
    NotADump,
    /// Снимок, у которого кучи не обойти (папка дампа): почему.
    Unavailable(&'static str),
    /// Перепись и её сводка.
    Done(Arc<Census>, CensusSummary),
}

/// Сводка переписи.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusSummary {
    /// `ok` или `refused:cap` (скан остановлен потолком слов).
    pub status: &'static str,
    /// Слов, похожих на vptr.
    pub candidates: u64,
    /// Из них — без доказательства объекта.
    pub unverified: u64,
    pub objects: u64,
    /// Классы по убыванию числа объектов, при равенстве — по vftable.
    pub classes: Vec<CensusClass>,
    /// Отказы: код, сколько раз, первая фраза.
    pub refusals: Vec<(String, u64, String)>,
    /// Почему типы не доказаны полными (`modules_cut`, …); пусто — доказаны.
    pub types_open: Vec<&'static str>,
    /// Объектов, чьё время жизни перепись оставила неизвестным.
    pub undecided: u64,
}

/// Класс и его объекты.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusClass {
    pub vftable: u64,
    /// Модуль vftable без пути; `None` — вне модулей.
    pub module: Option<GuestText>,
    /// Имя класса по RTTI модуля (печатный ASCII, 240 знаков); `None` —
    /// типы модуля не назвали его.
    pub class: Option<GuestText>,
    pub objects: u64,
    /// По состоянию: `live`, `stale`, `embedded`, `array_element`.
    pub by_state: BTreeMap<&'static str, u64>,
    /// По ступени: `proven`, `observed`, `candidate`.
    pub by_tier: BTreeMap<&'static str, u64>,
    /// Объектов, чей класс — не точный, а «не меньше» (`at_least`).
    pub at_least: u64,
}

/// Перепись объектов дампа `img`: обход куч (общий запрос
/// [`crate::dump_heaps`]), затем перепись rdex над ним. Отмена — отмена
/// запроса (`crate::cancel`): зовущий ловит её `catch_cancelled`.
pub fn object_census(db: &dyn Db, img: ImageInput) -> ObjectCensus {
    let _prof = prof_core::profile_scope!("db::object_census");
    let heaps = match crate::dump_heaps(db, img) {
        HeapWalk::NotADump => return ObjectCensus::NotADump,
        HeapWalk::Unavailable(why) => return ObjectCensus::Unavailable(why),
        HeapWalk::Walked(heaps) => Arc::clone(heaps),
    };
    let image = img.parsed(db);
    match crate::cancel::rdex(db, |cancel| image.dump_census(&heaps, cancel)) {
        None => ObjectCensus::NotADump,
        Some(census) => {
            let summary = summarize(db, img, &census);
            ObjectCensus::Done(Arc::new(census), summary)
        }
    }
}

/// Сводка `census` с именами классов по типам модулей `img`.
pub fn summarize(db: &dyn Db, img: ImageInput, census: &Census) -> CensusSummary {
    let image = img.parsed(db);
    let mut by_vftable: BTreeMap<u64, CensusClass> = BTreeMap::new();
    for o in &census.objects {
        let row = by_vftable.entry(o.class_vftable).or_insert_with(|| {
            let module = image.module_at(o.class_vftable).map(|m| {
                let name = m.name.rsplit(['\\', '/']).next().unwrap_or(&m.name);
                GuestText::new(name)
            });
            let class = crate::types_near(db, img, o.class_vftable).and_then(|types| {
                let v = types.vtable_at(o.class_vftable)?;
                v.class.map(|id| GuestText::line(&types.class(id).name))
            });
            CensusClass {
                vftable: o.class_vftable,
                module,
                class,
                objects: 0,
                by_state: BTreeMap::new(),
                by_tier: BTreeMap::new(),
                at_least: 0,
            }
        });
        row.objects += 1;
        *row.by_state.entry(o.state.name()).or_default() += 1;
        *row.by_tier.entry(o.tier.name()).or_default() += 1;
        if o.exactness.name() == "at_least" {
            row.at_least += 1;
        }
    }
    let mut classes: Vec<CensusClass> = by_vftable.into_values().collect();
    classes.sort_by(|a, b| b.objects.cmp(&a.objects).then(a.vftable.cmp(&b.vftable)));
    let mut refusals: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for r in &census.refusals {
        let e = refusals.entry(r.code.to_owned()).or_insert_with(|| (0, r.message.clone()));
        e.0 += 1;
    }
    CensusSummary {
        status: census.status.name(),
        candidates: census.candidates,
        unverified: census.unverified,
        objects: census.objects.len() as u64,
        classes,
        refusals: refusals.into_iter().map(|(code, (n, first))| (code, n, first)).collect(),
        types_open: census.types_open.iter().map(|t| t.name()).collect(),
        undecided: census.undecided.len() as u64,
    }
}

/// Текст сводки, как его печатают `vectre objects` и MCP `objects`.
pub fn census_text(s: &CensusSummary) -> String {
    let mut t = String::new();
    let _ = writeln!(
        t,
        "object census: {} objects in {} classes; {} vptr-like words, {} unproven; status {}",
        s.objects,
        s.classes.len(),
        s.candidates,
        s.unverified,
        s.status
    );
    if s.types_open.is_empty() {
        t.push_str("types: proven complete\n");
    } else {
        let _ = writeln!(t, "types: not proven complete ({})", s.types_open.join(", "));
    }
    if s.undecided > 0 {
        let _ = writeln!(t, "lifecycle unknown: {} objects", s.undecided);
    }
    for c in s.classes.iter().take(CLASSES_SHOWN) {
        let module = c.module.as_ref().map_or_else(|| "?".to_owned(), GuestText::display);
        let class = c.class.as_ref().map_or_else(|| "(unnamed)".to_owned(), GuestText::display);
        let _ = write!(t, "  {:>7}  {module}!{class}  vftable {:#x}  ", c.objects, c.vftable);
        let counts = |m: &BTreeMap<&str, u64>| {
            m.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")
        };
        let _ = write!(t, "[{}] [{}]", counts(&c.by_state), counts(&c.by_tier));
        if c.at_least > 0 {
            let _ = write!(t, " at_least {}", c.at_least);
        }
        t.push('\n');
    }
    if s.classes.len() > CLASSES_SHOWN {
        let _ = writeln!(t, "  … {} more classes", s.classes.len() - CLASSES_SHOWN);
    }
    for (code, n, first) in &s.refusals {
        let _ = writeln!(t, "refused {code} x{n}: {}", GuestText::line(first).display());
    }
    t
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use vect_image::GuestText;

    use super::{CLASSES_SHOWN, CensusClass, CensusSummary, census_text};

    fn class(vftable: u64, objects: u64) -> CensusClass {
        CensusClass {
            vftable,
            module: Some(GuestText::new("app.dll")),
            class: Some(GuestText::line(
                "class std::basic_ostream<char,struct std::char_traits<char> >",
            )),
            objects,
            by_state: BTreeMap::from([("live", objects)]),
            by_tier: BTreeMap::from([("proven", objects)]),
            at_least: 0,
        }
    }

    #[test]
    fn the_text_names_classes_readably_cuts_the_list_and_lists_refusals() {
        let s = CensusSummary {
            status: "ok",
            candidates: 90,
            unverified: 10,
            objects: 80,
            classes: (0..CLASSES_SHOWN as u64 + 2).map(|i| class(0x1000 + i * 8, 1)).collect(),
            refusals: vec![("PE0190".into(), 3, "types \u{1b}[2J not recovered".into())],
            types_open: vec!["code_unread"],
            undecided: 5,
        };
        let t = census_text(&s);
        assert!(t.starts_with("object census: 80 objects in 66 classes; 90 vptr-like words, 10 unproven; status ok\n"), "{t}");
        assert!(t.contains("types: not proven complete (code_unread)"), "{t}");
        assert!(t.contains("app.dll!class std::basic_ostream<char,struct std::char_traits<char> >  vftable 0x1000  [live 1] [proven 1]"), "{t}");
        assert!(t.contains("  … 2 more classes\n"), "{t}");
        assert!(t.contains("refused PE0190 x3: types ?[2J not recovered~"), "{t}");
        assert!(!t.contains('\u{1b}'));
    }
}
