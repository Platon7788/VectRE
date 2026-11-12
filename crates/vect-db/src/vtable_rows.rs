//! Строки vtable модуля — одна форма для окна «Vftable» GUI и инструмента
//! MCP `vtables`: таблицы RTTI трёх ABI и таблицы без RTTI (P2) из
//! [`TypeInfo`] rdex, по адресу, со слотами.
//!
//! Что за таблица, её классы, слоты и ярус — rdex; здесь только плоская
//! форма для показа и слово варианта rdex ([`rdex_word`]).

use rdex::facts::TypeInfo;

/// Откуда таблица.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VtableSource {
    /// Заголовок RTTI (MSVC COL, Itanium `typeinfo*`, Rust).
    Rtti,
    /// Без RTTI (P2): имя `??_7` или запись `mov [this + k], vtable`.
    Rttiless,
}

impl VtableSource {
    /// Слово формы MCP: `rtti` / `rttiless`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Rtti => "rtti",
            Self::Rttiless => "rttiless",
        }
    }
}

/// Слот таблицы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtableSlot {
    /// Слово в слоте — цель.
    pub target: u64,
    /// Что за слово: `function_entry`, `mid_function`, `code`, `thunk`, …
    pub kind: String,
    /// Символ слота из PDB, если есть.
    pub symbol: Option<String>,
}

/// Таблица модуля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtableRow {
    /// Адрес первого слота — то, что лежит в vptr.
    pub addr: u64,
    pub source: VtableSource,
    /// Ярус rdex: `proven` у RTTI, у P2 — свой.
    pub tier: String,
    /// Классы (имена); больше одного — таблица, общая для классов (ICF).
    pub classes: Vec<String>,
    /// Символы `??_7…` / `_ZTV…`.
    pub symbols: Vec<String>,
    /// Демангл символа (`const Foo::`vftable'{for `Base'}`), если есть.
    pub demangled: Option<String>,
    pub slots: Vec<VtableSlot>,
    /// Почему кончились слоты (вариант `VTableEnd` в snake_case); `not_read`
    /// — следующее слово на странице, которой нет в памяти дампа.
    pub ended_by: String,
    pub section: String,
}

/// Слово варианта rdex из его `Debug`: `SlotRunCut { .. }` → `slot_run_cut`.
#[must_use]
pub fn rdex_word(debug: &str) -> String {
    let head = debug.split(['{', '(', ' ']).next().unwrap_or(debug);
    let mut out = String::with_capacity(head.len() + 4);
    for (i, c) in head.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn slots(slots: &[rdex::facts::Slot]) -> Vec<VtableSlot> {
    slots
        .iter()
        .map(|s| VtableSlot {
            target: s.va,
            kind: rdex_word(&format!("{:?}", s.kind)),
            symbol: s.symbol.clone(),
        })
        .collect()
}

/// Все таблицы модуля по адресу: RTTI, затем P2 (при равном адресе).
#[must_use]
pub fn vtable_rows(types: &TypeInfo) -> Vec<VtableRow> {
    let mut all: Vec<VtableRow> = types
        .vtables
        .iter()
        .map(|v| VtableRow {
            addr: v.va,
            source: VtableSource::Rtti,
            tier: "proven".to_owned(),
            classes: v
                .class
                .and_then(|c| types.try_class(c))
                .map(|c| vec![c.name.clone()])
                .unwrap_or_default(),
            symbols: v.symbol.clone().into_iter().collect(),
            demangled: v.demangled.clone(),
            slots: slots(&v.slots),
            ended_by: rdex_word(&format!("{:?}", v.ended_by)),
            section: v.section.clone(),
        })
        .collect();
    all.extend(types.rttiless.iter().map(|v| VtableRow {
        addr: v.va,
        source: VtableSource::Rttiless,
        tier: v.tier.name().to_owned(),
        classes: v.classes.clone(),
        symbols: v.symbols.clone(),
        demangled: None,
        slots: slots(&v.slots),
        ended_by: rdex_word(&format!("{:?}", v.ended_by)),
        section: v.section.clone(),
    }));
    all.sort_by_key(|v| (v.addr, v.source));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_rdex_variant_reads_as_a_snake_word() {
        assert_eq!(rdex_word("SlotRunCut { at: 5 }"), "slot_run_cut");
        assert_eq!(rdex_word("NotRead"), "not_read");
        assert_eq!(rdex_word("Msvc"), "msvc");
        assert_eq!(rdex_word("FunctionEntry"), "function_entry");
    }

    /// Настоящая DLL с RTTI (`msvcp140.dll` системы): таблицы по адресу, у
    /// RTTI-таблиц — класс и слоты, каждый слот — слово в модуле.
    #[test]
    fn a_real_dll_lists_its_vftables_by_address_with_classes_and_slots() {
        const DLL: &str = r"C:\Windows\System32\msvcp140.dll";
        if !std::path::Path::new(DLL).exists() {
            vect_image::test_input::missing(format_args!("{DLL}: not present on this host"));
            return;
        }
        let (db, img) = crate::open_path(std::path::Path::new(DLL)).unwrap();
        let base = img.parsed(&db).base();
        let m = crate::ModuleBase::new(&db, base);
        let types = crate::module_types(&db, img, m).as_ref().expect("rdex recovers the types");
        let rows = vtable_rows(types);
        assert!(rows.len() > 20, "msvcp140 has RTTI vftables: {}", rows.len());
        assert!(rows.windows(2).all(|w| (w[0].addr, w[0].source) <= (w[1].addr, w[1].source)));
        let rtti = rows.iter().filter(|r| r.source == VtableSource::Rtti).collect::<Vec<_>>();
        assert!(!rtti.is_empty());
        assert!(rtti.iter().all(|r| r.classes.len() == 1 && r.tier == "proven"), "one class each");
        assert!(rtti.iter().any(|r| !r.slots.is_empty() && r.slots.iter().all(|s| s.target != 0)));
        assert_eq!(rows.len(), types.vtables.len() + types.rttiless.len());
    }
}
