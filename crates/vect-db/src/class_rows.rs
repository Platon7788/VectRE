//! Классы модуля — одна форма для окна «Классы» GUI и инструментов MCP
//! `classes` / `class`: классы RTTI трёх ABI и классы таблиц без RTTI (P2)
//! из [`TypeInfo`] rdex, одноимённые слиты.
//!
//! Что за класс, его базы, наследники, таблицы и ярус — rdex; здесь только
//! плоская форма для показа, ключ класса ([`crate::class_key_hex`]) и
//! индексы строк вместо идентификаторов rdex (базы и наследники ссылаются
//! на строки этого же списка).

use std::collections::BTreeMap;

use rdex::facts::TypeInfo;

use crate::rdex_word;

/// Откуда класс.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ClassSource {
    /// Дескриптор типа RTTI (MSVC, Itanium, Rust).
    Rtti,
    /// Только таблица без RTTI (P2): имя `??_7` или запись vptr в объект.
    Rttiless,
    /// Класс RTTI, у которого есть и таблица без RTTI.
    Both,
}

impl ClassSource {
    /// Слово формы MCP: `rtti`, `rttiless`, `rtti+rttiless`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Rtti => "rtti",
            Self::Rttiless => "rttiless",
            Self::Both => "rtti+rttiless",
        }
    }
}

/// Класс модуля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassRow {
    /// Ключ класса — hex `PersistableClassKey::key_bytes()`; `None` — ключа
    /// нет (причина в [`Self::key_refusal`]).
    pub key: Option<String>,
    pub key_refusal: Option<String>,
    /// Имя (демангл rdex).
    pub name: String,
    /// Декорированное имя RTTI (`.?AVFoo@@`), если класс из RTTI.
    pub raw_name: Option<String>,
    /// Ярус rdex: `proven` у RTTI, у P2 — ярус его таблицы.
    pub tier: String,
    pub source: ClassSource,
    /// `msvc`, `itanium`, `rust` — у класса RTTI.
    pub abi: Option<String>,
    /// Адреса таблиц класса (первый слот).
    pub vtables: Vec<u64>,
    /// Прямые базы — индексы строк этого списка.
    pub bases: Vec<usize>,
    /// Прямые наследники — индексы строк этого списка.
    pub derived: Vec<usize>,
}

impl ClassRow {
    /// Ключ, а где его нет — имя: так база и наследник называются в MCP.
    #[must_use]
    pub fn key_or_name(&self) -> &str {
        self.key.as_deref().unwrap_or(&self.name)
    }
}

/// Классы модуля: сначала RTTI в порядке rdex (индекс строки = индекс
/// класса rdex), затем классы, известные только по таблицам без RTTI, в
/// порядке таблиц.
#[must_use]
pub fn class_rows(types: &TypeInfo) -> Vec<ClassRow> {
    let vt_va: Vec<u64> = types.vtables.iter().map(|v| v.va).collect();
    let n = types.classes.len();
    let mut out: Vec<ClassRow> = types
        .classes
        .iter()
        .map(|c| {
            let (key, key_refusal) = split(crate::class_key_hex(Some(&c.raw_name), None));
            ClassRow {
                key,
                key_refusal,
                name: c.name.clone(),
                raw_name: Some(c.raw_name.clone()),
                tier: "proven".to_owned(),
                source: ClassSource::Rtti,
                abi: Some(rdex_word(&format!("{:?}", c.abi))),
                vtables: c
                    .vtables
                    .iter()
                    .filter_map(|id| vt_va.get(id.0 as usize).copied())
                    .collect(),
                bases: c.bases.iter().map(|b| b.base.0 as usize).filter(|&b| b < n).collect(),
                derived: types
                    .hierarchy
                    .derived_of(c.id)
                    .iter()
                    .map(|d| d.0 as usize)
                    .filter(|&d| d < n)
                    .collect(),
            }
        })
        .collect();
    let mut by_name: BTreeMap<String, usize> =
        out.iter().enumerate().map(|(i, c)| (c.name.clone(), i)).collect();
    for v in &types.rttiless {
        for name in &v.classes {
            let i = *by_name.entry(name.clone()).or_insert_with(|| {
                let (key, key_refusal) =
                    split(crate::class_key_hex(None, v.symbols.first().map(String::as_str)));
                out.push(ClassRow {
                    key,
                    key_refusal,
                    name: name.clone(),
                    raw_name: None,
                    tier: v.tier.name().to_owned(),
                    source: ClassSource::Rttiless,
                    abi: None,
                    vtables: Vec::new(),
                    bases: Vec::new(),
                    derived: Vec::new(),
                });
                out.len() - 1
            });
            let c = &mut out[i];
            if !c.vtables.contains(&v.va) {
                c.vtables.push(v.va);
            }
            if c.source == ClassSource::Rtti {
                c.source = ClassSource::Both;
            }
        }
    }
    out
}

fn split(key: Result<String, String>) -> (Option<String>, Option<String>) {
    match key {
        Ok(k) => (Some(k), None),
        Err(e) => (None, Some(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Настоящая DLL с RTTI (`msvcp140.dll` системы): у классов RTTI ключ,
    /// ABI и таблицы; базы и наследники — строки этого же списка и взаимны.
    #[test]
    fn a_real_dll_lists_its_classes_with_bases_and_derived() {
        const DLL: &str = r"C:\Windows\System32\msvcp140.dll";
        if !std::path::Path::new(DLL).exists() {
            vect_image::test_input::missing(format_args!("{DLL}: not present on this host"));
            return;
        }
        let (db, img) = crate::open_path(std::path::Path::new(DLL)).unwrap();
        let base = img.parsed(&db).base();
        let m = crate::ModuleBase::new(&db, base);
        let types = crate::module_types(&db, img, m).as_ref().expect("rdex recovers the types");
        let rows = class_rows(types);
        assert!(rows.len() >= types.classes.len());
        assert!(rows.len() > 20, "msvcp140 has RTTI classes: {}", rows.len());
        let rtti = &rows[..types.classes.len()];
        assert!(rtti.iter().all(|r| r.source != ClassSource::Rttiless && r.abi.is_some()));
        assert!(rtti.iter().any(|r| !r.vtables.is_empty()));
        assert!(rows.iter().any(|r| !r.bases.is_empty()), "some class derives from another");
        for (i, r) in rows.iter().enumerate() {
            for &d in &r.derived {
                assert!(rows[d].bases.contains(&i), "{} -> {}", r.name, rows[d].name);
            }
        }
    }
}
