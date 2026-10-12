//! Имена в ответах (LST-1): сырое имя — как было, рядом `demangled` —
//! полный демангл искажённого имени (`vect_db::name_forms`, раз на имя).

use std::collections::BTreeMap;

use super::{
    BoundsOut, ExportOut, FunctionItem, FunctionOut, GuiFunctionOut, ImportOut, SearchHitOut,
    XrefOut,
};
use crate::workspace::GuiFunction;

/// Полный демангл имени; не искажённое — `None`.
#[must_use]
pub fn demangled(name: &str) -> Option<String> {
    vect_db::name_forms(name).map(|f| f.full.clone())
}

fn demangled_opt(name: Option<&String>) -> Option<String> {
    name.and_then(|n| demangled(n))
}

impl FunctionItem {
    #[must_use]
    pub fn new(addr: u64, size: Option<u64>, name: Option<String>) -> Self {
        let demangled = demangled_opt(name.as_ref());
        Self { addr, size, name, demangled }
    }
}

impl FunctionOut {
    #[must_use]
    pub fn new(
        addr: u64,
        name: Option<String>,
        bounds: Option<BoundsOut>,
        blocks: usize,
        callers: Vec<u64>,
        callees: Vec<u64>,
    ) -> Self {
        let demangled = demangled_opt(name.as_ref());
        Self { addr, name, demangled, bounds, blocks, callers, callees, found: true, inside: None }
    }
}

impl XrefOut {
    /// Сторона `xrefs` по имени из свёртки (`sub_*`, если имени нет).
    #[must_use]
    pub fn of(addr: u64, names: &BTreeMap<u64, String>) -> Self {
        let name = names
            .get(&addr)
            .cloned()
            .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None));
        Self { addr, demangled: demangled(&name), name }
    }
}

impl ExportOut {
    #[must_use]
    pub fn of(e: &vect_image::ExportedSymbol) -> Self {
        Self {
            name: e.name.clone(),
            aliases: e.aliases.clone(),
            addr: e.addr,
            ordinal: e.ordinal,
            demangled: demangled(&e.name),
        }
    }
}

impl ImportOut {
    #[must_use]
    pub fn of(i: &vect_db::Import) -> Self {
        Self {
            dll: i.dll.clone(),
            name: i.name.clone(),
            demangled: demangled_opt(i.name.as_ref()),
            ordinal: i.ordinal,
            iat_addr: i.iat_addr,
            importer: i.importer.clone(),
        }
    }
}

impl SearchHitOut {
    /// Находка; у находки по имени — демангл имени (у импорта — за `dll!`).
    #[must_use]
    pub fn of(h: &vect_db::SearchHit) -> Self {
        use vect_db::HitKind as K;
        let name = match h.kind {
            K::Function | K::Label | K::Export => Some(h.text.as_str()),
            K::Import => h.text.split_once('!').map(|(_, n)| n),
            _ => None,
        };
        Self { addr: h.addr, preview: h.preview.clone(), demangled: name.and_then(demangled) }
    }
}

impl GuiFunctionOut {
    #[must_use]
    pub fn of(f: &GuiFunction) -> Self {
        Self {
            addr: f.addr,
            name: f.name.clone(),
            demangled: demangled(&f.name),
            display: f.display.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mangled_name_gets_its_demangled_text_and_a_plain_one_none() {
        let raw = "?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z";
        let item = FunctionItem::new(0x1000, None, Some(raw.to_owned()));
        assert_eq!(item.name.as_deref(), Some(raw), "the key stays raw");
        assert_eq!(
            item.demangled.as_deref(),
            Some("int __cdecl GetBytesPerPixel(enum ETextureFormat,int)")
        );
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(json["name"], raw);
        let plain = FunctionItem::new(0x2000, None, Some("sub_2000".to_owned()));
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("demangled").is_none(), "no field for a plain name: {json}");
    }
}
