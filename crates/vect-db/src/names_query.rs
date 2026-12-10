//! Имена функций образа из его собственных источников — экспорты, sidecar
//! PDB и карта функций rdex — запросами **по образу**.
//!
//! Раньше CLI и MCP разбирали PDB целиком на каждый вызов `functions` /
//! `xrefs` / `search` / `decompile`. Здесь разбор — один раз на базу: оба
//! запроса читают только `ImageInput.parsed` и `ImageInput.pdb` (оба
//! `HIGH`), так что и сами получают `HIGH`, и патч страницы их даже не
//! перепроверяет. Свёртка с overlay проекта — не запрос (overlay живёт вне
//! salsa): `vect_print::fold_names` поверх этих двух карт.

use std::collections::BTreeMap;

use rdex::facts::NameSource;

use crate::{Db, ImageInput};

/// VA → имя экспорта (форвардеры образ уже отбросил).
#[salsa::tracked(returns(ref))]
pub fn export_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    img.parsed(db).exports_slice().iter().map(|e| (e.addr, e.name.clone())).collect()
}

/// Адрес ячейки IAT (обычной и отложенной) → имя импорта (DEC-4): печать C
/// называет косвенный вызов через ячейку именем импорта. Импорт по ординалу
/// имени в файле не несёт — его в карте нет.
#[salsa::tracked(returns(ref))]
pub fn import_slot_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    img.parsed(db)
        .imports_slice()
        .iter()
        .filter_map(|i| Some((i.iat_addr, i.name.clone()?)))
        .filter(|(_, n)| !n.is_empty())
        .collect()
}

/// VA → имя функции из sidecar PDB. Нет PDB или он битый — пустая карта
/// (битый PDB честно диагностирует [`crate::types`]; для имён он просто
/// молчит, как молчал и раньше).
#[salsa::tracked(returns(ref))]
pub fn pdb_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    for f in crate::pdb_function_symbols(db, img) {
        out.entry(f.addr).or_insert_with(|| f.name.clone());
    }
    // SYM-2: имена из PDB модулей дампа (только имена, не семена).
    for s in img.parsed(db).module_symbols() {
        out.entry(s.addr).or_insert_with(|| s.name.clone());
    }
    out
}

/// Имена из карты функций rdex ([`crate::function_map`], R7 P7.2), которых
/// у VectRE нет своим источником: заголовок (`start` / `DllEntryPoint`),
/// TLS (`TlsCallback_N`), thunk импорта, RTTI (слот vtable), load config.
/// Экспорты (`ExportTable`) не берутся — их даёт [`export_names`] (наше
/// `ord_N` против их `#N` — договор зеркала); синтетика (`Address`) — это
/// наш `sub_`. Метод .NET (`ClrMetadata`) объявлен компилятором, как
/// экспорт, и идёт в карту [`RdexNames::declared`]. С каждой функции карты —
/// первое по рангу rdex имя допустимого источника (главное, потом
/// псевдонимы). У дампа карты нет — карты имён пусты.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RdexNames {
    /// VA → rdex-производное имя (слот между PDB и `sub_`).
    pub derived: BTreeMap<u64, String>,
    /// VA → имя метода из метаданных .NET (слот экспорта).
    pub declared: BTreeMap<u64, String>,
}

/// Имена rdex образа ([`RdexNames`]). Продукт кэша анализа (CAS-1b): у
/// переоткрытия с кэшем карта rdex не строится.
#[salsa::tracked(returns(ref))]
pub fn rdex_names(db: &dyn Db, img: ImageInput) -> RdexNames {
    crate::cache::serve::<crate::cache::products::RdexNamesOf>(db, img, 0, || {
        rdex_names_compute(db, img)
    })
}

/// Тело [`rdex_names`] — без кэша (самопроверка зовёт его напрямую).
pub(crate) fn rdex_names_compute(db: &dyn Db, img: ImageInput) -> RdexNames {
    let mut out = RdexNames::default();
    let Some(map) = crate::function_map(db, img) else {
        return out;
    };
    let base = img.parsed(db).base();
    for f in map.functions() {
        let va = base.saturating_add(u64::from(f.start));
        let names =
            std::iter::once((&f.name, f.source)).chain(f.aliases.iter().map(|(n, s)| (n, *s)));
        for (name, source) in names {
            let slot = match source {
                NameSource::EntryPoint
                | NameSource::TlsDirectory
                | NameSource::ImportDirectory
                | NameSource::Rtti
                | NameSource::LoadConfig => &mut out.derived,
                NameSource::ClrMetadata => &mut out.declared,
                // ExportTable, Address, DataDirectory и будущие источники
                // (`#[non_exhaustive]`) — не наши слоты.
                _ => continue,
            };
            let rendered = name.render(va);
            if !rendered.is_empty() {
                slot.entry(va).or_insert(rendered);
                break;
            }
        }
    }
    out
}

/// Имя функции по старшинству: overlay проекта ?? экспорт ?? PDB ??
/// rdex (карта функций, R7) ?? `sub_{ADDR}`. Пустое имя источника — как
/// его отсутствие. Порядок overlay/export/pdb прежний; rdex только
/// заменяет `sub_` (переход на порядок O5 архитектурного разбора —
/// отдельное решение).
pub fn folded_function_name(
    addr: u64,
    overlay: Option<&str>,
    export: Option<&str>,
    pdb: Option<&str>,
    rdex: Option<&str>,
) -> String {
    if let Some(n) = overlay.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    if let Some(n) = export.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    if let Some(n) = pdb.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    if let Some(n) = rdex.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    format!("sub_{addr:X}")
}

/// VA → имя функции **без overlay проекта** (экспорт ?? rdex.declared ??
/// PDB ?? rdex.derived ?? `sub_{ADDR}`) для адресов `found` — единственный
/// источник «имени без overlay» (MG-1, спек MG §11). Строки Функций GUI
/// (имя под overlay — `FunctionRow::unnamed` в vect-ui) и [`fold_names`]
/// CLI/MCP берут его отсюда, поэтому имя функции у GUI и `vectre
/// functions` одно — с именами rdex (`start`, `TlsCallback_N`, thunk,
/// RTTI, методы .NET) включительно. Карты выбираются один раз на вызов, не
/// на адрес: звать на весь список.
pub fn plain_function_names(db: &dyn Db, img: ImageInput, found: &[u64]) -> BTreeMap<u64, String> {
    let exports = export_names(db, img);
    let pdb = pdb_names(db, img);
    let rdex = rdex_names(db, img);
    found
        .iter()
        .map(|&addr| {
            let name = folded_function_name(
                addr,
                None,
                exports.get(&addr).or_else(|| rdex.declared.get(&addr)).map(String::as_str),
                pdb.get(&addr).map(String::as_str),
                rdex.derived.get(&addr).map(String::as_str),
            );
            (addr, name)
        })
        .collect()
}

/// VA → свёрнутое имя ([`folded_function_name`]) для найденных функций
/// `found` и всех адресов overlay. `overlay` — `ключ → имя` проекта; ключ,
/// как у `vect_project::annotation_key`, — `VA − база` по модулю 2^64 (у
/// дампа функции ниже базы получают свой ключ, а не RVA 0 или сам VA).
/// Непустое имя overlay побеждает, иначе — [`plain_function_names`].
///
/// Общая для CLI и MCP: одинаковые имена у `vectre` и сервера — договор
/// зеркала.
pub fn fold_names(
    db: &dyn Db,
    img: ImageInput,
    found: &[u64],
    overlay: &BTreeMap<u64, String>,
) -> BTreeMap<u64, String> {
    let base = img.parsed(db).base();
    let mut addrs: Vec<u64> = found.to_vec();
    addrs.extend(overlay.keys().map(|&key| base.wrapping_add(key)));
    addrs.sort_unstable();
    addrs.dedup();
    let mut names = plain_function_names(db, img, &addrs);
    for (&key, name) in overlay.iter().filter(|(_, n)| !n.is_empty()) {
        names.insert(base.wrapping_add(key), name.clone());
    }
    names
}

/// Имя функции `addr` **без overlay проекта** — [`plain_function_names`]
/// для одного адреса (карты источников — мемо базы, поиск — логарифм).
pub fn plain_function_name(db: &dyn Db, img: ImageInput, addr: u64) -> String {
    let exports = export_names(db, img);
    let rdex = rdex_names(db, img);
    folded_function_name(
        addr,
        None,
        exports.get(&addr).or_else(|| rdex.declared.get(&addr)).map(String::as_str),
        pdb_names(db, img).get(&addr).map(String::as_str),
        rdex.derived.get(&addr).map(String::as_str),
    )
}

/// [`fold_names`] по адресу, без карты всех имён (MEM-2, INV-2 п. 6): с
/// проектом на тысячи имён свёртка всех стоила каждому вызову MCP ~6 мс,
/// а печати C и перекрёсткам нужны десятки адресов. Ответ — тот же, что у
/// `fold_names(db, img, found, overlay).get(&addr)`: имя overlay, если оно
/// непусто; адрес из `found` или с записью overlay — имя без overlay; адрес
/// экспорта соседнего модуля папки дампа — его имя ([`crate::outside`], N3);
/// иначе `None` (печать даёт `sub_{ADDR}`).
pub struct FoldedNames<'a> {
    db: &'a dyn Db,
    img: ImageInput,
    base: u64,
    found: &'a [u64],
    overlay: &'a BTreeMap<u64, String>,
}

impl<'a> FoldedNames<'a> {
    /// `found` — список функций по возрастанию (как у `functions`).
    pub fn new(
        db: &'a dyn Db,
        img: ImageInput,
        found: &'a [u64],
        overlay: &'a BTreeMap<u64, String>,
    ) -> Self {
        Self { db, img, base: img.parsed(db).base(), found, overlay }
    }

    /// Свёрнутое имя `addr` (см. тип).
    #[must_use]
    pub fn name(&self, addr: u64) -> Option<String> {
        match self.overlay.get(&addr.wrapping_sub(self.base)) {
            Some(n) if !n.is_empty() => return Some(n.clone()),
            Some(_) => {}
            // N3: outside the image — a neighbour module's export name.
            None if self.found.binary_search(&addr).is_err() => {
                return crate::neighbour_names(self.db, self.img).get(&addr).cloned();
            }
            None => {}
        }
        Some(plain_function_name(self.db, self.img, addr))
    }

    /// Имена адресов `addrs` картой (для печати списков).
    #[must_use]
    pub fn of(&self, addrs: &[u64]) -> BTreeMap<u64, String> {
        addrs.iter().filter_map(|&a| Some((a, self.name(a)?))).collect()
    }
}

impl vect_decomp::NameLookup for FoldedNames<'_> {
    fn function_name(&self, addr: u64) -> Option<String> {
        self.name(addr)
    }
}
