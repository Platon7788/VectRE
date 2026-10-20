//! `imports` с таблицей слотов IAT (F24): имя каждого слота по двум путям —
//! адрес загрузчика в снимке процесса и таблица импорта — с источником.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `imports(image, iat?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ImportsArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Ещё и таблица слотов IAT (`iat`): все слоты, к которым обращается код,
    /// с именем по двум путям и его источником. Тянет функции образа — у
    /// большого дампа это анализ целиком. По умолчанию нет.
    #[serde(default)]
    pub iat: bool,
}

/// Слот IAT в ответе `imports` с `iat: true`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IatSlotOut {
    pub slot: u64,
    /// `Dll!Name`; нет — слот не назван (`unnamed` — почему).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Источник имени: `loader+table`, `loader`, `loader (dumper disagrees:
    /// X)`, `dumper`, `import table`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnamed: Option<String>,
    /// Обращения кода: `call [slot]`, `jmp [slot]`, `mov reg, [slot]` (из них
    /// с `call reg` за ним), прочие.
    pub calls: u32,
    pub jumps: u32,
    pub loads: u32,
    pub loads_then_call: u32,
    pub other: u32,
}

impl IatSlotOut {
    #[must_use]
    pub fn of(r: &vect_db::IatRow) -> Self {
        let (name, source, unnamed) = match &r.name {
            Ok(n) => (Some(n.token.clone()), Some(n.source.word()), None),
            Err(why) => (None, None, Some(why.reason())),
        };
        Self {
            slot: r.slot,
            name,
            source,
            unnamed,
            calls: r.sites.call,
            jumps: r.sites.jmp,
            loads: r.sites.load,
            loads_then_call: r.sites.load_then_call,
            other: r.sites.other,
        }
    }
}
