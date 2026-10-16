//! Манифесты папки дампа как JSON: `dump_manifest.json` и
//! `regions_manifest.json`, схемы 1 и 2 (`D:\Dll_DUMP\For-vex0r-dump-passport.md`).
//! Только чтение в типы — без выводов: что из этого следует, решает
//! [`super::plan`]. Поля версии 2 необязательны, неизвестные поля
//! пропускаются (схема 2 обещает только добавления).

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use super::diag::Code;

/// Самый большой манифест, который читается: 4000 регионов — 1–2 МБ JSON,
/// трек больших дампов (BD, 10^5 регионов) — десятки МБ. Больше — отказ до
/// чтения, а не гигабайты в памяти ради враждебного файла.
pub(super) const MAX_MANIFEST_BYTES: u64 = 256 << 20;

/// `dump_manifest.json`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct DumpManifest {
    pub schema_version: Option<u64>,
    pub dump_status: Option<String>,
    pub process: Option<Process>,
    pub image_base_main: Option<Value>,
    /// v1: главный модуль.
    pub main: Option<ModuleEntry>,
    /// v1: остальные модули.
    #[serde(deserialize_with = "nullable")]
    pub sidecars: Vec<ModuleEntry>,
    /// v2: все модули с базами (вместо `main` + `sidecars` или рядом).
    pub modules: Option<Vec<ModuleEntry>>,
    /// v2: регионы в самом манифесте.
    pub regions: Option<Vec<RegionEntry>>,
    /// Имя файла регионов рядом (v1 — всегда).
    pub loose_regions_manifest: Option<String>,
    pub dumper: Option<Dumper>,
    /// v2: что о модулях записал загрузчик ОС (`LDR_DATA_TABLE_ENTRY`) —
    /// база, размер, точка входа. Протектор вправе затереть
    /// `AddressOfEntryPoint` в памяти, загрузчик свою запись хранит.
    #[serde(deserialize_with = "nullable")]
    pub module_observations: Vec<Observation>,
    /// v2: потоки процесса на момент снятия.
    #[serde(deserialize_with = "nullable")]
    pub threads: Vec<Thread>,
}

/// v2 `module_observations[]`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Observation {
    pub base: Option<Value>,
    pub size: Option<u64>,
    pub entry_point: Option<Value>,
}

/// v2 `threads[]`: адрес, с которого ОС запустила поток.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Thread {
    pub start_address: Option<Value>,
}

/// `null` в поле, у которого есть пустое значение (список, число), —
/// пустое значение: дампер v2 пишет `"holes": null` у свободных регионов, и
/// `#[serde(default)]` закрывает только отсутствие поля, не `null`.
fn nullable<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// `process`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Process {
    pub pid: Option<u64>,
    pub name: Option<String>,
    pub bitness: Option<u64>,
    pub wow64: Option<bool>,
}

/// `dumper` (v2).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Dumper {
    pub name: Option<String>,
    pub version: Option<String>,
    pub captured_utc: Option<String>,
    pub process_suspended: Option<bool>,
}

/// Модуль: `main`, `sidecars[]` (v1) или `modules[]` (v2).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ModuleEntry {
    pub name: Option<String>,
    pub file: Option<String>,
    pub bytes: Option<u64>,
    pub status: Option<String>,
    pub skip_reason: Option<String>,
    /// v2: адрес загрузки (`"0x…"`).
    pub base: Option<Value>,
    /// v2: `SizeOfImage` в памяти.
    pub size: Option<u64>,
    /// v2: `"memory"` или `"file"`.
    pub layout: Option<String>,
    /// v2: файл для анализа (PE с восстановленными импортами) рядом с
    /// `file` — тот, что открывает пользователь.
    pub analysis_file: Option<String>,
}

/// Регион.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct RegionEntry {
    pub base: Option<Value>,
    pub size: Option<u64>,
    pub protection: Option<String>,
    pub category: Option<String>,
    pub file: Option<String>,
    pub non_resident_bytes: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub hints: Vec<String>,
    /// v2: `"image"` / `"mapped"` / `"private"`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// v2: нечитаемые куски внутри региона.
    #[serde(deserialize_with = "nullable")]
    pub holes: Vec<Hole>,
    pub skip_reason: Option<String>,
}

/// v2: дыра региона — байты, которых процесс не отдал (в файле — заглушка).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Hole {
    #[serde(deserialize_with = "nullable")]
    pub offset: u64,
    #[serde(deserialize_with = "nullable")]
    pub size: u64,
}

/// `regions_manifest.json` (v1; v2 может держать регионы в главном).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RegionsManifest {
    pub bitness: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub regions: Vec<RegionEntry>,
}

/// JSON-файл в типы `T`. Нет файла, больше [`MAX_MANIFEST_BYTES`], не JSON
/// нужной формы — `Err((код, фраза))`.
pub(super) fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, (Code, String)> {
    let shown = path.display();
    let len =
        std::fs::metadata(path).map_err(|e| (Code::NoManifest, format!("{shown}: {e}")))?.len();
    if len > MAX_MANIFEST_BYTES {
        return Err((
            Code::BadManifest,
            format!("{shown} is {len} bytes, more than the {MAX_MANIFEST_BYTES}-byte cap"),
        ));
    }
    let text = std::fs::read(path).map_err(|e| (Code::NoManifest, format!("{shown}: {e}")))?;
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text);
    serde_json::from_slice(text).map_err(|e| (Code::BadManifest, format!("{shown}: {e}")))
}

/// Адрес манифеста: строка `"0x…"` (как пишет дампер) или число JSON.
/// `None` — нет поля; `Some(Err)` — поле есть, но это не адрес.
pub(super) fn address(v: Option<&Value>) -> Option<Result<u64, String>> {
    let v = v?;
    if v.is_null() {
        return None;
    }
    Some(match v {
        Value::String(s) => {
            let t = s.trim();
            let digits = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"));
            match digits {
                Some(d) => u64::from_str_radix(d, 16).map_err(|_| format!("{s:?}")),
                None => t.parse::<u64>().map_err(|_| format!("{s:?}")),
            }
        }
        Value::Number(n) => n.as_u64().ok_or_else(|| n.to_string()),
        other => Err(other.to_string()),
    })
}

/// Похож ли JSON-объект `v` на `dump_manifest.json`: версия схемы и модули
/// (`main`, `sidecars`, `modules`) или ссылка на файл регионов.
pub(super) fn looks_like_dump_manifest(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    o.contains_key("schema_version")
        && ["main", "sidecars", "modules", "loose_regions_manifest"]
            .iter()
            .any(|k| o.contains_key(*k))
}

/// Похож ли JSON-объект `v` на `regions_manifest.json`: версия схемы и
/// регионы, без модулей.
pub(super) fn looks_like_regions_manifest(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    o.contains_key("schema_version") && o.contains_key("regions") && !looks_like_dump_manifest(v)
}
