//! Отпечатки функций образа (FID-1): мелкий — тело без раскладки, глубокий —
//! с вызываемыми (ядро — [`vect_analysis::fingerprint`]). Здесь — только
//! что знает база: CFG каждой найденной функции, места релокаций в коде,
//! ячейки IAT с именами импортов, границы образа.
//!
//! Не запрос: считается целиком по всем функциям одним вызовом (замер
//! `function_identity` и будущий кэш по содержимому), CFG — из мемо.

use vect_analysis::fingerprint::{
    FingerprintEnv, Hash, Shallow, deep_fingerprints, shallow_fingerprint,
};
use vect_ir::ImageHashMap;

use crate::queries::{Function, cfg, disassembler, functions};
use crate::{Db, ImageInput, PageSource, code_relocations, imports, pointer_relocations};

/// Отпечатки одной функции.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FunctionFingerprint {
    pub entry: u64,
    pub shallow: Shallow,
    pub deep: Hash,
    /// Размер компоненты сильной связности графа вызовов, где функция.
    pub scc: u32,
}

/// Что отпечатку нужно знать об образе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageEnv {
    /// Места релокаций в коде, по возрастанию.
    sites: Vec<u64>,
    /// Релокаций у образа нет совсем: абсолютный адрес узнаётся по значению.
    no_relocations: bool,
    /// Ячейка IAT → `dll!имя` (DLL — строчными; импорт по ординалу — `#N`).
    imports: ImageHashMap<u64, String>,
    base: u64,
    end: u64,
    /// RVA начала первой секции: меньшие смещения — поля, не таблицы.
    first_rva: u64,
}

impl FingerprintEnv for ImageEnv {
    fn is_address(&self, at: u64, len: u8, value: u64) -> bool {
        if self.no_relocations {
            return len >= 4 && (self.base..self.end).contains(&value);
        }
        let i = self.sites.partition_point(|&s| s < at);
        self.sites.get(i).is_some_and(|&s| s < at + u64::from(len))
    }

    fn import_name(&self, slot: u64) -> Option<&str> {
        self.imports.get(&slot).map(String::as_str)
    }

    fn is_image_rva(&self, value: u64) -> bool {
        (self.first_rva..self.end - self.base).contains(&value)
    }
}

/// Среда отпечатка образа — один раз на образ (CS-1: мелкий отпечаток одной
/// функции в [`crate::LocalFacts`] не строит её заново на каждую функцию).
#[salsa::tracked(returns(ref))]
pub(crate) fn fingerprint_env(db: &dyn Db, img: ImageInput) -> ImageEnv {
    image_env(db, img)
}

/// Мелкий отпечаток одной функции (FID-1) — тот же, что в [`fingerprints`].
pub(crate) fn shallow_of<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Shallow {
    let dis = disassembler(img.parsed(db).bits());
    let code = PageSource::new(db, img);
    shallow_fingerprint(&code, &dis, cfg(db, img, f), fingerprint_env(db, img))
}

fn image_env(db: &dyn Db, img: ImageInput) -> ImageEnv {
    let image = img.parsed(db);
    let sites = code_relocations(db, img).sites.clone();
    let no_relocations = sites.is_empty() && pointer_relocations(db, img).sites.is_empty();
    let imports = imports(db, img)
        .iter()
        .map(|i| {
            let what = match (&i.name, i.ordinal) {
                (Some(n), _) => n.clone(),
                (None, Some(o)) => format!("#{o}"),
                (None, None) => String::new(),
            };
            (i.iat_addr, format!("{}!{what}", i.dll.to_ascii_lowercase()))
        })
        .collect();
    let base = image.base();
    let first_rva =
        image.sections().iter().map(|s| s.start.saturating_sub(base)).min().unwrap_or(0).max(1);
    ImageEnv { sites, no_relocations, imports, base, end: image.end(), first_rva }
}

/// Отпечатки всех найденных функций образа ([`functions`]) по возрастанию
/// входа. Функция без инструкций (вход не в коде) тоже в списке — с
/// `insns == 0`; решать, считать ли её, — вызывающему.
///
/// CAS-1: продукт кэша — не мемо salsa, но эпоха образа та же.
pub fn fingerprints(db: &dyn Db, img: ImageInput) -> Vec<FunctionFingerprint> {
    crate::cache::serve::<crate::cache::products::Fingerprints>(db, img, 0, || {
        fingerprints_compute(db, img)
    })
}

/// Тело [`fingerprints`] — без кэша.
pub(crate) fn fingerprints_compute(db: &dyn Db, img: ImageInput) -> Vec<FunctionFingerprint> {
    let _prof = prof_core::profile_scope!("db::fingerprints", category = "db");
    let env = fingerprint_env(db, img);
    let dis = disassembler(img.parsed(db).bits());
    let code = PageSource::new(db, img);
    let shallow: Vec<(u64, Shallow)> = functions(db, img)
        .iter()
        .map(|&entry| {
            let g = cfg(db, img, Function::new(db, entry));
            (entry, shallow_fingerprint(&code, &dis, g, env))
        })
        .collect();
    let graph: ImageHashMap<u64, (Hash, Vec<u64>)> =
        shallow.iter().map(|(e, s)| (*e, (s.hash, s.callees.clone()))).collect();
    let deep = deep_fingerprints(&graph);
    shallow
        .into_iter()
        .map(|(entry, shallow)| {
            let (deep, scc) = deep[&entry];
            FunctionFingerprint { entry, shallow, deep, scc }
        })
        .collect()
}
