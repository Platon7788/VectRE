//! Фасад над salsa — единственное место в VectRE, где salsa виден.
//!
//! Ядра (`vect-analysis`, `vect-lift`) — чистые функции от явных входов; здесь
//! каждая становится запросом одной строкой: вытянуть вход, позвать ядро.
//! Апгрейд salsa стоит правки этого крейта и ничего больше (спек §5.3).
//!
//! Входов два: разобранный образ ([`ImageInput`]) и страницы кода
//! ([`Page`]) — по одной на каждые [`PAGE`] байт каждой исполняемой секции.
//! [`PageSource`] реализует [`vect_analysis::CodeSource`] над страницами, и
//! всякий запрос, читающий байты, тем самым записывает зависимость ровно от
//! той страницы, откуда читал; [`patch`] меняет байты одной страницы, и
//! пересчитывается только то, что её читало. Сами запросы — в [`queries`];
//! переписи по образу ([`census`], [`ssa_census`]) — тоже запросы, поверх
//! них; что кэш после патчей равен пересчёту с нуля, проверяет [`oracle`].

#![forbid(unsafe_code)]

// Модули переписей названы не по файлам: `#[salsa::tracked]` заводит под
// именем запроса и тип, и модуль с тем же именем рядом с ним не уживается.
#[path = "census.rs"]
mod census_query;
pub mod oracle;
mod pages;
pub mod queries;
#[path = "ssa_census.rs"]
mod ssa_census_query;

pub use census_query::{BlockCensus, Census, FunctionCensus, Tally, census, function_census};
pub use pages::{HALO, PAGE, Page, PageMap, PageSource, PatchError, patch};
pub use ssa_census_query::{
    Comparison, SsaCensus, SsaVerdict, call_merge_liveness_holds, render_ssa, ssa_census,
    ssa_verdict,
};

use std::sync::{Arc, Mutex};

use vect_image::Image;

/// Разобранный образ — вход, а не запрос: он не меняется, и хранить его
/// как `Arc` в поле входа дешевле, чем как результат запроса (спек §4.2).
/// Длительность `HIGH` — выставляется в [`open`].
#[salsa::input]
pub struct ImageInput {
    #[returns(ref)]
    pub parsed: Arc<Image>,
}

/// База, какой её видят запросы: salsa плюс карта страниц.
#[salsa::db]
pub trait Db: salsa::Database {
    /// Карта `start → Page`. Поле базы, а не запрос: страницы не меняют
    /// адресов, меняются только их байты.
    fn pages(&self) -> &PageMap;
}

/// Единственная реализация [`Db`]. `Clone` — снимок для другого потока:
/// salsa делит хранилище между клонами.
#[salsa::db]
#[derive(Clone)]
pub struct Database {
    storage: salsa::Storage<Self>,
    pages: Arc<PageMap>,
    /// Имена запросов, которые исполнялись (событие `WillExecute`), — счётчик
    /// пересчётов для оракула кэша. Собираются всегда: дёшево, и это то, что
    /// делает инкрементальность числом, а не впечатлением.
    executed: Arc<Mutex<Vec<String>>>,
}

#[salsa::db]
impl salsa::Database for Database {}

#[salsa::db]
impl Db for Database {
    fn pages(&self) -> &PageMap {
        &self.pages
    }
}

impl Database {
    /// Отдать и очистить имена исполнявшихся запросов — в порядке исполнения,
    /// в виде `имя(Id(n))`, как их печатает `salsa::DatabaseKeyIndex`.
    pub fn take_executed(&self) -> Vec<String> {
        std::mem::take(&mut *self.executed.lock().unwrap())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("not a PE image: {0}")]
    NotAPe(String),
}

/// Открыть образ: разобрать PE, завести базу, нарезать исполняемые секции на
/// страницы.
///
/// Длительности — при создании и навсегда, потому что сеттер salsa
/// длительность поля сохраняет: `ImageInput.parsed` — `HIGH` (образ не
/// меняется; `function_bounds` зависит только от него и после патча даже не
/// проверяется по зависимостям); `Page::start`/`end` — `HIGH` (адреса
/// страниц не меняются); `Page::bytes` — `LOW`: это единственный вход, который
/// меняется ([`patch`]), и начни он как `HIGH`, первый патч страницы понизил
/// бы его, а значение, ставшее менее долговечным, salsa по дате не
/// откатывает — все читатели страницы пересчитали бы всё один раз.
pub fn open(file: &[u8]) -> Result<(Database, ImageInput), OpenError> {
    let image = Arc::new(Image::open(file).map_err(|e| OpenError::NotAPe(e.to_string()))?);
    let executed: Arc<Mutex<Vec<String>>> = Default::default();
    let storage = salsa::Storage::new(Some(Box::new({
        let executed = executed.clone();
        move |event: salsa::Event| {
            if let salsa::EventKind::WillExecute { database_key } = event.kind {
                // `Debug` ключа печатает `имя(Id(n))`: salsa подключает базу
                // к потоку на время исполнения запроса, и имя ингредиента
                // доступно. Без подключённой базы печатались бы голые индексы.
                executed.lock().unwrap().push(format!("{database_key:?}"));
            }
        }
    })));
    let mut db = Database { storage, pages: Arc::new(PageMap::default()), executed };
    let img =
        ImageInput::builder(image.clone()).parsed_durability(salsa::Durability::HIGH).new(&db);
    db.pages = Arc::new(PageMap::build(&db, &image));
    Ok((db, img))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Запрос-заглушка: единственное, что здесь проверяется, — имя, под
    /// которым он попадает в `executed`.
    #[salsa::tracked(returns(copy))]
    fn parsed_bits(db: &dyn Db, img: ImageInput) -> u32 {
        img.parsed(db).bits()
    }

    fn any_pe() -> Option<Vec<u8>> {
        let p = r"C:\Windows\System32\notepad.exe";
        std::path::Path::new(p).exists().then(|| std::fs::read(p).unwrap())
    }

    #[test]
    fn executed_queries_are_recorded_by_name_and_taken_once() {
        let Some(file) = any_pe() else { return };
        let (db, img) = open(&file).unwrap();
        assert!(db.take_executed().is_empty());
        let bits = parsed_bits(&db, img);
        assert!(bits == 32 || bits == 64);
        let names = db.take_executed();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with("parsed_bits("), "{names:?}");
        // Второй вызов — из кэша: событий нет, и буфер уже пуст.
        parsed_bits(&db, img);
        assert!(db.take_executed().is_empty());
    }
}
