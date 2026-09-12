//! Страницы кода — единица входа (спек §4.1).
//!
//! `CodeSource::bytes_at` отдаёт заём в образ, а патч требует владельца.
//! Поэтому байты кода лежат в базе страницами по [`PAGE`] байт, и каждая
//! хранит ещё [`HALO`] байт следом за собой: всякий запрос
//! `bytes_at(addr, len ≤ HALO + 1)` обслуживается одной страницей, инструкция
//! на границе не рвётся, а запрос из ядра зависит ровно от одной страницы.

use vect_analysis::CodeSource;
use vect_image::Image;

use crate::{Db, ImageInput};

/// Размер страницы в байтах.
pub const PAGE: u64 = 4096;

/// Нахлёст: сколько байт за концом страницы она хранит. Это
/// `Disassembler::max_insn_len()` — самая длинная инструкция x86.
pub const HALO: usize = 15;

/// Страница кода.
///
/// `start..end` — адреса, которыми страница *владеет*: `end` — это
/// `min(start + PAGE, конец секции)`. `bytes` длиннее на нахлёст — до `HALO`
/// байт за `end`, сколько их есть в образе. Нахлёст пересекает конец секции
/// намеренно: `Image::bytes_at` читает подряд по всему отображённому образу
/// и на границе секции не останавливается, а [`PageSource`] обязан отдавать
/// то же, что и образ, по каждому исполняемому адресу.
#[salsa::input]
pub struct Page {
    pub start: u64,
    pub end: u64,
    #[returns(ref)]
    pub bytes: Vec<u8>,
}

/// Карта страниц, отсортированная по `start`. Поле базы, не вход: адреса
/// страниц не меняются никогда, меняются только байты.
#[derive(Default)]
pub struct PageMap {
    starts: Vec<u64>,
    ends: Vec<u64>,
    pages: Vec<Page>,
}

impl PageMap {
    /// Нарезать исполняемые секции образа на страницы и завести их в базе
    /// с длительностью `HIGH` — все поля, чтобы запрос, читавший только
    /// страницы, не зависел ни от одного `LOW`-входа.
    pub fn build(db: &dyn Db, image: &Image) -> Self {
        let mut map = Self::default();
        for section in image.sections().iter().filter(|s| s.executable) {
            let mut start = section.start;
            while start < section.end {
                let end = (start + PAGE).min(section.end);
                let core = usize::try_from(end - start).expect("page fits in usize");
                // Нахлёст — сколько образ отдаст: у последней секции он может
                // кончиться раньше, чем через HALO байт.
                let bytes = (0..=HALO)
                    .rev()
                    .find_map(|halo| image.bytes_at(start, core + halo))
                    .expect("an executable section lies within the image");
                let page = Page::builder(start, end, bytes.to_vec())
                    .start_durability(salsa::Durability::HIGH)
                    .end_durability(salsa::Durability::HIGH)
                    .bytes_durability(salsa::Durability::HIGH)
                    .new(db);
                map.starts.push(start);
                map.ends.push(end);
                map.pages.push(page);
                start = end;
            }
        }
        map
    }

    /// Страница, владеющая адресом `addr`. Нахлёст не считается: байты за
    /// `end` страница хранит, но адресами не владеет.
    pub fn page_at(&self, addr: u64) -> Option<Page> {
        self.locate(addr).map(|(page, _)| page)
    }

    /// Страница, владеющая `addr`, и смещение `addr` в ней.
    fn locate(&self, addr: u64) -> Option<(Page, usize)> {
        let idx = self.starts.partition_point(|&s| s <= addr).checked_sub(1)?;
        (addr < self.ends[idx]).then(|| {
            let off = usize::try_from(addr - self.starts[idx]).expect("offset within a page");
            (self.pages[idx], off)
        })
    }

    pub fn len(&self) -> usize {
        self.pages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }
}

/// Образ как источник кода для запросов: байты — из страниц (и salsa
/// записывает зависимость от прочитанной), исполняемость — из образа.
pub struct PageSource<'db> {
    db: &'db dyn Db,
    image: &'db Image,
}

impl<'db> PageSource<'db> {
    pub fn new(db: &'db dyn Db, img: ImageInput) -> Self {
        Self { db, image: img.parsed(db) }
    }
}

impl CodeSource for PageSource<'_> {
    /// `None`, если просят больше `HALO + 1` байт (ядра столько не просят,
    /// а больше значило бы зависимость от двух страниц), если `addr` не в
    /// коде или если байты кончаются раньше — как у `Image::bytes_at` у
    /// конца образа.
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        if len > HALO + 1 {
            return None;
        }
        let (page, off) = self.db.pages().locate(addr)?;
        page.bytes(self.db).get(off..off.checked_add(len)?)
    }

    /// То же правило, что у `impl CodeSource for Image`: дословно оно.
    fn is_executable(&self, addr: u64) -> bool {
        self.image.is_executable(addr)
    }
}
