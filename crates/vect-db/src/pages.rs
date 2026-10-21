//! Страницы кода — единица входа (спек §4.1).
//!
//! `CodeSource::bytes_at` отдаёт заём в образ, а патч требует владельца.
//! Поэтому байты кода лежат в базе страницами по [`PAGE`] байт, и каждая
//! хранит ещё [`HALO`] байт следом за собой: всякий запрос
//! `bytes_at(addr, len ≤ HALO + 1)` обслуживается одной страницей, инструкция
//! на границе не рвётся, а запрос из ядра зависит ровно от одной страницы.

use salsa::Setter;
use vect_analysis::CodeSource;
use vect_image::Image;

use std::sync::Arc;

use crate::{Database, Db, ImageInput, OpenError};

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
    #[returns(copy)]
    pub start: u64,
    #[returns(copy)]
    pub end: u64,
    #[returns(ref)]
    pub bytes: PageBytes,
}

/// Байты страницы — copy-on-write.
///
/// Пока страницу не патчили, она лишь ссылается на байты образа (`Arc<Image>`,
/// адрес и длина): карта страниц дампа с гигабайтами исполняемой памяти не
/// копирует её второй раз. Патч ([`patch`]) заводит собственную копию —
/// только этой страницы. Для читателя разницы нет: `Deref<Target = [u8]>`.
#[derive(Clone)]
pub struct PageBytes(Repr);

#[derive(Clone)]
enum Repr {
    /// `image.bytes_lent(addr, len)` — проверено при нарезке
    /// ([`PageMap::build`]), а образ неизменяем.
    Shared {
        image: Arc<Image>,
        addr: u64,
        len: usize,
    },
    /// Страница, которую образ одним куском не одалживает (F12, rdex 12:
    /// PE хранит только байты файла): последняя страница секции, чьё ядро
    /// или нахлёст заходит в заполнение нулями или в соседнюю секцию встык.
    /// Копия при нарезке — по одной на край секции; не патч.
    Seam(Box<[u8]>),
    /// RGN-3: шов образа из кусков файлов (папка дампа, файл сырого
    /// региона): копия — при первом чтении страницы, не при нарезке. Кусок
    /// rdex одалживает целиком (отображение файла), швы — на границах
    /// кусков и у кусков, которые rdex читает окнами (файл на сетевом томе:
    /// не одалживается вовсе); копия при нарезке читала бы их при открытии.
    LazySeam {
        image: Arc<Image>,
        addr: u64,
        len: usize,
        bytes: Arc<std::sync::OnceLock<Box<[u8]>>>,
    },
    Owned(Box<[u8]>),
}

impl PageBytes {
    /// Страница владеет своей копией, потому что её патчили. Копия края
    /// секции (`Repr::Seam`) — не патч: `false`.
    pub fn is_owned(&self) -> bool {
        matches!(self.0, Repr::Owned(_))
    }
}

impl std::ops::Deref for PageBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match &self.0 {
            // `bytes_at` здесь не отказывает: диапазон проверен в `build`,
            // образ неизменяем. Пустой срез — страховка, не путь.
            Repr::Shared { image, addr, len } => image.bytes_lent(*addr, *len).unwrap_or(&[]),
            Repr::Seam(b) | Repr::Owned(b) => b,
            // Как у `Shared`: диапазон проверен в `build`; не прочёлся
            // (файл исчез после открытия) — пустой срез.
            Repr::LazySeam { image, addr, len, bytes } => bytes.get_or_init(|| {
                image
                    .bytes_at(*addr, *len)
                    .map(|b| b.into_owned().into_boxed_slice())
                    .unwrap_or_default()
            }),
        }
    }
}

impl std::fmt::Debug for PageBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageBytes")
            .field("len", &self.len())
            .field("owned", &self.is_owned())
            .finish()
    }
}

impl PartialEq for PageBytes {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for PageBytes {}

/// Карта страниц, отсортированная по `start`. Поле базы, не вход: адреса
/// страниц не меняются никогда, меняются только байты.
#[derive(Default)]
pub struct PageMap {
    starts: Vec<u64>,
    ends: Vec<u64>,
    /// `start + bytes.len()`: докуда страница *хранит* байты, с нахлёстом.
    /// Патч длины байтов не меняет, так что это тоже не вход.
    stored_ends: Vec<u64>,
    pages: Vec<Page>,
}

impl PageMap {
    /// Нарезать исполняемые секции образа на страницы и завести их в базе.
    ///
    /// `bytes` — `CHANGING`: это единственный вход стадии, который меняется
    /// ([`patch`]), а salsa не откатывает по дате значение, ставшее менее
    /// долговечным, — страница, начавшая как `HIGH`, при первом патче
    /// заставила бы всех своих читателей пересчитать всё. `start`/`end` —
    /// `HIGH`: адреса страниц не меняются никогда, и запрос, прочитавший
    /// только их, не обязан зависеть от патчей.
    ///
    /// `Image` порядка секций не обещает: они идут как в таблице PE, а
    /// таблица вправе перечислять их не по адресу. Карта же ищет страницу
    /// двоичным поиском по `starts`, поэтому страницы сортируются здесь, а
    /// что секции не перекрываются — `debug_assert`: перекрытие секций
    /// отверг бы `Image::open`, и здесь это проверка того, что он отверг.
    ///
    /// Байты не копируются ([`PageBytes`]): страница ссылается на образ, пока
    /// её не патчили. Исполняемая секция, которой нет в данных образа, —
    /// [`OpenError::SectionOutsideImage`], не паника.
    pub fn build(db: &dyn Db, image: &Arc<Image>) -> Result<Self, OpenError> {
        let mut pages: Vec<(u64, u64, u64, Page)> = Vec::new();
        for section in image.sections().iter().filter(|s| s.executable) {
            let mut start = section.start;
            while start < section.end {
                let end = start.saturating_add(PAGE).min(section.end);
                let core = usize::try_from(end - start)
                    .map_err(|_| OpenError::SectionOutsideImage(section.start))?;
                // Нахлёст — сколько образ отдаст: у последней секции он может
                // кончиться раньше, чем через HALO байт.
                let len = usize::try_from(image.readable_len(start, (core + HALO) as u64))
                    .ok()
                    .filter(|&len| len >= core)
                    .ok_or(OpenError::SectionOutsideImage(section.start))?;
                // Заём, если образ держит страницу одним куском; иначе копия
                // (край секции, F12) — те же байты, что прочёл бы `bytes_at`.
                let repr = if image.can_lend(start, len) {
                    Repr::Shared { image: Arc::clone(image), addr: start, len }
                } else if image.snapshot_bytes_read().is_some() {
                    Repr::LazySeam {
                        image: Arc::clone(image),
                        addr: start,
                        len,
                        bytes: Arc::default(),
                    }
                } else {
                    let bytes = image
                        .bytes_at(start, len)
                        .ok_or(OpenError::SectionOutsideImage(section.start))?;
                    Repr::Seam(bytes.into_owned().into_boxed_slice())
                };
                let bytes = PageBytes(repr);
                let page = Page::builder(start, end, bytes)
                    .start_durability(salsa::Durability::HIGH)
                    .end_durability(salsa::Durability::HIGH)
                    .bytes_durability(crate::CHANGING)
                    .new(db);
                pages.push((start, end, start + len as u64, page));
                start = end;
            }
        }
        pages.sort_by_key(|&(start, ..)| start);
        let mut map = Self::default();
        for (start, end, stored_end, page) in pages {
            debug_assert!(
                map.ends.last().is_none_or(|&prev_end| start >= prev_end),
                "executable sections overlap at {start:#x}"
            );
            map.starts.push(start);
            map.ends.push(end);
            map.stored_ends.push(stored_end);
            map.pages.push(page);
        }
        Ok(map)
    }

    /// Страница, владеющая адресом `addr`. Нахлёст не считается: байты за
    /// `end` страница хранит, но адресами не владеет.
    pub fn page_at(&self, addr: u64) -> Option<Page> {
        self.locate(addr).map(|(page, _)| page)
    }

    /// Страница, владеющая `addr`, и смещение `addr` в ней.
    fn locate(&self, addr: u64) -> Option<(Page, usize)> {
        let idx = self.index_of(addr)?;
        let off = usize::try_from(addr - self.starts[idx]).expect("offset within a page");
        Some((self.pages[idx], off))
    }

    /// Индекс страницы, владеющей `addr`.
    fn index_of(&self, addr: u64) -> Option<usize> {
        let idx = self.starts.partition_point(|&s| s <= addr).checked_sub(1)?;
        (addr < self.ends[idx]).then_some(idx)
    }

    /// Все страницы, *хранящие* байт `addr`: владелец и, если `addr` попал в
    /// нахлёст, предыдущие — те, чей `stored_end` дальше `addr`. Обычно их не
    /// больше двух; больше — только если страница короче нахлёста, и тогда
    /// назад смотрим, пока `addr` вообще может лежать в чьём-то нахлёсте.
    /// Пусто, если `addr` не в коде.
    pub fn pages_covering(&self, addr: u64) -> impl Iterator<Item = Page> + '_ {
        self.index_of(addr)
            .into_iter()
            .flat_map(move |owner| (0..=owner).rev())
            .take_while(move |&i| addr - self.starts[i] <= PAGE + HALO as u64)
            .filter(move |&i| addr < self.stored_ends[i])
            .map(|i| self.pages[i])
    }

    pub fn len(&self) -> usize {
        self.pages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PatchError {
    #[error("{0:#x} is not code")]
    NotCode(u64),
    /// И патч, у которого `addr + len` не помещается в адрес: за границей
    /// адресного пространства страниц нет.
    #[error("{0:#x}+{1} crosses a page boundary")]
    CrossesPage(u64, usize),
}

/// Записать `bytes` по адресу `addr` (спек §6).
///
/// Меняется страница, владеющая `addr`, и — если `addr` лежит в нахлёсте
/// предыдущих — они тоже: нахлёст хранит ту же копию байтов, и читатель по
/// соседнему адресу обязан видеть патч. Патч не в коде — ошибка, не тишина;
/// патч через границу страницы — тоже: один байт — обычный случай, а много
/// байт делит вызывающий.
///
/// Длительность здесь не трогается: сеттер salsa сохраняет длительность
/// поля (`set_field`: `durability.unwrap_or(старая)`), а `bytes` — `CHANGING` с
/// рождения ([`PageMap::build`]). Так патч — запись в `CHANGING`, запросы, не
/// читавшие страниц, проходят по быстрой проверке, а читатели с равным
/// результатом откатываются по дате уже при первом патче.
///
/// Патч, который ничего не меняет — пустой или с теми же байтами, что уже
/// лежат, — сеттер не зовёт: ревизия не растёт, и ни один запрос не
/// перепроверяется. Адрес проверяется всё равно: «ничего не менять не в
/// коде» — тоже ошибка.
pub fn patch(db: &mut Database, addr: u64, bytes: &[u8]) -> Result<(), PatchError> {
    let map = db.pages();
    let idx = map.index_of(addr).ok_or(PatchError::NotCode(addr))?;
    let end = u64::try_from(bytes.len())
        .ok()
        .and_then(|len| addr.checked_add(len))
        .ok_or(PatchError::CrossesPage(addr, bytes.len()))?;
    if end > map.ends[idx] {
        return Err(PatchError::CrossesPage(addr, bytes.len()));
    }
    if bytes.is_empty() {
        return Ok(());
    }
    let covering: Vec<Page> = map.pages_covering(addr).collect();
    let mut changed = false;
    for page in covering {
        let off = usize::try_from(addr - page.start(db)).expect("offset within a page");
        let stored = page.bytes(db);
        // Нахлёст может кончиться раньше патча — тогда в эту страницу
        // попадает только его начало.
        let n = bytes.len().min(stored.len() - off);
        if stored[off..off + n] == bytes[..n] {
            continue;
        }
        let mut new: Box<[u8]> = stored.to_vec().into_boxed_slice();
        new[off..off + n].copy_from_slice(&bytes[..n]);
        page.set_bytes(db).to(PageBytes(Repr::Owned(new)));
        changed = true;
    }
    // CAS-1: байты кода уже не те, что в тождестве образа — эпохи нет до
    // конца сеанса.
    if changed {
        crate::cache::on_patch(db);
    }
    Ok(())
}

/// Образ как источник кода для запросов: байты кода — из страниц (и salsa
/// записывает зависимость от прочитанной), байты данных и исполняемость —
/// из образа.
///
/// Данные (`.rdata`, `.data`) страницами не нарезаны: их никто не патчит,
/// и запрос, прочитавший их, зависит только от `ImageInput.parsed` — входа,
/// который не меняется никогда. Читает их `discover_functions`: таблицы
/// указателей на функции лежат именно там.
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
    /// Код — из страниц, данные — из образа. `None`, если просят больше
    /// `HALO + 1` байт (ядра столько не просят, а больше значило бы
    /// зависимость от двух страниц), если просят ноль байт, если диапазон
    /// кода не помещается в страницу или если байты кончаются раньше — как
    /// у `Image::bytes_at` у конца образа. Диапазон целиком вне
    /// исполняемых секций отдаётся из `ImageInput.parsed` как есть; оба
    /// конца проверяются, чтобы чтение, начавшееся в данных и залезшее в
    /// код, не обошло страницы (и патчи) стороной.
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        if len == 0 || len > HALO + 1 {
            return None;
        }
        let last = addr.checked_add(len as u64 - 1)?;
        if !self.image.is_executable(addr) && !self.image.is_executable(last) {
            return self.image.bytes_at(addr, len);
        }
        let (page, off) = self.db.pages().locate(addr)?;
        page.bytes(self.db).get(off..off.checked_add(len)?).map(std::borrow::Cow::Borrowed)
    }

    /// То же правило, что у `impl CodeSource for Image`: дословно оно.
    fn is_executable(&self, addr: u64) -> bool {
        self.image.is_executable(addr)
    }

    /// Данные не читаются через страницы (страницы — только для кода):
    /// `bytes_at` для неисполняемых адресов идёт напрямую в `Image`, туда же
    /// и `data_ranges` — образ уже перечислил свои `!executable` секции.
    fn data_ranges(&self) -> Vec<(u64, u64)> {
        vect_analysis::CodeSource::data_ranges(self.image)
    }

    /// Права — образа: патч страниц кода — правка пользователя, не запись
    /// программы.
    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        self.image.is_read_only(addr, len)
    }

    /// Модули — образа.
    fn module_of(&self, addr: u64) -> Option<u64> {
        vect_analysis::CodeSource::module_of(self.image, addr)
    }
}
