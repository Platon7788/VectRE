use rdex::pe_image::PeImage;

/// Почему открытие образа может не состояться.
///
/// Один вариант, а не десять: вызывающему нужно знать, что файл не разобран,
/// а подробность живёт в тексте. Разбирать причину программно некому.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("not a usable PE image: {0}")]
    NotAPe(String),
}

/// Одна секция образа в адресах, а не в RVA.
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

impl Section {
    pub fn contains(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }
}

/// Статический read-only вид образа.
pub struct Image {
    pe: PeImage,
    sections: Vec<Section>,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

impl Image {
    /// Разобрать `file` и отобразить его по предпочитаемой базе.
    ///
    /// Предпочитаемая база — намеренно: аналитик смотрит на адреса из образа, и
    /// молча переехавший образ печатал бы адреса, не совпадающие ни с чем.
    pub fn open(file: &[u8]) -> Result<Self, ImageError> {
        let pe = PeImage::load(file).map_err(|e| ImageError::NotAPe(e.to_string()))?;
        let base = pe.base();

        // Арифметика адресов секций — checked, и это не педантизм.
        // `base` — это `OptionalHeader.ImageBase`, взятый из файла как есть:
        // нижележащий загрузчик его величину ничем не ограничивает. Образ,
        // объявивший базу у самого потолка `u64`, при обычном `+` роняет нас
        // паникой переполнения в debug и молча заворачивает адреса в release.
        // Спек §6.5 не оставляет тут выбора: паника в `vect-image` — баг
        // уровня CVE.
        //
        // Отказ целиком, а не пропуск отдельной секции: секция, чей диапазон
        // не помещается в адресное пространство, недостижима, и молчаливое
        // выбрасывание заставило бы `is_executable` врать про остальной файл.
        let mut sections = Vec::with_capacity(pe.sections().len());
        for s in pe.sections() {
            let start = base.checked_add(u64::from(s.rva)).ok_or_else(|| {
                ImageError::NotAPe(format!(
                    "section {:?} starts past the end of the address space",
                    s.name
                ))
            })?;
            let end = start.checked_add(u64::from(s.mapped_size)).ok_or_else(|| {
                ImageError::NotAPe(format!(
                    "section {:?} ends past the end of the address space",
                    s.name
                ))
            })?;
            sections.push(Section {
                name: s.name.clone(),
                start,
                end,
                executable: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            });
        }

        Ok(Self { pe, sections })
    }

    pub fn base(&self) -> u64 {
        self.pe.base()
    }

    /// Ширина указателя в битах — 32 или 64.
    ///
    /// Число, а не перечисление: этот крейт не знает и не должен знать, какая
    /// архитектура за этой шириной стоит. Своё перечисление здесь означало бы
    /// ровно то знание, которое живёт в `vect-disasm`.
    pub fn bits(&self) -> u32 {
        if self.pe.is_64_bit() { 64 } else { 32 }
    }

    pub fn entry_point(&self) -> Option<u64> {
        self.pe.entry_point()
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Первый адрес за отображённым образом: `bytes_at(addr, len)` отвечает
    /// ровно тогда, когда `addr + len <= end()`.
    pub fn end(&self) -> u64 {
        self.base() + self.pe.image().len() as u64
    }

    /// `len` байт по адресу `addr`, или `None`, если диапазон не помещается
    /// целиком в образ.
    ///
    /// Отдельно проверяется, что *конец* внутри: диапазон, начинающийся у
    /// последнего байта, — самый частый способ уронить парсер.
    pub fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let rva = addr.checked_sub(self.base())?;
        let start = usize::try_from(rva).ok()?;
        let end = start.checked_add(len)?;
        let image = self.pe.image();
        if end > image.len() {
            return None;
        }
        Some(&image[start..end])
    }

    pub fn is_executable(&self, addr: u64) -> bool {
        self.sections.iter().any(|s| s.executable && s.contains(addr))
    }

    /// Доступ к нижележащему образу — нужен разборщикам директорий внутри
    /// этого крейта (`pdata`, `exports`), но не наружу.
    pub(crate) fn pe(&self) -> &PeImage {
        &self.pe
    }
}

/// Образ как источник кода для анализов.
///
/// Направление зависимости именно такое: `vect-image` знает про
/// `vect-analysis`, а не наоборот. Анализ не должен знать, что бывают форматы
/// образов, — иначе его нельзя будет прогнать на голом срезе в тесте.
impl vect_analysis::CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        Image::bytes_at(self, addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        Image::is_executable(self, addr)
    }
}

/// Образ как память машины оракула 2: каждая секция — сегмент.
///
/// Правило записи — грубое, но честное: **исполняемые секции и `.rdata` —
/// read-only, всё остальное (`.data`, `.bss`, `.idata`, …) — записываемо**.
/// MSVC кладёт константы в `.rdata`, и запись туда — то, что процессор
/// отверг бы; секций с точными флагами `IMAGE_SCN_MEM_WRITE` образ наружу
/// не отдаёт, и до стадии, где это понадобится, имени хватает. Запись в
/// исполняемую секцию (самомодифицирующийся код) обе стороны оракула
/// отказывают одинаково — `read-only memory`; диагностика `SelfModifying`
/// — дело B3.
///
/// Секции идут по возрастанию адреса; секция, залезающая на предыдущую
/// или за конец образа, урезается — сегменты машины не пересекаются.
/// Заголовки PE (до первой секции) не отображаются.
impl From<&Image> for vect_analysis::oracle2::ImageMap {
    fn from(image: &Image) -> Self {
        let mut sections: Vec<&Section> = image.sections().iter().collect();
        sections.sort_by_key(|s| s.start);
        let mut segments = Vec::with_capacity(sections.len());
        let mut floor = 0u64;
        for s in sections {
            let start = s.start.max(floor);
            let end = s.end.min(image.end());
            if start >= end {
                continue;
            }
            let len = usize::try_from(end - start).expect("section fits in memory");
            let bytes = image.bytes_at(start, len).expect("section lies within the image");
            segments.push(vect_vir_interp::Segment {
                base: start,
                bytes: std::sync::Arc::from(bytes),
                writable: !s.executable && s.name != ".rdata",
            });
            floor = end;
        }
        vect_analysis::oracle2::ImageMap::from_segments(segments)
    }
}
