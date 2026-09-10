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
    pub writable: bool,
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
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

impl Image {
    /// Разобрать `file` и отобразить его по предпочитаемой базе.
    ///
    /// Предпочитаемая база — намеренно: аналитик смотрит на адреса из образа, и
    /// молча переехавший образ печатал бы адреса, не совпадающие ни с чем.
    pub fn open(file: &[u8]) -> Result<Self, ImageError> {
        let pe = PeImage::load(file).map_err(|e| ImageError::NotAPe(e.to_string()))?;
        let base = pe.base();

        let sections = pe
            .sections()
            .iter()
            .map(|s| Section {
                name: s.name.clone(),
                start: base + u64::from(s.rva),
                end: base + u64::from(s.rva) + u64::from(s.mapped_size),
                executable: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
                writable: s.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            })
            .collect();

        Ok(Self { pe, sections })
    }

    pub fn base(&self) -> u64 {
        self.pe.base()
    }

    /// Разрядность как число, а не как перечисление: ровно в этом виде её ждёт
    /// `iced_x86::Decoder::with_ip`, и лишний тип по дороге ничего не ловит.
    pub fn bits(&self) -> u32 {
        if self.pe.is_64_bit() { 64 } else { 32 }
    }

    pub fn entry_point(&self) -> Option<u64> {
        self.pe.entry_point()
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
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
        self.sections
            .iter()
            .any(|s| s.executable && s.contains(addr))
    }

    /// Доступ к нижележащему образу — нужен разборщикам директорий внутри
    /// этого крейта (`pdata`, `exports`), но не наружу.
    pub(crate) fn pe(&self) -> &PeImage {
        &self.pe
    }
}
