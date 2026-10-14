//! Почему открытие образа может не состояться — `ImageError`.

use crate::cancel::Cancelled;

/// Почему открытие образа может не состояться.
///
/// Один вариант, а не десять: вызывающему нужно знать, что файл не разобран,
/// а подробность живёт в тексте. Разбирать причину программно некому.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("not a usable PE image: {0}")]
    NotAPe(String),
    #[error("not a usable minidump: {0}")]
    NotAMinidump(String),
    /// Папка дампа регионов (RGN-1), которую не открыть: фраза с кодом
    /// `RGN…` (`snapshot.rs`).
    #[error("not a usable dump folder: {0}")]
    NotASnapshot(String),
    /// Файл сырого региона (RGN-3), который не открыть: фраза с кодом
    /// `RGN…` (`region.rs`).
    #[error("not a usable region file: {0}")]
    NotARegion(String),
    /// Сырой файл без разбираемого имени `region_…` и без ответа «база и
    /// разрядность» (RGN-3, `RGN0030`): фраза называет нужные аргументы.
    /// Хост, который умеет спросить (GUI), спрашивает.
    #[error("{0}")]
    RegionNeedsParams(String),
    /// Открытие остановила проба [`Cancel`](crate::Cancel) (R8: вкладку закрыли, пул
    /// остановлен) — не отказ образа: тот же файл без пробы откроется.
    #[error("opening was cancelled")]
    Cancelled,
}

impl From<Cancelled> for ImageError {
    fn from(_: Cancelled) -> Self {
        ImageError::Cancelled
    }
}
