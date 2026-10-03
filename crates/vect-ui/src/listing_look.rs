//! LST-2: как выглядит листинг сверх режима имён — имена кадра в операндах
//! и сколько перекрёстных ссылок показывать комментарием у метки. Только
//! показ: сменилось — чанки листинга пересобираются, анализ не повторяется.

/// Сколько ссылок `CODE XREF` / `DATA XREF` показывается у метки по
/// умолчанию — как было у `DATA XREF` до LST-2 (IDA показывает свой предел
/// и `...`).
pub(crate) const XREF_CAP_DEFAULT: u8 = 8;
/// Предел настройки сверху: больше строк над меткой не читается.
pub(crate) const XREF_CAP_MAX: u8 = 64;

/// Настройки вида листинга (`[application] listing_frame_names`,
/// `listing_xrefs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ListingLook {
    /// Операнды стека с именами кадра (`[ebp+arg_4]`) и определения
    /// переменных в заголовке функции; выкл. — операнды как в машинном коде.
    pub frame_names: bool,
    /// Ссылок в комментарии `XREF` у метки и функции (1…[`XREF_CAP_MAX`]);
    /// остальные — ` ...` у последней показанной.
    pub xref_cap: u8,
}

impl Default for ListingLook {
    fn default() -> Self {
        Self { frame_names: true, xref_cap: XREF_CAP_DEFAULT }
    }
}

impl ListingLook {
    /// Предел ссылок в допустимых границах.
    pub(crate) fn cap(self) -> usize {
        usize::from(self.xref_cap.clamp(1, XREF_CAP_MAX))
    }
}
