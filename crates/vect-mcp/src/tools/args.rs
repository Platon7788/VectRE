//! Аргументы и структурные ответы инструментов: `serde` + `schemars`, из
//! них SDK строит `inputSchema` и `outputSchema`.
//!
//! Адреса — числа (`u64`): JSON-число точно хранит всё до 2^53, а адреса
//! образов Windows ниже; текстовый блок печатает их в hex, как `vectre`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `open(path)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenArgs {
    /// Путь к PE-файлу (`.exe`, `.dll`); печатается в заголовках как дан.
    pub path: String,
}

/// Аргумент инструментов, которым нужен только образ.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ImageArgs {
    /// Идентификатор образа из `open` (`img1`, …).
    pub image: String,
}

/// `functions(image, cursor?, limit?)`. Пагинация — задача 4: пока и
/// `cursor`, и `limit` принимаются и не действуют.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FunctionsArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Курсор из предыдущего ответа (`next_cursor`).
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько функций вернуть за раз.
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Секция образа.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SectionOut {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

/// Ответ `open`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Opened {
    pub image: String,
    pub path: String,
    pub bits: u32,
    pub base: u64,
    /// Точка входа; `null`, если у образа её нет.
    pub entry: Option<u64>,
    pub sections: Vec<SectionOut>,
}

/// Ответ `close`: пустой объект.
#[derive(Debug, Serialize, Deserialize, JsonSchema, Default)]
pub struct Closed {}

/// Строка ответа `images`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImageInfo {
    pub image: String,
    pub path: String,
    pub bits: u32,
    /// Сколько патчей применено к образу.
    pub patches: usize,
}

/// Ответ `images`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImagesOut {
    pub images: Vec<ImageInfo>,
}

/// Строка ответа `functions`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FunctionItem {
    pub addr: u64,
}

/// Ответ `functions`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct FunctionsOut {
    pub items: Vec<FunctionItem>,
    pub total: usize,
}
