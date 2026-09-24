//! Факты rdex как запросы (R7, план rdex-интеграции §7.3 P7.1).
//!
//! [`function_map`] — `rdex::facts::FunctionMap` образа: начала функций,
//! экстенты, фрагменты, имена с источником и доказательства, которые rdex
//! читает из таблиц файла. **Только чтение**: обнаружение VectRE его пока не
//! потребляет (это P7.3), имена из него — [`crate::rdex_names`] (P7.2, свёртка `fold_names`).
//!
//! Запрос, а не поле входа: `parsed` неизменяем (`Durability::HIGH`),
//! патчи живут в страницах и на факты файла не влияют, а ленивость
//! избавляет открытие от сборки карты (десятки–сотни мс на System32), пока
//! у неё нет потребителя в UI. Отмены у сборки нет (R8 в очереди rdex) —
//! поэтому UI запрос не зовёт; зовут тесты и CLI/MCP-пути, где ожидание
//! допустимо. `Eq` карты («те же факты», без диагностики) позволяет salsa
//! сохранить старое значение, если пересчёт дал то же.

use std::sync::Arc;

use rdex::facts::FunctionMap;

use crate::{Db, ImageInput};

/// Карта функций rdex для PE-файла; `None` у дампа (карта строится по
/// файлу, `of_mapped_memory` для модулей дампа — P7.4).
///
/// Одно чтение: `FunctionMap::of_parsed` берёт `.pdata`, экспорты, импорты
/// с заметками и отложенные импорты из директорий, которые `open_pe` уже
/// прочитал ([`vect_image::Image::parsed`]); rdex обещает ту же карту
/// (`==` и отпечаток), что `FunctionMap::of` (FACADE2 B1).
#[salsa::tracked(returns(ref))]
pub fn function_map(db: &dyn Db, img: ImageInput) -> Option<Arc<FunctionMap>> {
    img.parsed(db).parsed().map(|parsed| Arc::new(FunctionMap::of_parsed(&parsed, None)))
}
