//! W1: задание окна «Файл» — сводка файла образа
//! (`vect_image::triage::of_file`). Файл читается заново и сверяется с
//! открытым образом (на 180 МБ — 118 мс release), поэтому задание пула, а
//! не кадр. Образ берётся из слота один раз; дальше — ни одного запроса
//! salsa, так что запись seed'ов его не отменит.

use std::path::Path;
use std::sync::Arc;

use super::Opened;
use super::protocol::Msg;

/// Сводка файла слота `slot` (`None` — образ закрыт) строками или текстом
/// отказа.
pub(super) fn triage(slot: Option<Opened>, image_id: u64) -> Msg {
    let Some(slot) = slot else {
        return Msg::Triage { image_id, rows: Err("image is not loaded".to_owned()) };
    };
    let image = Arc::clone(slot.img.parsed(&slot.db));
    let rows = vect_image::triage::of_file(&image, Path::new(&slot.path))
        .map(|t| t.rows())
        .map_err(|why| why.to_string());
    Msg::Triage { image_id, rows }
}
