//! Кучи захваченного процесса как запрос (rdex K1, фасад 17; F17).
//!
//! [`dump_heaps`] — обход куч дампа ([`vect_image::Image::dump_heaps`]),
//! один на образ: `parsed` неизменяем (`Durability::HIGH`), патчи живут в
//! страницах и кучам процесса не указ, так что memo живёт, пока открыт
//! образ, и его делят все клоны базы — вкладка GUI и агент MCP — через
//! `Arc`. Отменяемо (R8, `crate::cancel`): проба задания, локальная отмена
//! salsa, ожидающая запись; отказ — отмена запроса без memo.
//!
//! **Когда обходится.** Не при открытии: открытие его не ждёт. В GUI — в
//! фоне сразу после открытия, когда задание первого чанка листинга строит
//! баннер ([`crate::image_diagnostics`] у дампа добавляет строки отказов
//! обхода, [`vect_image::heap_diagnostics`]): тот же поток, что уже обходит
//! релокации модулей дампа ради баннера (`pointer_relocations`, сотни мс на
//! msedge), с той же пробой вкладки. Сам обход — 7–25 мс release на дампах
//! владельца в 1,3 ГБ (замер rdex; наш — в чекпойнте F17). У `vectre-mcp` —
//! лениво, при первом `heaps`.

use vect_image::HeapWalk;

use crate::{Db, ImageInput};

/// Кучи образа: PE — [`HeapWalk::NotADump`], дамп — ответ обхода rdex
/// (кучи, отказы, заметки). Отмена — отмена запроса (`crate::cancel`).
#[salsa::tracked(returns(ref))]
pub fn dump_heaps(db: &dyn Db, img: ImageInput) -> HeapWalk {
    let _prof = prof_core::profile_scope!("db::dump_heaps");
    crate::cancel::rdex(db, |cancel| img.parsed(db).dump_heaps(cancel))
}
