//! Запросы по образу, а не по функции: импорты (строки — `strings_query`).
//!
//! Читают только `ImageInput.parsed` — вход `HIGH`, — и потому после патча
//! даже не перепроверяются: патч меняет страницы кода, а не образ.

pub use vect_image::Import;

use crate::{Db, ImageInput};

/// Импорты образа по возрастанию адреса IAT — `Image::imports`.
#[salsa::tracked(returns(ref))]
pub fn imports(db: &dyn Db, img: ImageInput) -> Vec<Import> {
    let _prof = prof_core::profile_scope!("db::imports", category = "db");
    img.parsed(db).imports_slice().to_vec()
}
