//! Проходы над SSA (спек §6). Каждый — функция от `&mut SsaFunc`: без
//! состояния, без базы, и оракул 2 проверяет каждый порознь и все вместе.
//! Единственное, что проход возвращает, — карта перенумерации у DCE: он
//! один выбрасывает значения.

mod conditions;
mod copies;
mod dce;

pub use conditions::fold_conditions;
pub use copies::propagate_copies;
pub use dce::eliminate_dead;
use vect_ir::{SsaFunc, ValueId};

/// Все проходы в порядке спека: копии → условия → DCE.
///
/// Свёртке условий нужны уже протянутые копии (`cond = Copy CF` у `jb`
/// становится чтением `IntLess`), а DCE после неё уберёт флаги, которые
/// свёртка перестала читать.
///
/// Возвращает карту перенумерации DCE (старый `ValueId` → новый, `None` у
/// удалённых): копии и свёртка значений не выбрасывают, так что номера до
/// `run_passes` — это номера до DCE.
pub fn run_passes(f: &mut SsaFunc) -> Vec<Option<ValueId>> {
    propagate_copies(f);
    fold_conditions(f);
    eliminate_dead(f)
}
