//! Проходы над SSA (спек §6). Каждый — функция `fn(&mut SsaFunc)`: без
//! состояния, без базы, и оракул 2 проверяет каждый порознь и все вместе.

mod copies;
mod dce;

pub use copies::propagate_copies;
pub use dce::eliminate_dead;
use vect_ir::SsaFunc;

/// Все проходы в порядке спека: копии → условия → DCE.
///
/// Свёртка условий (`fold_conditions`, задача 7) встанет между протяжкой
/// копий и DCE: ей нужны уже протянутые копии (`cond = Copy CF` у `jb`
/// становится чтением `IntLess`), а DCE после неё уберёт флаги, которые
/// свёртка перестала читать.
pub fn run_passes(f: &mut SsaFunc) {
    propagate_copies(f);
    eliminate_dead(f);
}
