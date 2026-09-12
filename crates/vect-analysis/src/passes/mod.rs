//! Проходы над SSA (спек §6). Каждый — функция `fn(&mut SsaFunc)`: без
//! состояния, без базы, и оракул 2 проверяет каждый порознь и все вместе.

mod conditions;
mod copies;
mod dce;

pub use conditions::fold_conditions;
pub use copies::propagate_copies;
pub use dce::eliminate_dead;
use vect_ir::SsaFunc;

/// Все проходы в порядке спека: копии → условия → DCE.
///
/// Свёртке условий нужны уже протянутые копии (`cond = Copy CF` у `jb`
/// становится чтением `IntLess`), а DCE после неё уберёт флаги, которые
/// свёртка перестала читать.
pub fn run_passes(f: &mut SsaFunc) {
    propagate_copies(f);
    fold_conditions(f);
    eliminate_dead(f);
}
