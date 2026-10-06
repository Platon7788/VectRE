//! Мемо слоя L2 (BD-11, `working_set`) — значения в [`Reclaim`] (MEM-2,
//! модуль `reclaim`): вытеснение salsa только отцепляет их, освобождает
//! поток-утилизатор.
//!
//! Публичные запросы (`vir_low`, `vir_ssa_raw`, `vir_ssa`, `frame`, `high`,
//! `structure`, `types`, `decompile`) — тонкие обёртки над этими мемо и
//! отдают `&T`; тела — функции `*_value` их модулей. Имена мемо — те же,
//! что у запросов: телеметрия (`take_executed`: `"high(…)"`) и журнал
//! пересчётов `vectre-mcp` их читают.

use vect_analysis::{LiftedFunc, SsaBuildError};
use vect_decomp::frame::Frame;
use vect_decomp::high::HighFunc;
use vect_decomp::{Decompiled, Partial, Structured};
use vect_ir::SsaFunc;
use vect_types::TypeStore;

use crate::queries::Function;
use crate::reclaim::Reclaim;
use crate::{Db, ImageInput};

/// `lru = 0` — вытеснение спит, пока хост не включит рабочий набор
/// ([`crate::Database::set_decomp_working_set`]).
#[salsa::tracked(returns(ref), lru = 0)]
pub(crate) fn vir_low<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<LiftedFunc> {
    Reclaim::new(crate::queries::vir_low_value(db, img, f))
}

#[salsa::tracked(returns(ref), lru = 0)]
pub(crate) fn vir_ssa_raw<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Result<SsaFunc, SsaBuildError>> {
    Reclaim::new(crate::queries::vir_ssa_raw_value(db, img, f))
}

#[salsa::tracked(returns(ref), lru = 0)]
pub(crate) fn vir_ssa<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Result<SsaFunc, SsaBuildError>> {
    Reclaim::new(crate::queries::vir_ssa_value(db, img, f))
}

#[salsa::tracked(returns(ref), lru = 0)]
pub(crate) fn frame<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Partial<Frame>> {
    Reclaim::new(crate::decomp_query::frame_value(db, img, f))
}

/// `lru = 1024` — как было: пакетные хосты держат тысячу последних.
#[salsa::tracked(returns(ref), lru = 1024)]
pub(crate) fn high<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Partial<HighFunc>> {
    Reclaim::new(crate::decomp_query::high_value(db, img, f))
}

#[salsa::tracked(returns(ref), lru = 1024)]
pub(crate) fn structure<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Partial<Structured>> {
    Reclaim::new(crate::decomp_query::structure_value(db, img, f))
}

#[salsa::tracked(returns(ref), lru = 1024)]
pub(crate) fn types<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Partial<TypeStore>> {
    Reclaim::new(crate::decomp_query::types_value(db, img, f))
}

#[salsa::tracked(returns(ref), lru = 1024)]
pub(crate) fn decompile<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Reclaim<Partial<Decompiled>> {
    Reclaim::new(crate::decomp_query::decompile_value(db, img, f))
}

/// Рабочий набор L2 ([`crate::Database::set_decomp_working_set`]):
/// `set_lru_capacity` salsa видна только в модуле запроса.
pub(crate) fn set_l2_capacity(db: &mut dyn Db, functions: usize) {
    vir_low::set_lru_capacity(db, functions);
    vir_ssa_raw::set_lru_capacity(db, functions);
    vir_ssa::set_lru_capacity(db, functions);
    frame::set_lru_capacity(db, functions);
    high::set_lru_capacity(db, functions);
    structure::set_lru_capacity(db, functions);
    types::set_lru_capacity(db, functions);
    decompile::set_lru_capacity(db, functions);
}
