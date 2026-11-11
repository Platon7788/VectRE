//! Снятие аргументов стека вызываемым (x86 `ret N`) — запросы, вынесенные
//! из [`crate::queries`] (там же и реэкспорт: пути `queries::stack_purge`,
//! `queries::call_purges` прежние).

use vect_analysis::{LiftedFunc, StackEffect, stack_effect as effect_of};
use vect_ir::{ImageHashMap, OpCode, Space};

use crate::cache::products::{CallPurges, StackPurge};
use crate::queries::{Function, functions, lift_of};
use crate::{Db, ImageInput};

/// Как `f` обходится со стеком вызывающего ([`vect_analysis::stack_effect`]):
/// `ret imm`, «не прочесть» или «строит кадр вызывающего» (`__EH_prolog3`).
///
/// L1, и Low строит **транзитно** ([`lift_of`], MEM-1a «L1 не читает L2»):
/// его спрашивают о каждом прямом вызываемом, и через мемо `vir_low` это
/// оставляло бы L2 всех вызываемых до вытеснения.
#[salsa::tracked(returns(copy))]
pub fn stack_effect<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> StackEffect {
    crate::cache::serve::<StackPurge>(db, img, f.entry(db), || effect_of(&lift_of(db, img, f)))
}

/// `ret imm` функции `f`: `imm`, если все её `Return` согласны, `Some(0)`
/// у простого `ret`; `None` — снятия нет ([`stack_effect`] не
/// [`StackEffect::Purge`]).
pub fn stack_purge<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Option<u32> {
    match stack_effect(db, img, f) {
        StackEffect::Purge(p) => Some(p),
        _ => None,
    }
}

/// Снятия аргументов вызываемыми по точкам вызова `f`: адрес `Call` с
/// константной целью из `functions` → [`stack_purge`] цели. Нули не
/// хранятся — таблица без записи и означает «только адрес возврата», и
/// у функции, все вызываемые которой `cdecl`, она пуста, как у x64 вообще.
/// Цель, которой нет среди `functions`, пропускается: у неё нет CFG, и
/// спрашивать её Low значило бы поднимать что попало.
///
/// L1, и Low своей функции строит транзитно ([`lift_of`], MEM-1a «L1 не
/// читает L2»). Это мемо — и **заслон**: `vir_ssa_raw` и транзитный конвейер
/// (`signature`, `call_facts`, `local_facts`, перепись SSA) читают таблицу
/// через него, а не через `purges_of` напрямую, — иначе каждый из них
/// зависел бы от `functions` сам, и патч, сдвинувший список функций без
/// смены снятий, пересчитывал бы их по всему образу
/// (`census_patch_test`).
#[salsa::tracked(returns(ref))]
pub fn call_purges<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> ImageHashMap<u64, u32> {
    crate::cache::serve::<CallPurges>(db, img, f.entry(db), || {
        purges_of(db, img, &lift_of(db, img, f))
    })
}

/// Вызовы функции по источнику их снятия стека — общая разметка для
/// `purges_of` и оракула вывода снятий (`purge_infer_gate`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeSites {
    /// Вызов → снятие по телу вызываемого в образе (`ret N`, в том числе 0).
    pub by_body: ImageHashMap<u64, u32>,
    /// Вызовы, чьего снятия по телу не узнать: импорт, регистр, цель вне
    /// `functions` или без согласного `ret N`.
    pub unknown: Vec<u64>,
    /// Вызовы функций, строящих кадр вызывающего ([`StackEffect::Reshapes`]):
    /// SP за ними из тела не выводится.
    pub reshaping: Vec<u64>,
}

/// Разметить вызовы Low `low` по [`PurgeSites`]. Проба alloca не входит ни
/// туда, ни туда: её сдвиг уже в Low (`lift_of`), её `ret` — не `ret N`.
pub fn purge_sites(db: &dyn Db, img: ImageInput, low: &LiftedFunc) -> PurgeSites {
    let found = functions(db, img);
    let mut sites = PurgeSites::default();
    for (id, op) in low.ir.ops() {
        let at = low.ir.addr_of(id);
        let target = match op.code {
            OpCode::Call => op.inputs.first().filter(|t| t.space == Space::Const),
            OpCode::CallInd => {
                sites.unknown.push(at);
                continue;
            }
            _ => continue,
        };
        let Some(target) = target else { continue };
        if crate::crt_query::is_sp_shift_target(db, img, target.offset) {
            continue;
        }
        let effect = (found.binary_search(&target.offset).is_ok())
            .then(|| stack_effect(db, img, Function::new(db, target.offset)));
        match effect {
            Some(StackEffect::Purge(p)) => {
                sites.by_body.insert(at, p);
            }
            Some(StackEffect::Reshapes) => sites.reshaping.push(at),
            Some(StackEffect::Unknown) | None => sites.unknown.push(at),
        }
    }
    sites
}

/// Таблица [`call_purges`] по готовому Low `low` — общая с транзитным
/// конвейером (MEM-1a), который строит Low сам.
fn purges_of(db: &dyn Db, img: ImageInput, low: &LiftedFunc) -> ImageHashMap<u64, u32> {
    let sites = purge_sites(db, img, low);
    let mut purges: ImageHashMap<u64, u32> =
        sites.by_body.into_iter().filter(|&(_, p)| p != 0).collect();
    // x86: снятие остальных — из баланса стека самой функции
    // (`vect_analysis::infer_call_purges`). Берутся только доказанные: догадка
    // по месту вызова, которую не задают ни уравнения, ни очистка за вызовом,
    // остаётся «неизвестно» (0, как раньше) — неверный SP хуже честного
    // «смещение потеряно» (замер `purge_infer_gate`).
    if let Some(inferred) =
        vect_analysis::infer_call_purges(low, &purges, &sites.unknown, &sites.reshaping)
    {
        purges.extend(inferred.proven_purges().filter(|&(_, p)| p != 0));
    }
    purges
}
