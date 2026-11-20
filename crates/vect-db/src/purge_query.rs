//! Снятие аргументов стека вызываемым (x86 `ret N`) — запросы, вынесенные
//! из [`crate::queries`] (там же и реэкспорт: пути `queries::stack_purge`,
//! `queries::call_purges` прежние).

use vect_analysis::{LiftedFunc, OwnExits, StackEffect, inherit_effect, own_exits as exits_of};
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
///
/// Хвостовой переход `jmp g` снимает столько же, сколько `g`: снятие
/// наследуется по цепочке хвостов ([`vect_analysis::inherit_effect`]) —
/// по [`own_exits`] звеньев, не по `stack_effect` их самих, так что петля
/// хвостов (`f → g → f`) — не цикл запросов.
#[salsa::tracked(returns(copy))]
pub fn stack_effect<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> StackEffect {
    let entry = f.entry(db);
    crate::cache::serve::<StackPurge>(db, img, entry, || {
        let found = functions(db, img);
        inherit_effect(entry, &|g| {
            (g == entry || found.binary_search(&g).is_ok())
                .then(|| own_exits(db, img, Function::new(db, g)).clone())
        })
    })
}

/// Свои выходы `f` ([`vect_analysis::own_exits`]): снятие по её `ret` и
/// цели её хвостовых переходов — звено цепочки [`stack_effect`]. L1, Low
/// транзитно ([`lift_of`], MEM-1a).
#[salsa::tracked(returns(ref))]
pub fn own_exits<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> OwnExits {
    let g = crate::queries::cfg(db, img, f);
    let starts = |a: u64| g.block_at(a).is_some_and(|id| g.block(id).start == a);
    exits_of(&lift_of(db, img, f), &starts)
}

/// Снятие кадра без своих `Return`, сбалансированного одними хвостами (все
/// с SP входа): снятие цели, унаследованное по цепочке хвостов
/// ([`stack_effect`]). Кадр сам хвостам снятия не даёт
/// ([`vect_decomp::frame::Frame::purge`]), а сигнатура берёт из него
/// снятие, соглашение и число стековых параметров: `stdcall`-переходник
/// `mov [esp+0Ch], 5; jmp g` (`g`: `ret 0Ch`) выходил `cdecl` со снятием 0,
/// тогда как точки вызова его снимали 12 ([`call_purges`]). Своё снятие
/// кадра (есть `Return`) не трогается.
pub(crate) fn inherit_tail_purge<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    frame: &mut vect_decomp::frame::Frame,
) {
    if frame.purge.is_some() || !frame.returns.is_empty() || frame.tails.is_empty() {
        return;
    }
    if !frame.balanced {
        return;
    }
    if let StackEffect::Purge(p) = stack_effect(db, img, f) {
        frame.purge = Some(p);
    }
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
    /// Вызов импорта → снятие по его декорированному имени (`__thiscall`
    /// с параметрами по имени MSVC, `_Name@N`): тела нет, но объявление,
    /// которое видел компилятор, названо (`crate::import_purge`).
    pub by_name: ImageHashMap<u64, u32>,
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
    let x86 = low.bits == 32;
    let ops: Vec<(u64, &vect_ir::Op)> =
        low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    for (i, &(at, op)) in ops.iter().enumerate() {
        let target = match op.code {
            OpCode::Call => op.inputs.first().filter(|t| t.space == Space::Const),
            OpCode::CallInd => {
                // `call [slot]` through the import table: the import's name.
                let insn: Vec<&vect_ir::Op> =
                    ops[..i].iter().rev().take_while(|(a, _)| *a == at).map(|&(_, o)| o).collect();
                match x86.then(|| slot_of(&insn, op)).flatten().and_then(|s| named(db, img, s)) {
                    Some(p) => {
                        sites.by_name.insert(at, p);
                    }
                    None => sites.unknown.push(at),
                }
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
            Some(StackEffect::Unknown) | None => {
                // `call thunk` where the thunk is `jmp [slot]`.
                match x86.then(|| thunk_slot(db, img, target.offset)).flatten() {
                    Some(p) => {
                        sites.by_name.insert(at, p);
                    }
                    None => sites.unknown.push(at),
                }
            }
        }
    }
    sites
}

/// The constant cell an indirect call loads its target from, within the
/// call instruction's own operations `insn` (`call dword [disp32]`).
fn slot_of(insn: &[&vect_ir::Op], call: &vect_ir::Op) -> Option<u64> {
    let via = *call.inputs.first()?;
    let addr = insn
        .iter()
        .find(|o| o.code == OpCode::Load && o.output == Some(via))?
        .inputs
        .first()
        .copied()?;
    if addr.space == Space::Const {
        return Some(addr.offset);
    }
    insn.iter()
        .find(|o| o.output == Some(addr) && o.code == OpCode::Copy)
        .and_then(|o| o.inputs.first())
        .filter(|c| c.space == Space::Const)
        .map(|c| c.offset)
}

/// The purge of the import named by the IAT cell `slot`.
fn named(db: &dyn Db, img: ImageInput, slot: u64) -> Option<u32> {
    let token = crate::iat_query::iat_name(db, img, slot).ok()?.token;
    let name = token.rsplit_once('!').map_or(token.as_str(), |(_, n)| n);
    crate::import_purge::import_purge(name)
}

/// A thunk `jmp dword [slot]` (`FF 25 disp32`) at `addr`: its import's purge.
fn thunk_slot(db: &dyn Db, img: ImageInput, addr: u64) -> Option<u32> {
    let bytes = img.parsed(db).bytes_at(addr, 6)?;
    match bytes.as_ref() {
        [0xFF, 0x25, a, b, c, d] => named(db, img, u64::from(u32::from_le_bytes([*a, *b, *c, *d]))),
        _ => None,
    }
}

/// Таблица [`call_purges`] по готовому Low `low` — общая с транзитным
/// конвейером (MEM-1a), который строит Low сам.
fn purges_of(db: &dyn Db, img: ImageInput, low: &LiftedFunc) -> ImageHashMap<u64, u32> {
    let sites = purge_sites(db, img, low);
    let mut purges: ImageHashMap<u64, u32> =
        sites.by_body.into_iter().chain(sites.by_name).filter(|&(_, p)| p != 0).collect();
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
