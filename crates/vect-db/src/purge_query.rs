//! Снятие аргументов стека вызываемым (x86 `ret N`) — запросы, вынесенные
//! из [`crate::queries`] (там же и реэкспорт: пути `queries::stack_purge`,
//! `queries::call_purges` прежние).

use vect_analysis::{
    LiftedFunc, OwnExits, OwnRets, StackEffect, inherit_effect, own_exits as exits_of,
};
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
/// Хвостовой переход `jmp g` снимает столько же, сколько `g` (у экспорта
/// соседнего модуля — сколько объявляет его имя, N3): снятие
/// наследуется по цепочке хвостов ([`vect_analysis::inherit_effect`]) —
/// по [`own_exits`] звеньев, не по `stack_effect` их самих, так что петля
/// хвостов (`f → g → f`) — не цикл запросов.
#[salsa::tracked(returns(copy))]
pub fn stack_effect<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> StackEffect {
    let entry = f.entry(db);
    crate::cache::serve::<StackPurge>(db, img, entry, || {
        let found = functions(db, img);
        inherit_effect(entry, &|g| {
            if g == entry || found.binary_search(&g).is_ok() {
                return Some(own_exits(db, img, Function::new(db, g)).clone());
            }
            // N3: a tail into a neighbour's export frees what its name
            // declares.
            neighbour_purge(db, img, g)
                .map(|p| OwnExits { rets: vect_analysis::OwnRets::Purge(p), tails: Vec::new() })
        })
    })
}

/// Свои выходы `f` ([`vect_analysis::own_exits`]): снятие по её `ret` и
/// цели её хвостовых переходов — звено цепочки [`stack_effect`]. L1, Low
/// транзитно ([`lift_of`], MEM-1a).
#[salsa::tracked(returns(ref))]
pub fn own_exits<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> OwnExits {
    if crate::crt_query::frame_call_effects(db, img).contains_key(&f.entry(db)) {
        let rets = if img.code_patched(db) { OwnRets::OpaqueFrame } else { OwnRets::Reshapes };
        return OwnExits { rets, tails: Vec::new() };
    }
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
    /// N3: direct calls of a neighbour module's export (`crate::outside`)
    /// whose name declares the purge. The site can contradict it
    /// ([`neighbour_conflicts`]): then the call's purge is unknown.
    pub by_neighbour: ImageHashMap<u64, u32>,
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
    let frame_calls = crate::crt_query::frame_call_effects(db, img);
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
        if frame_calls.contains_key(&target.offset) {
            // Modeled sites already changed SP after the return-address pop.
            // For an inapplicable (e.g. patched) certificate, do not infer an ABI purge.
            let after = ops[i + 1..].iter().take_while(|(addr, _)| *addr == at).map(|&(_, op)| op);
            if !vect_analysis::has_frame_return(after) {
                sites.reshaping.push(at);
            }
            continue;
        }
        let effect = (found.binary_search(&target.offset).is_ok())
            .then(|| stack_effect(db, img, Function::new(db, target.offset)));
        match effect {
            Some(StackEffect::Purge(p)) => {
                sites.by_body.insert(at, p);
            }
            Some(StackEffect::Reshapes) => sites.reshaping.push(at),
            None if let Some(p) = neighbour_purge(db, img, target.offset) => {
                sites.by_neighbour.insert(at, p);
            }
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

/// The purge a neighbour's export at `target` declares (x86).
fn neighbour_purge(db: &dyn Db, img: ImageInput, target: u64) -> Option<u32> {
    crate::outside(db, img, target)?.purge
}

/// N3: calls of `f` to a neighbour's export whose site contradicts the purge
/// its name declares — by ascending address. A name can lie (a patched or
/// hooked export, folded code): the call keeps the name and loses the
/// declaration, and the function is marked (`crate::decomp_query`).
///
/// The evidence is the stack balance of `f` itself
/// ([`vect_analysis::infer_call_purges`]) with every neighbour's purge
/// unknown: one it proves (the equations fix it, or an `add esp` right after
/// the call) other than the declared one is a contradiction. A purge the
/// balance leaves open is no evidence either way. L1: Low transient
/// ([`lift_of`]), and only for a function that calls a neighbour.
#[salsa::tracked(returns(ref))]
pub fn neighbour_conflicts<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<u64> {
    if img.parsed(db).neighbours().is_empty()
        || !crate::call_sites(db, img, f)
            .iter()
            .any(|&(_, target)| neighbour_purge(db, img, target).is_some())
    {
        return Vec::new();
    }
    let low = lift_of(db, img, f);
    conflicts_of(&low, &purge_sites(db, img, &low))
}

/// [`neighbour_conflicts`] over a lifted function and its sites.
fn conflicts_of(low: &LiftedFunc, sites: &PurgeSites) -> Vec<u64> {
    if sites.by_neighbour.is_empty() {
        return Vec::new();
    }
    let known: ImageHashMap<u64, u32> = sites
        .by_body
        .iter()
        .chain(&sites.by_name)
        .map(|(&a, &p)| (a, p))
        .filter(|&(_, p)| p != 0)
        .collect();
    let mut unknown: Vec<u64> =
        sites.unknown.iter().chain(sites.by_neighbour.keys()).copied().collect();
    unknown.sort_unstable();
    let Some(inferred) = vect_analysis::infer_call_purges(low, &known, &unknown, &sites.reshaping)
    else {
        return Vec::new();
    };
    let mut out: Vec<u64> = inferred
        .proven_purges()
        .filter(|(at, p)| sites.by_neighbour.get(at).is_some_and(|declared| declared != p))
        .map(|(at, _)| at)
        .collect();
    out.sort_unstable();
    out
}

/// Таблица [`call_purges`] по готовому Low `low` — общая с транзитным
/// конвейером (MEM-1a), который строит Low сам.
fn purges_of(db: &dyn Db, img: ImageInput, low: &LiftedFunc) -> ImageHashMap<u64, u32> {
    let mut sites = purge_sites(db, img, low);
    // A neighbour's declaration its own site contradicts is no purge: the
    // call's is as unknown as any other's.
    for at in conflicts_of(low, &sites) {
        sites.by_neighbour.remove(&at);
        sites.unknown.push(at);
    }
    sites.unknown.sort_unstable();
    let mut purges: ImageHashMap<u64, u32> = sites
        .by_body
        .into_iter()
        .chain(sites.by_name)
        .chain(sites.by_neighbour)
        .filter(|&(_, p)| p != 0)
        .collect();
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
