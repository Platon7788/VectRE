//! Помощники CRT образа (rdex R22, FACTS 28) и узкие факты из них — F30c.
//!
//! [`crt_helpers`] — ответ rdex целиком, один на образ: роли, тела,
//! эффекты, кандидаты с отказами. Конвейер читает не его, а [`crt_facts`] —
//! продукт кэша анализа (`crt_facts`): ответ rdex стоит карты функций
//! (секунды на большом образе, R39), а переоткрытие с кэшем её не ждёт
//! (как `rdex_names`, CAS-1b). Из него — заслоны с равенством, чтобы смена
//! несущественной части ответа (кандидат, число якорей) не пересчитывала
//! подъём всего образа:
//!
//! - [`call_sp_effects`] — x86-пробы alloca (`AllocaProbe`,
//!   `AllocaProbeAligned`): вызов опускает `esp` на `eax` и выравнивает
//!   (контракт rdex `SpEffect::DownByRegister`). Читает [`crate::queries`]
//!   при подъёме (`lift_of`): операции сдвига ставятся перед вызовом
//!   ([`vect_analysis::apply_call_sp_effects`]). На x64 проба стека
//!   сбалансирована (`sub rsp, rax` идёт за ней), и таблица пуста — rdex
//!   там не спрашивается вовсе.
//! - [`crt_noreturn`] — тела отчёта о сбое /GS (`ReportGsFailure`), чей
//!   невозврат rdex **наблюдал** на прогонах (`HelperExit::NoReturnObserved`).
//!   `Unresolved` (проверка `IsProcessorFeaturePresent`, путь `FALSE` не
//!   пройден) — не факт невозврата: такую функцию решает наша неподвижная
//!   точка, как любую.
//! - x86 functions that take their operands on the x87 stack (`_ftol2`,
//!   `_CIpow`): the lift writes a call of one as the operation
//!   ([`crate::x87_query`]). A refuted role is not used.
//! - тела помощников — затравки обнаружения (`crt_bodies`, источник
//!   `crt_helper`).
//!
//! Эффект берётся только через `Effect::usable_abi`: опровергнутый
//! (`Effect::Refuted`) — вызов остаётся обычным, неизвестным.

use std::sync::Arc;

use rdex::facts::{
    CrtHelperKind, CrtHelpers, FrameEffect, HelperBody, HelperExit, MismatchPath, SpEffect,
    X87Effect, X87Role,
};
// rdex names it `CxxContext`; ours below owns it with the helpers it borrows.
use rdex::facts::CxxContext as RdexCxxContext;
use rdex::facts::ModuleInfo;
use vect_analysis::{CallSpEffects, FrameCallEffect, SpShift};
use vect_ir::ImageHashMap;

use crate::{Db, ImageInput};

/// Помощники CRT PE-файла: `None` — дамп или нет карты функций. Символы —
/// принятого PDB ([`crate::pdb_function_symbols`]), если он есть.
///
/// Без равенства (`no_eq`): у ответа rdex нет `PartialEq`; узкие заслоны
/// ниже — с ним.
#[salsa::tracked(returns(ref), no_eq)]
pub fn crt_helpers(db: &dyn Db, img: ImageInput) -> Option<Arc<CrtHelpers>> {
    let map = crate::function_map(db, img).clone()?;
    let image = img.parsed(db);
    let symbols: Vec<(u64, String)> =
        crate::pdb_function_symbols(db, img).iter().map(|f| (f.addr, f.name.clone())).collect();
    crate::cancel::rdex(db, |cancel| image.crt_helpers(&map, &symbols, cancel)).map(Arc::new)
}

self_cell::self_cell!(
    /// The C++ EH reading context of an image (rdex `CxxContext`,
    /// EH-FLOW E.3–E.6): its imports, read once, joined with the image's
    /// measured CRT helpers ([`crt_helpers`]), which it borrows.
    pub struct CxxContext {
        owner: Option<Arc<CrtHelpers>>,
        #[covariant]
        dependent: RdexCxxContext,
    }
);

/// [`CxxContext`] of an x86 PE file, once per image; `None` for x64 and dumps
/// without a PE. A PE file taken from a dump folder is read in its process
/// (rdex `with_process`, EH-FLOW E.9): a direct call to the process's
/// `kernel32!RaiseException` (a protector's bound import) is a raise too.
/// The modules and their export tables are the folder's neighbours
/// ([`vect_image::Neighbours`]), read once with the image.
#[salsa::tracked(returns(ref), no_eq)]
pub fn cxx_context(db: &dyn Db, img: ImageInput) -> Option<Arc<CxxContext>> {
    let image = img.parsed(db);
    let pe = image.pe().filter(|pe| !pe.is_64_bit())?;
    let helpers = crt_helpers(db, img).clone();
    let neighbours = image.neighbours();
    Some(Arc::new(CxxContext::new(helpers, |helpers| {
        let context = RdexCxxContext::new(pe, helpers.as_deref());
        if neighbours.is_empty() {
            return context;
        }
        let modules: Vec<ModuleInfo> = neighbours
            .modules()
            .iter()
            .map(|m| ModuleInfo {
                name: m.name.clone(),
                base_address: m.base,
                size: m.size,
                path: Some(m.name.clone()),
            })
            .collect();
        let exports_of = |base: u64| {
            let m = neighbours.modules().iter().find(|m| m.base == base)?;
            (!m.table().is_empty()).then(|| m.table().to_vec())
        };
        context.with_process(&modules, &exports_of)
    })))
}

/// Сдвиг стека вызовом пробы: `(цель, регистр, выравнивание)` — цель
/// прямого вызова или ячейка импорта.
pub type CrtShift = (u64, u8, Option<u8>);

/// Что конвейер берёт из помощников CRT образа (модульный комментарий).
/// Все списки по возрастанию — форма хранения однозначна.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CrtFacts {
    /// Пробы alloca со сдвигом на регистр: тело и переходники (прямой
    /// `call`). Только x86.
    pub direct: Vec<CrtShift>,
    /// То же через ячейку импорта (`call [slot]`).
    pub slots: Vec<CrtShift>,
    /// x86 SEH helper bodies with observed normal-return frame effects.
    pub frames: Vec<(u64, FrameCallEffect)>,
    /// x87 helpers: the address of the body, a thunk or an import slot, what
    /// it computes ([`vect_lift::x86::X87Helper::new`]), whether runs showed it.
    pub x87: Vec<(u64, String, bool)>,
    /// The same for import slots.
    pub x87_slots: Vec<(u64, String, bool)>,
    /// Начала тел отчёта о сбое /GS с наблюдённым невозвратом: прямые
    /// помощники и цели ветви несовпадения проверки куки.
    pub noreturn: Vec<u64>,
    /// Тела помощников в образе и цели ветви несовпадения — затравки
    /// обнаружения.
    pub bodies: Vec<u64>,
}

/// Факты помощников CRT образа ([`CrtFacts`]). Продукт кэша анализа: у
/// переоткрытия с кэшем ни ответ rdex, ни карта функций не строятся.
#[salsa::tracked(returns(ref))]
pub fn crt_facts(db: &dyn Db, img: ImageInput) -> CrtFacts {
    crate::cache::serve::<crate::cache::products::CrtFactsOf>(db, img, 0, || {
        crt_facts_compute(db, img)
    })
}

/// Сдвиг стека вызовом помощника `kind` с эффектом `sp`, если это проба
/// alloca со сдвигом на регистр.
fn shift_of(kind: &CrtHelperKind, sp: SpEffect) -> Option<SpShift> {
    if !matches!(kind, CrtHelperKind::AllocaProbe | CrtHelperKind::AllocaProbeAligned { .. }) {
        return None;
    }
    match sp {
        SpEffect::DownByRegister { register, align } => Some(SpShift { register, align }),
        _ => None,
    }
}

/// What an x87 helper computes, and whether its runs showed all of it.
fn x87_role(role: X87Role, effect: &X87Effect) -> Option<(String, bool)> {
    let seen = match effect {
        X87Effect::Observed(seen) => Some(seen),
        X87Effect::Refuted { .. } => return None,
        _ => None,
    };
    match role {
        X87Role::ToInteger { bits, signed } => {
            // What `cvttsd2si` gives for a NaN and out of range.
            let indefinite = Some(1u64 << (bits - 1));
            let same = seen.is_some_and(|s| s.nan == indefinite && s.overflow == indefinite);
            let sign = if signed { "" } else { "u" };
            Some((format!("{sign}int{bits}"), same && signed))
        }
        X87Role::Math(function) => Some((format!("{function:?}").to_lowercase(), seen.is_some())),
        _ => None,
    }
}

fn sorted<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v.dedup();
    v
}

/// Тело [`crt_facts`] — без кэша (самопроверка зовёт его напрямую).
pub(crate) fn crt_facts_compute(db: &dyn Db, img: ImageInput) -> CrtFacts {
    let Some(helpers) = crt_helpers(db, img) else { return CrtFacts::default() };
    let image = img.parsed(db);
    let base = image.base();
    // На x64 проба сбалансирована — сдвигов нет (модульный комментарий).
    let x86 = image.bits() != 64;
    let at = |rva: u32| base + u64::from(rva);
    let observed = |exit: &HelperExit| matches!(exit, HelperExit::NoReturnObserved { .. });
    let mut out = CrtFacts::default();
    for h in &helpers.helpers {
        // Роль решена rdex (имя, якорь с сертификатом); для начала функции
        // эффект не важен: опровергнутое тело — тоже функция. Переходники
        // не сеются — их находит обход.
        if let HelperBody::InImage { rva, .. } = &h.body {
            out.bodies.push(at(*rva));
        }
        let Some(abi) = h.effect.usable_abi() else { continue };
        if let Some(s) = shift_of(&h.kind, abi.sp).filter(|_| x86) {
            match &h.body {
                HelperBody::InImage { rva, thunks } => {
                    for t in std::iter::once(rva).chain(thunks) {
                        out.direct.push((at(*t), s.register, s.align));
                    }
                }
                HelperBody::Imported { slot_rva, .. } => {
                    out.slots.push((at(*slot_rva), s.register, s.align));
                }
                _ => {}
            }
        }
        if let (CrtHelperKind::ReportGsFailure, HelperBody::InImage { rva, .. }) =
            (&h.kind, &h.body)
            && observed(&abi.exit)
        {
            out.noreturn.push(at(*rva));
        }
        // Отчёт о сбое /GS, к которому ведёт только `jmp` проверки куки:
        // обход по вызовам его функцией не назовёт.
        if let HelperExit::ReturnsUnlessCookieMismatch {
            on_mismatch: MismatchPath::TransfersTo { rva, report, .. },
            ..
        } = &abi.exit
        {
            out.bodies.push(at(*rva));
            if report.effect.usable_abi().is_some_and(|a| observed(&a.exit)) {
                out.noreturn.push(at(*rva));
            }
        }
    }
    for h in &helpers.x87 {
        let Some((what, proven)) = x87_role(h.role, &h.effect) else { continue };
        match &h.body {
            HelperBody::InImage { rva, thunks } => {
                let all = std::iter::once(rva).chain(thunks);
                out.x87.extend(all.map(|t| (at(*t), what.clone(), proven)));
            }
            HelperBody::Imported { slot_rva, .. } => {
                out.x87_slots.push((at(*slot_rva), what, proven));
            }
            _ => {}
        }
    }
    if x86 {
        for h in &helpers.frames {
            let effect = match &h.effect {
                FrameEffect::Enter(v) => FrameCallEffect::Enter {
                    ebp: v.ebp,
                    esp: v.esp,
                    locals: v.locals,
                    saved: v.saved.clone(),
                    clobbered: v.clobbered.0,
                },
                FrameEffect::Leave { restored, clobbered, .. } => {
                    FrameCallEffect::Leave { restored: restored.clone(), clobbered: clobbered.0 }
                }
                _ => continue,
            };
            out.frames.push((at(h.rva), effect));
        }
        out.frames.sort_unstable_by_key(|(va, _)| *va);
    }
    CrtFacts {
        x87: sorted(out.x87),
        x87_slots: sorted(out.x87_slots),
        direct: sorted(out.direct),
        slots: sorted(out.slots),
        frames: out.frames,
        noreturn: sorted(out.noreturn),
        bodies: sorted(out.bodies),
    }
}

/// Direct caller-frame helpers, deliberately distinct from ordinary ABI purges.
#[salsa::tracked(returns(ref))]
pub(crate) fn frame_call_effects(
    db: &dyn Db,
    img: ImageInput,
) -> ImageHashMap<u64, FrameCallEffect> {
    if img.parsed(db).bits() != 32 {
        return ImageHashMap::default();
    }
    crt_facts(db, img).frames.iter().cloned().collect()
}

pub(crate) fn with_frame_calls(
    db: &dyn Db,
    img: ImageInput,
    low: vect_analysis::LiftedFunc,
) -> vect_analysis::LiftedFunc {
    let effects = frame_call_effects(db, img);
    if effects.is_empty()
        || !low.ir.ops().any(|(_, op)| {
            op.code == vect_ir::OpCode::Call
                && op.inputs.first().is_some_and(|target| {
                    target.space == vect_ir::Space::Const && effects.contains_key(&target.offset)
                })
        })
    {
        return low;
    }
    // The observation may depend on callees, branches and image data;
    // the immutable PE certificate cannot attest a patched code image.
    vect_analysis::apply_frame_calls(low, effects, !img.code_patched(db))
}

/// Цели вызовов со сдвигом стека — x86-пробы alloca с годным эффектом:
/// тело и его переходники (прямой `call`), ячейка импорта (`call [slot]`).
/// x64 — пусто без вопроса rdex (модульный комментарий).
#[salsa::tracked(returns(ref))]
pub fn call_sp_effects(db: &dyn Db, img: ImageInput) -> CallSpEffects {
    if img.parsed(db).bits() == 64 {
        return CallSpEffects::default();
    }
    let facts = crt_facts(db, img);
    let table = |v: &[CrtShift]| {
        v.iter().map(|&(a, register, align)| (a, SpShift { register, align })).collect()
    };
    CallSpEffects { direct: table(&facts.direct), slots: table(&facts.slots) }
}

/// Начала тел отчёта о сбое /GS с наблюдённым невозвратом, по
/// возрастанию (модульный комментарий).
pub fn crt_noreturn(db: &dyn Db, img: ImageInput) -> &[u64] {
    &crt_facts(db, img).noreturn
}

/// Проба alloca ли цель `target` прямого вызова — её снятие аргументов не
/// спрашивается (сдвиг уже в Low, `ret` пробы не `ret N`).
pub(crate) fn is_sp_shift_target(db: &dyn Db, img: ImageInput, target: u64) -> bool {
    call_sp_effects(db, img).direct.contains_key(&target)
}

/// Тела помощников CRT в образе — затравки обнаружения (`seed_sets`,
/// источник `crt_helper`), по возрастанию.
pub(crate) fn crt_bodies(db: &dyn Db, img: ImageInput) -> &[u64] {
    &crt_facts(db, img).bodies
}
