//! SSA одной функции — как её видит человек, и перепись SSA по образу —
//! запросом.
//!
//! Перепись — сумма (рулинг R5): [`ssa_verdict`] — запрос по функции, всё
//! дорогое (проходы, сравнение на состояниях) лежит в нём и после патча
//! исполняется заново только у функций, чьи страницы тронуты; [`ssa_census`]
//! лишь складывает вердикты по `functions` — дешёвый обход мемо. Единица
//! инвалидации — функция, как у всех запросов по образу (спек §5).
//!
//! Вердикт строит Low и SSA до проходов транзитно (MEM-1a: тем же кодом,
//! что `vir_low` и `vir_ssa_raw`, но без мемо L2 — перепись идёт по всем
//! функциям), а проходы гоняет сам: рулингу R11 нужны версии на выходах блоков *до* проходов и карта
//! перенумерации от `run_passes`, а `vir_ssa` отдаёт только SSA после
//! проходов — карту он выбрасывает, и хранить её ради одной переписи в
//! каждом мемо всех потребителей не по размеру. Цена — проходы по функции
//! исполняются дважды, когда нужны и `vir_ssa`, и вердикт (оракул кэша);
//! числа от этого не меняются.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use vect_analysis::oracle2::{Outcome, compare_one};
use vect_analysis::{FlagMetrics, LiftedFunc, flag_metrics, run_passes};
use vect_ir::{Location, OpCode, Space, SsaFunc, ValueId, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::{clobber, states};

use crate::decomp_query::transient::transient_raw;
use crate::queries::{Function, functions, image_map};
use crate::{Db, ImageInput};

/// Текст подкоманды `ssa`: функция через `Display`, затем расшифровка
/// интринсиков и строка метрик флагов.
///
/// `vect-ir` печатает `INTRINSIC#n` — номер без имени, потому что имя знает
/// только лифтер. Расшифровка — легендой в конце, а не заменой в строках:
/// строка операции остаётся ровно той, что печатает `Display`, и её можно
/// искать в выводе по тому же тексту, что и в тестах `vect-ir`.
pub fn render_ssa(lifted: &LiftedFunc, ssa: &SsaFunc) -> String {
    let mut out = ssa.to_string();

    let ids: BTreeSet<u32> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .filter_map(|op| match op.code {
            OpCode::Intrinsic(id) => Some(id.0),
            _ => None,
        })
        .collect();
    if !ids.is_empty() {
        out.push_str("интринсики:\n");
        for n in ids {
            let name = X86Lifter::intrinsic_name(vect_ir::IntrinsicId(n))
                .unwrap_or_else(|| "?".to_owned());
            let _ = writeln!(out, "  INTRINSIC#{n} = {name}");
        }
    }

    let m = flag_metrics(&lifted.ir, ssa);
    let removed = m.low_flag_ops.saturating_sub(m.ssa_flag_ops);
    let _ = writeln!(
        out,
        "флаговых операций: в Low {}, в SSA {} (удалено {removed}, {:.1}%), чтений флагов {}",
        m.low_flag_ops,
        m.ssa_flag_ops,
        100.0 * removed as f64 / m.low_flag_ops.max(1) as f64,
        m.ssa_flag_reads
    );
    out
}

/// Перепись SSA по образу: спек A3 §2.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SsaCensus {
    pub functions: usize,
    /// Поднятых целиком — без отказов лифтера.
    pub complete: usize,
    /// Согласных на всех состояниях.
    pub same: usize,
    /// Согласных по отказу хотя бы на одном состоянии и ни на одном не
    /// разошедшихся.
    pub same_error: usize,
    /// Разошедшиеся: адрес функции и первое расхождение. Обязан быть пуст.
    pub diverged: Vec<(u64, String)>,
    /// Функции, где DCE удалил версию регистра, достигавшую вызова в блоке
    /// слияния от одного из предшественников (рулинг R11,
    /// [`call_merge_liveness_holds`]): адрес и первое нарушение. Обязан
    /// быть пуст — и, в отличие от `diverged`, не зависит от того, какие
    /// дороги исполнили состояния.
    pub liveness_violations: Vec<(u64, String)>,
    /// Метрики флагов, сложенные по всем функциям, у которых SSA построена.
    pub flags: FlagMetrics,
    /// Сколько состояний прогнано на функцию.
    pub states: usize,
    /// Чем отказали согласные по отказу — по первому отказу функции, без
    /// адреса и номера интринсика: спек §9 просит долю функций, проверенных
    /// лишь до интринсика, и без этой таблицы её не назвать.
    pub error_reasons: BTreeMap<String, usize>,
    /// Почему функция не дошла до сравнения: отказ лифтера (первый по
    /// адресу) или отказ построителя (`ssa: …`; с B0, задачи 4, точка входа
    /// внутри цикла — прежний R4 — строится и сюда не попадает). По одной
    /// записи на функцию — так корзины сходятся с `functions`.
    pub incomplete_reasons: BTreeMap<String, usize>,
}

/// Вердикт переписи по одной функции: в какую корзину она попала и что
/// прибавила к метрикам флагов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsaVerdict {
    /// Поднята не целиком: первый отказ лифтера. До сравнения не дошла.
    Refused(String),
    /// Поднята целиком, но SSA не построена: отказ построителя (`ssa: …`).
    /// До сравнения не дошла.
    Unbuilt(String),
    /// Поднята целиком, SSA построена, сравнение проведено.
    Compared {
        /// Нарушение рулинга R11, если есть.
        liveness_violation: Option<String>,
        flags: FlagMetrics,
        outcome: Comparison,
    },
}

/// Итог сравнения функции на состояниях — оракул 2 на уровне функции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// Согласна на всех состояниях.
    Same,
    /// Согласна по отказу хотя бы на одном состоянии, ни на одном не
    /// разошлась: причина без частностей ([`error_reason`]).
    SameError(String),
    /// Разошлась: что именно и на каком состоянии.
    Diverged(String),
}

/// Сколько начальных состояний генератор вообще даёт. `states` больше
/// этого считается как это же число — вызывающий обязан прижать аргумент
/// сам ([`clamp_states`]): иначе `states = 33` и `states = 10⁹` — два разных
/// ключа salsa с одинаковым ответом, и клиент плодил бы мемо без предела.
pub fn max_states() -> usize {
    states::states().len()
}

/// `states`, прижатое к [`max_states`].
pub fn clamp_states(states: usize) -> usize {
    states.min(max_states())
}

/// Вердикт по функции `f`: Low, SSA до проходов (транзитно), проходы и сравнение
/// ([`compare_one`] оракула 2) на первых `states` состояниях генератора —
/// с памятью образа ([`image_map`]): глобалы и константы читаются, а не
/// отказывают на первом же обращении.
#[salsa::tracked(returns(ref))]
pub fn ssa_verdict<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    states: usize,
) -> SsaVerdict {
    let bits = img.parsed(db).bits();
    let all = states::states();
    let states_used = &all[..states.min(all.len())];

    // Low, SSA и таблица снятий — транзитно (MEM-1a): перепись идёт по всем
    // функциям образа, и мемо L2 каждой держали бы память до конца прохода.
    let (low, raw, purges) = transient_raw(db, img, f);
    let lifted = &low;
    if let Some(r) = lifted.refused.first() {
        return SsaVerdict::Refused(r.error.to_string());
    }
    let mut ssa = match raw {
        Ok(ssa) => ssa,
        Err(e) => return SsaVerdict::Unbuilt(format!("ssa: {e}")),
    };
    // Версии на выходах блоков — до проходов: DCE их перенумерует, а
    // выброшенные `compact` из списка уберёт, и проверять было бы нечего.
    let live_out_before: Vec<Vec<(Varnode, ValueId)>> =
        ssa.blocks.iter().map(|b| b.live_out_candidates.clone()).collect();
    let remap = run_passes(&mut ssa);
    let liveness_violation = call_merge_liveness_holds(&ssa, &live_out_before, &remap, bits).err();
    let flags = flag_metrics(&lifted.ir, &ssa);

    let image = image_map(db, img);
    // `purges` — та же таблица, с которой построена SSA: иначе Low снимал
    // бы за вызовом одно, а SSA — другое.
    let mut errored: Option<String> = None;
    let mut outcome = None;
    for (i, st) in states_used.iter().enumerate() {
        match compare_one(lifted, &ssa, bits, st, Some(image), &purges) {
            Outcome::Same(_) => {}
            Outcome::SameError(e) => {
                errored.get_or_insert_with(|| error_reason(&e));
            }
            Outcome::Diverged { what, low, ssa } => {
                outcome = Some(Comparison::Diverged(format!(
                    "{what}: Low {low}, SSA {ssa} (состояние #{i})"
                )));
                break;
            }
        }
    }
    let outcome = outcome.unwrap_or(match errored {
        Some(reason) => Comparison::SameError(reason),
        None => Comparison::Same,
    });
    SsaVerdict::Compared { liveness_violation, flags, outcome }
}

/// Снять перепись: сложить [`ssa_verdict`] каждой функции из `functions`.
///
/// Функции — от `functions`, как у `census`, а не только из границ: у
/// 32-битных образов нет `.pdata`, и перепись по одним границам была бы на
/// них пустой — ворота, которым нечего проверять.
#[salsa::tracked(returns(ref))]
pub fn ssa_census(db: &dyn Db, img: ImageInput, states: usize) -> SsaCensus {
    let all = states::states();
    let found = functions(db, img);
    let mut c =
        SsaCensus { functions: found.len(), states: states.min(all.len()), ..SsaCensus::default() };

    for &start in found {
        match ssa_verdict(db, img, Function::new(db, start), states) {
            SsaVerdict::Refused(reason) => {
                *c.incomplete_reasons.entry(reason.clone()).or_default() += 1;
            }
            SsaVerdict::Unbuilt(reason) => {
                c.complete += 1;
                *c.incomplete_reasons.entry(reason.clone()).or_default() += 1;
            }
            SsaVerdict::Compared { liveness_violation, flags, outcome } => {
                c.complete += 1;
                if let Some(what) = liveness_violation {
                    c.liveness_violations.push((start, what.clone()));
                }
                c.flags.low_flag_ops += flags.low_flag_ops;
                c.flags.ssa_flag_ops += flags.ssa_flag_ops;
                c.flags.ssa_flag_reads += flags.ssa_flag_reads;
                match outcome {
                    Comparison::Diverged(what) => c.diverged.push((start, what.clone())),
                    Comparison::SameError(reason) => {
                        c.same_error += 1;
                        *c.error_reasons.entry(reason.clone()).or_default() += 1;
                    }
                    Comparison::Same => c.same += 1,
                }
            }
        }
    }
    c
}

/// Рулинг R11 — структурные ворота, не зависящие от исполненных дорог: в
/// каждом блоке с двумя и более предшественниками, где есть `Call`/`CallInd`,
/// версия каждого **неволатильного** нефлагового регистрового слота на
/// выходе каждого предшественника обязана пережить DCE — вызываемый видит
/// регистр того предшественника, откуда пришли, а φ на такой слот
/// построитель заводит только на чтение. Не в счёт слоты, у которых версия
/// к вызову своя: с φ этого блока (исполнитель пишет её выход сквозь, и
/// версии предшественников мертвы по праву — после протяжки копий φ может
/// читать уже не их) и записанные в блоке до первого вызова.
///
/// Рулинг B0-R1 (стадия B0, задача 3): с тех пор как вызов сам определяет
/// волатильные слоты режима `bits` (`Origin::Call`,
/// [`vect_vir_interp::clobber::volatile_slots`]), версия волатильного
/// слота до вызова по ABI мертва после него, и правило сужено до
/// неволатильных слотов. Что версии волатильных, достигающие вызова
/// (аргументы), живы, проверяет не это правило — и **не оракул 2**: тот
/// вызываемого не исполняет, а слот на возврате затирает синтетикой, так
/// что снятая перед вызовом запись аргумента на выходе не видна ни
/// регистром, ни памятью. Это закрепляют DCE — `root_all` перед каждым
/// `Call`/`CallInd` в `passes/dce.rs` укореняет все достигающие вызова
/// версии — и тесты `passes_test`
/// (`a_call_inside_a_block_keeps_the_registers_reaching_it_not_only_the_blocks_end`,
/// `a_call_in_a_merge_block_keeps_the_register_of_every_predecessor`).
///
/// `live_out_before` — `live_out_candidates` каждого блока до проходов,
/// `remap` — карта перенумерации от `run_passes`: удалённое значение в ней
/// `None`. Ошибка называет блок, слот, предшественника и номер версии до
/// перенумерации.
///
/// # Errors
///
/// Первое найденное нарушение.
pub fn call_merge_liveness_holds(
    ssa: &SsaFunc,
    live_out_before: &[Vec<(Varnode, ValueId)>],
    remap: &[Option<ValueId>],
    bits: u32,
) -> Result<(), String> {
    let volatile = clobber::volatile_slots(bits);
    for b in &ssa.blocks {
        if b.preds.len() < 2 {
            continue;
        }
        let Some(call_at) =
            b.ops.iter().position(|op| matches!(op.code, OpCode::Call | OpCode::CallInd))
        else {
            continue;
        };
        let slot_of = |v: ValueId| match ssa.values[v.index()].location {
            Location::Slot(s) if s.space == Space::Register => Some(s),
            _ => None,
        };
        let own: Vec<Varnode> = b
            .phis
            .iter()
            .map(|p| p.output)
            .chain(b.ops[..call_at].iter().filter_map(|op| op.output))
            .filter_map(slot_of)
            .collect();
        for &pred in &b.preds {
            for &(slot, v) in &live_out_before[pred.index()] {
                if ssa.layout.is_flag(slot) || volatile.contains(&slot) || own.contains(&slot) {
                    continue;
                }
                if remap.get(v.index()).copied().flatten().is_none() {
                    return Err(format!(
                        "блок {:#x}: версия #{} слота {slot} от предшественника {:#x} удалена, а её видит вызов",
                        b.start,
                        v.index(),
                        ssa.block(pred).start
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Причина отказа без частностей: адрес неотображённой памяти и номер
/// интринсика у каждой функции свои, а таблице нужны корзины.
fn error_reason(e: &str) -> String {
    if let Some(i) = e.find(" at 0x") {
        return e[..i].to_owned();
    }
    if e.starts_with("Intrinsic(") {
        // С RV-F3 интринсик с выходом у оракула 2 — хеш входов; отказывают
        // только интринсики без выхода: ловушки `int3`/`int n`, дальний `jmp`.
        return "INTRINSIC without an output (int3, int n, far jmp) is not modelled".to_owned();
    }
    e.to_owned()
}
