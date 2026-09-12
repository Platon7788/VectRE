//! SSA одной функции — как её видит человек, и перепись SSA по образу.
//!
//! Живёт отдельно от `main.rs` по той же причине, что и `census.rs`: у
//! бинаря нет библиотеки, а тесты обязаны звать ровно тот код, который
//! печатает подкоманда, — они включают этот файл через `#[path]`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use vect_analysis::oracle2::{Outcome, compare_one};
use vect_analysis::{
    FlagMetrics, LiftedFunc, build_ssa, discover_functions, flag_metrics, lift_function,
    recover_cfg, run_passes,
};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_ir::{Location, OpCode, Space, SsaFunc, ValueId, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::states;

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

/// Перепись SSA по образу: спек §2.
#[derive(Debug, Default)]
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
    /// адресу) или отказ построителя (`ssa: …`, в том числе R4). По одной
    /// записи на функцию — так корзины сходятся с `functions`.
    pub incomplete_reasons: BTreeMap<String, usize>,
}

/// Снять перепись: по каждой найденной функции — подъём, SSA, проходы и
/// сравнение ([`compare_one`] оракула 2) на первых `states` состояниях
/// генератора.
///
/// Функции — от `discover_functions`, как у `census::take`, а не только из
/// `bounds`: у 32-битных образов нет `.pdata`, и перепись по одним границам
/// была бы на них пустой — ворота, которым нечего проверять.
pub fn take(
    image: &Image,
    dis: &Disassembler,
    lifter: &X86Lifter,
    seeds: &[u64],
    bounds: &[(u64, u64)],
    states: usize,
) -> SsaCensus {
    let layout = lifter.layout();
    let bits = image.bits();
    let all = states::states();
    let states_used = &all[..states.min(all.len())];
    let found = discover_functions(image, dis, seeds, bounds);
    let mut c =
        SsaCensus { functions: found.len(), states: states_used.len(), ..SsaCensus::default() };

    for &start in &found {
        let limit = bounds.iter().find(|(b, _)| *b == start).map(|(_, e)| *e);
        let cfg = recover_cfg(image, dis, start, limit);
        let lifted = lift_function(image, dis, &cfg, lifter);
        if let Some(r) = lifted.refused.first() {
            *c.incomplete_reasons.entry(r.error.to_string()).or_default() += 1;
            continue;
        }
        c.complete += 1;
        let mut ssa = match build_ssa(&lifted, &cfg, &layout) {
            Ok(ssa) => ssa,
            Err(e) => {
                *c.incomplete_reasons.entry(format!("ssa: {e}")).or_default() += 1;
                continue;
            }
        };
        // Версии на выходах блоков — до проходов: DCE их перенумерует, а
        // выброшенные `compact` из списка уберёт, и проверять было бы
        // нечего.
        let live_out_before: Vec<Vec<(Varnode, ValueId)>> =
            ssa.blocks.iter().map(|b| b.live_out_candidates.clone()).collect();
        let remap = run_passes(&mut ssa);
        if let Err(what) = call_merge_liveness_holds(&ssa, &live_out_before, &remap) {
            c.liveness_violations.push((start, what));
        }
        let m = flag_metrics(&lifted.ir, &ssa);
        c.flags.low_flag_ops += m.low_flag_ops;
        c.flags.ssa_flag_ops += m.ssa_flag_ops;
        c.flags.ssa_flag_reads += m.ssa_flag_reads;

        let mut errored: Option<String> = None;
        let mut diverged = None;
        for (i, st) in states_used.iter().enumerate() {
            match compare_one(&lifted, &ssa, bits, st) {
                Outcome::Same(_) => {}
                Outcome::SameError(e) => {
                    errored.get_or_insert_with(|| error_reason(&e));
                }
                Outcome::Diverged { what, low, ssa } => {
                    diverged = Some(format!("{what}: Low {low}, SSA {ssa} (состояние #{i})"));
                    break;
                }
            }
        }
        match (diverged, errored) {
            (Some(what), _) => c.diverged.push((start, what)),
            (None, Some(reason)) => {
                c.same_error += 1;
                *c.error_reasons.entry(reason).or_default() += 1;
            }
            (None, None) => c.same += 1,
        }
    }
    c
}

/// Рулинг R11 — структурные ворота, не зависящие от исполненных дорог: в
/// каждом блоке с двумя и более предшественниками, где есть `Call`/`CallInd`,
/// версия каждого нефлагового регистрового слота на выходе каждого
/// предшественника обязана пережить DCE — вызываемый видит регистр того
/// предшественника, откуда пришли, а φ на такой слот построитель заводит
/// только на чтение. Не в счёт слоты, у которых версия к вызову своя: с
/// φ этого блока (исполнитель пишет её выход сквозь, и версии
/// предшественников мертвы по праву — после протяжки копий φ может читать
/// уже не их) и записанные в блоке до первого вызова.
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
) -> Result<(), String> {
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
                if ssa.layout.is_flag(slot) || own.contains(&slot) {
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
        return "INTRINSIC is not modelled by this interpreter".to_owned();
    }
    e.to_owned()
}
