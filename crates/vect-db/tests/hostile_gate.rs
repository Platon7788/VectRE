//! Ворота MEM-1a (дизайн 2026-10-05 §2.4): враждебный вход открывается,
//! листается, автоанализируется и прогревается **в пределах** — пик частных
//! байт ≤ 2 ГиБ и ≤ 5 мин на образ, без аварии; бюджеты межпроцедурного
//! анализа срабатывают с честной диагностикой, а ответ не зависит от порядка
//! вычисления (инвариант I1).
//!
//! Образы — генератор `helpers/hostile_pe.rs`: (h1) компонента сильной
//! связности графа вызовов в 20 000 функций, (h2) цепочка вызовов глубиной
//! 200 000, (h3) веер 150 000 вызовов из одной функции и 150 000 вызывающих
//! одной, (h4) секция из перекрывающихся инструкций, (h5) порча заголовков и
//! кода (64 варианта по зерну). Путь каждого — как у пользователя:
//! открытие, discovery, CFG всех функций (автоанализ), первый экран
//! листинга (локальные итоги, имена кадра), прогрев сигнатур снизу вверх,
//! клик по входу (прогрев замыкания, `decompile`).
//!
//! Release (`cargo xtask gates hostile_gate`); образы строятся в памяти, на
//! диск ничего не пишется. Случаи — последовательно в одном тесте: пик
//! частных байт — процесса.

#[path = "helpers/hostile_pe.rs"]
mod hostile_pe;

use std::time::{Duration, Instant};

use vect_db::queries::{Function, functions};
use vect_db::{
    ANALYSIS_STACK, CALLERS_MAX, DEPTH_BAND, Database, ImageInput, SCC_MAX, call_sccs,
    decompile_with_names, frame_refs, function_summary, listing, local_facts, signature,
    warm_closure, warm_signatures,
};
use vect_decomp::DiagnosticKind;
use vect_perf::{CpuSource, PhaseMeter};

const PEAK_MAX: u64 = 2 << 30;
const TIME_MAX: Duration = Duration::from_secs(5 * 60);

const H1_FUNCTIONS: u32 = 20_000;
const H1_CALLS: u32 = 32;
const H2_DEPTH: u32 = 200_000;
const H3_FAN: u32 = 150_000;
const H4_SEGMENTS: u32 = 320;
const H5_VARIANTS: u64 = 64;

/// Что прошёл образ.
struct Outcome {
    functions: usize,
    largest_scc: u32,
    max_depth: u32,
    warmed: usize,
    secs: f64,
    peak_mib: u64,
}

/// Путь пользователя по образу `file`; `None` — образ не открылся (для
/// испорченного — законный ответ).
fn walk(name: &str, file: &[u8]) -> Option<Outcome> {
    let meter = PhaseMeter::start(CpuSource::Thread);
    let t = Instant::now();
    let mut phases: Vec<String> = Vec::new();
    let mut lap = Instant::now();
    let mut phase = |what: &str| {
        phases.push(format!("{what} {:.1}", lap.elapsed().as_secs_f64()));
        lap = Instant::now();
    };
    let (db, img) = vect_db::open(file).ok()?;
    let found = functions(&db, img).clone();
    phase("discovery");
    for &f in &found {
        let _ = function_summary(&db, img, Function::new(&db, f));
    }
    phase("cfg");
    let sccs = call_sccs(&db, img);
    let (largest_scc, max_depth) = (sccs.largest(), sccs.max_depth());
    phase("sccs");
    // Первый экран листинга: функции подряд от входа — текст, итоги кадра
    // для заголовка (локальная сигнатура), имена кадра.
    for &f in found.iter().take(32) {
        let func = Function::new(&db, f);
        let _ = listing(&db, img, func);
        let _ = local_facts(&db, img, func);
        let _ = frame_refs(&db, img, func);
    }
    phase("listing");
    let warmed = warm_signatures(&db, img, |_, _| true);
    phase("warm");
    // Клик по последней функции (по входу — отдельно, `click_entry`).
    if let Some(&f) = found.last() {
        let _ = warm_closure(&db, img, f);
        let _ = decompile_with_names(&db, img, Function::new(&db, f), None);
    }
    phase("click");
    let out = Outcome {
        functions: found.len(),
        largest_scc,
        max_depth,
        warmed,
        secs: t.elapsed().as_secs_f64(),
        peak_mib: meter.finish().peak_private.map_or(0, |b| b >> 20),
    };
    eprintln!(
        "{name:<28} functions {:>7}  largest scc {:>6}  depth {:>7}  warmed {:>7}  {:>6.1} s  peak {:>5} MiB  ({} s)",
        out.functions,
        out.largest_scc,
        out.max_depth,
        out.warmed,
        out.secs,
        out.peak_mib,
        phases.join(", ")
    );
    Some(out)
}

/// Замер, не ворота (`VECTRE_HOSTILE_CLICK=1`): клик по входу — самой
/// большой функции образа (у h3 — 150 000 вызовов) — `decompile` целиком.
/// Память одного вызова ядра (`high`: e-граф, дерево) ограничивает MEM-1b
/// (дизайн §2.6: «каждое ядро на h1–h5 ≤ 512 МБ на вызов»); здесь — число.
fn click_entry(name: &str, file: &[u8]) {
    if std::env::var("VECTRE_HOSTILE_CLICK").is_err() {
        return;
    }
    let Ok((db, img)) = vect_db::open(file) else { return };
    let Some(&entry) = functions(&db, img).first() else { return };
    warm_signatures(&db, img, |_, _| true);
    let meter = PhaseMeter::start(CpuSource::Thread);
    let t = Instant::now();
    let _ = warm_closure(&db, img, entry);
    let _ = decompile_with_names(&db, img, Function::new(&db, entry), None);
    eprintln!(
        "{name:<28} click on entry {entry:#x}: {:.1} s, peak {} MiB (MEM-1b: kernel budget)",
        t.elapsed().as_secs_f64(),
        meter.finish().peak_private.map_or(0, |b| b >> 20)
    );
}

fn within(name: &str, o: &Outcome) {
    assert!(
        o.peak_mib << 20 <= PEAK_MAX,
        "{name}: peak {} MiB > {} MiB",
        o.peak_mib,
        PEAK_MAX >> 20
    );
    assert!(o.secs <= TIME_MAX.as_secs_f64(), "{name}: {:.1} s > {TIME_MAX:?}", o.secs);
}

fn budget_messages(db: &Database, img: ImageInput, entry: u64) -> Vec<String> {
    signature(db, img, Function::new(db, entry))
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::BudgetExhausted)
        .map(|d| d.message.clone())
        .collect()
}

/// Сигнатуры `sample` функций: на базе с прогревом снизу вверх и на свежей
/// — по требованию в обратном порядке. Бюджеты — от графа: ответы равны.
fn same_answer_in_any_order(file: &[u8], sample: usize) {
    let (warm_db, img) = vect_db::open(file).unwrap();
    warm_signatures(&warm_db, img, |_, _| true);
    let (cold_db, cold_img) = vect_db::open(file).unwrap();
    let found = functions(&cold_db, cold_img).clone();
    let step = (found.len() / sample).max(1);
    for &f in found.iter().step_by(step).rev() {
        let cold = signature(&cold_db, cold_img, Function::new(&cold_db, f));
        let warm = signature(&warm_db, img, Function::new(&warm_db, f));
        assert_eq!(cold, warm, "{f:#x}: the signature depends on the order of computation");
    }
}

/// `VECTRE_HOSTILE=h1,h3` — только эти случаи (разработка); по умолчанию все.
fn wanted(case: &str) -> bool {
    std::env::var("VECTRE_HOSTILE").map_or(true, |v| v.split(',').any(|c| c.trim() == case))
}

fn run() {
    const { assert!(H1_FUNCTIONS > SCC_MAX, "h1 must exceed the SCC budget to test it") };
    const { assert!(H3_FAN as usize > CALLERS_MAX, "h3 must exceed the callers budget to test it") };

    // (h1) большая компонента: вызываемые внутри неё — по локальной
    // сигнатуре, с диагностикой и тем же ответом в любом порядке.
    if wanted("h1") {
        h1();
    }
    if wanted("h2") {
        h2();
    }
    if wanted("h3") {
        h3();
    }
    if wanted("h4") {
        h4();
    }
    if wanted("h5") {
        h5();
    }
}

fn h1() {
    let h1 = hostile_pe::h1_scc(false, H1_FUNCTIONS, H1_CALLS);
    let o = walk("h1 scc 20000 x32 calls", &h1).expect("h1 opens");
    within("h1", &o);
    click_entry("h1", &h1);
    assert_eq!(o.largest_scc, H1_FUNCTIONS, "h1 is one component");
    {
        let (db, img) = vect_db::open(&h1).unwrap();
        let first = functions(&db, img)[0];
        let msgs = budget_messages(&db, img, first);
        assert!(msgs.iter().any(|m| m.contains("компонента")), "h1: no SCC budget note: {msgs:?}");
    }
    same_answer_in_any_order(&h1, 200);
    // Самая большая компонента, которую бюджет ещё считает неподвижной
    // точкой (`SCC_MAX` функций): худший случай в пределах бюджета — рекурсия
    // запросов на всю компоненту.
    let n =
        std::env::var("VECTRE_HOSTILE_SCC").ok().and_then(|s| s.parse().ok()).unwrap_or(SCC_MAX);
    let calls =
        std::env::var("VECTRE_HOSTILE_SCC_CALLS").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
    let at_limit = hostile_pe::h1_scc(false, n, calls);
    let o = walk("h1 scc at SCC_MAX x8 calls", &at_limit).expect("h1 at the limit opens");
    within("h1 at SCC_MAX", &o);
    assert_eq!(o.largest_scc, n);
}

fn h2() {
    // (h2) цепочка: прогрев не тратит стек; без прогрева — полоса глубины.
    let h2 = hostile_pe::h2_chain(false, H2_DEPTH);
    let o = walk("h2 chain 200000", &h2).expect("h2 opens");
    within("h2", &o);
    click_entry("h2", &h2);
    assert!(o.max_depth > DEPTH_BAND, "h2 must exceed the depth band to test it");
    {
        // Функция на нижней границе полосы: её вызываемый — в полосе ниже.
        let (db, img) = vect_db::open(&h2).unwrap();
        let sccs = call_sccs(&db, img);
        let edge = functions(&db, img)
            .iter()
            .copied()
            .find(|&f| sccs.scc_of(f).is_some_and(|s| s.depth > 1 && s.depth % DEPTH_BAND == 0))
            .expect("a function on a band edge");
        let msgs = budget_messages(&db, img, edge);
        assert!(msgs.iter().any(|m| m.contains("глубин")), "h2: no depth budget note: {msgs:?}");
    }
    same_answer_in_any_order(&h2, 50);
}

fn h3() {
    // (h3) веер: 150 000 вызываемых у входа, 150 000 вызывающих у стока
    // (больше `CALLERS_MAX`).
    let h3 = hostile_pe::h3_fan(false, H3_FAN);
    let o = walk("h3 fan 150000", &h3).expect("h3 opens");
    within("h3", &o);
    click_entry("h3", &h3);
    {
        let (db, img) = vect_db::open(&h3).unwrap();
        let sink = *functions(&db, img).last().unwrap();
        let msgs = budget_messages(&db, img, sink);
        assert!(msgs.iter().any(|m| m.contains("вызывающих")), "h3: no callers note: {msgs:?}");
    }
}

fn h4() {
    // (h4) перекрывающиеся инструкции.
    let h4 = hostile_pe::h4_overlap(false, H4_SEGMENTS);
    let o = walk("h4 overlap", &h4).expect("h4 opens");
    within("h4", &o);
    click_entry("h4", &h4);
}

fn h5() {
    // (h5) порча: открылся — в пределах; нет — отказ, не авария.
    let bases = [hostile_pe::h1_scc(false, 2_000, 8), hostile_pe::h3_fan(true, 2_000)];
    let (mut opened, mut refused) = (0, 0);
    let t = Instant::now();
    for seed in 0..H5_VARIANTS {
        let base = &bases[(seed % 2) as usize];
        let file = hostile_pe::h5_corrupt(base, 0xB0D5 + seed, 8);
        match walk(&format!("h5 seed {seed}"), &file) {
            Some(o) => {
                within(&format!("h5 seed {seed}"), &o);
                opened += 1;
            }
            None => refused += 1,
        }
    }
    eprintln!(
        "h5: {H5_VARIANTS} variants, {opened} opened, {refused} refused, {:.1} s",
        t.elapsed().as_secs_f64()
    );
}

#[test]
fn hostile_inputs_stay_within_memory_and_time() {
    // Поток анализа — со стеком хостов (`ANALYSIS_STACK`).
    std::thread::Builder::new()
        .stack_size(ANALYSIS_STACK)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}
