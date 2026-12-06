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
//! кода (64 варианта по зерну), (h6) a doubling chain under 20 000 indexed
//! frame reads (the index bit-width proof), (h7) a chain of 50 000 blocks
//! each jumping back to the one before, under one indexed frame read (the
//! x86 SP floor's fixpoint). Путь каждого — как у пользователя:
//! открытие, discovery, CFG всех функций (автоанализ), первый экран
//! листинга (локальные итоги, имена кадра), прогрев сигнатур снизу вверх,
//! клик по входу (прогрев замыкания, `decompile`).
//!
//! MEM-1b: (leak) сторож памяти процесса — работа под `QueryStop`, текущая
//! на 1 ГБ/с, останавливается отказом `memory_ceiling` до потолка, процесс
//! жив и считает дальше.
//!
//! h1–h4, h6 and h7 run in both PE32/x86 and PE32+/x64 with the same limits. This tests
//! static analysis/ABI paths, not WOW64 context capture (a separate oracle).
//! Release (`cargo xtask gates hostile_gate`); образы строятся в памяти, на
//! диск ничего не пишется. Случаи — последовательно в одном тесте: пик
//! частных байт — процесса; утечка — последней (сторож процесса ставится
//! один раз).

#[path = "helpers/hostile_pe.rs"]
mod hostile_pe;
#[path = "helpers/kuna_h1.rs"]
mod kuna_h1;
#[path = "helpers/structure_pe.rs"]
mod structure_pe;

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
/// MEM-1b: память одного вызова ядра (дизайн §2.6) и время клика.
const KERNEL_MAX: u64 = 512 << 20;
const CLICK_MAX: Duration = Duration::from_secs(30);

const H1_FUNCTIONS: u32 = 20_000;
const H1_CALLS: u32 = 32;
const H2_DEPTH: u32 = 200_000;
const H3_FAN: u32 = 150_000;
const H4_SEGMENTS: u32 = 320;
const H5_VARIANTS: u64 = 64;
const H6_READS: u32 = 20_000;
const H7_BLOCKS: u32 = 50_000;
/// h7: the frame of its one function, by itself.
const H7_FRAME_MAX: Duration = Duration::from_secs(10);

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
    // Клик по последней функции (по входу — отдельно, `kernels`).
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

/// MEM-1b (дизайн §2.6): «каждое ядро на h1–h5 укладывается в 512 МБ на
/// вызов» и клик — не бесконечное ожидание. Клик по `addr` (вход — самая
/// большая функция образа: у h3 — 150 000 вызовов) после прогрева сигнатур,
/// по слою за раз: CFG, подъём, SSA, кадр, сигнатура, прогрев замыкания,
/// `high`, дерево, типы, печать C. Слой — прирост частных байт процесса за
/// его вызов (пик фазы минус начало: мемо прошлых слоёв уже стоят) и время.
fn kernels(name: &str, file: &[u8], addr: Option<u64>) {
    use vect_db::queries::{cfg, vir_low, vir_ssa, vir_ssa_raw};
    use vect_db::{frame, high, structure, types};
    let (db, img) = vect_db::open(file).expect("opens");
    warm_signatures(&db, img, |_, _| true);
    let at = addr.unwrap_or_else(|| functions(&db, img)[0]);
    let f = Function::new(&db, at);
    let mut rows: Vec<String> = Vec::new();
    let mut over: Vec<String> = Vec::new();
    let (mut total, mut worst) = (0.0f64, 0u64);
    let mut step = |kernel: &str, run: &dyn Fn()| {
        let base = vect_perf::governor::private_now().unwrap_or(0);
        let meter = PhaseMeter::start(CpuSource::Thread);
        let t = Instant::now();
        run();
        let secs = t.elapsed().as_secs_f64();
        let delta = meter.finish().peak_private.unwrap_or(0).saturating_sub(base);
        rows.push(format!("{kernel} {secs:.1} s/{} MiB", delta >> 20));
        total += secs;
        worst = worst.max(delta);
        if delta > KERNEL_MAX {
            over.push(format!("{kernel} {} MiB", delta >> 20));
        }
    };
    step("cfg", &|| {
        std::hint::black_box(cfg(&db, img, f).blocks().count());
    });
    step("lift", &|| {
        std::hint::black_box(vir_low(&db, img, f).ir.ops().count());
    });
    step("ssa-raw", &|| {
        std::hint::black_box(vir_ssa_raw(&db, img, f).is_ok());
    });
    step("ssa", &|| {
        std::hint::black_box(vir_ssa(&db, img, f).is_ok());
    });
    step("frame", &|| {
        std::hint::black_box(frame(&db, img, f).done);
    });
    step("signature", &|| {
        std::hint::black_box(signature(&db, img, f).done);
    });
    step("closure", &|| {
        std::hint::black_box(warm_closure(&db, img, at));
    });
    step("high", &|| {
        std::hint::black_box(high(&db, img, f).done);
    });
    step("structure", &|| {
        std::hint::black_box(structure(&db, img, f).done);
    });
    step("types", &|| {
        std::hint::black_box(types(&db, img, f).done);
    });
    step("print", &|| {
        std::hint::black_box(decompile_with_names(&db, img, f, None).value.text.len());
    });
    eprintln!(
        "{name:<28} click {at:#x}: {total:.1} s, worst kernel {} MiB ({})",
        worst >> 20,
        rows.join(", ")
    );
    assert!(over.is_empty(), "{name} {at:#x}: over {} MiB in one call: {over:?}", KERNEL_MAX >> 20);
    assert!(total <= CLICK_MAX.as_secs_f64(), "{name}: click {total:.1} s > {CLICK_MAX:?}");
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
    // Identical relative CALL/RET shapes, separate PE32/PE32+ and ABI paths.
    for bits64 in [false, true] {
        eprintln!("hostile machine mode: {}", if bits64 { "x64" } else { "x86" });
        if wanted("h1") {
            h1(bits64);
        }
        if wanted("h2") {
            h2(bits64);
        }
        if wanted("h3") {
            h3(bits64);
        }
        if wanted("h4") {
            h4(bits64);
        }
        if wanted("h6") {
            h6(bits64);
        }
        if wanted("h7") {
            h7(bits64);
        }
    }
    if wanted("h5") {
        h5();
    }
    if wanted("kuna-h1") {
        kuna_h1::run();
    }
    if wanted("leak") {
        leak();
    }
}

/// (leak) Утечка 1 ГБ/с внутри чтения под `QueryStop` (как вызов MCP):
/// каждые 100 мс — 100 МиБ, которые работа держит, и запрос базы (его
/// проба видит флаг остановки). Сторож процесса с потолком «сейчас +
/// 3 ГиБ» (срыв — на 1 ГиБ ниже; Job Object в процессе ворот не ставится —
/// предел ОС здесь уронил бы ворота, его проверяет `vect-perf`) должен
/// остановить её отказом `memory_ceiling` раньше потолка; после — база
/// отвечает, процесс жив.
fn leak() {
    use vect_perf::governor::{Ceiling, GIB, install_with};
    let file = hostile_pe::h1_scc(false, 2_000, 8);
    let (db, img) = vect_db::open(&file).expect("opens");
    let found = functions(&db, img).clone();
    let base = vect_perf::governor::private_now().unwrap_or(0);
    let ceiling = Ceiling { hard: base + 3 * GIB };
    let (gov, _) = install_with(ceiling, None, false);
    gov.set_ceiling(ceiling);
    let stop = vect_db::QueryStop::named("leak 1 GB/s in h1");
    let t = Instant::now();
    let meter = PhaseMeter::start(CpuSource::Thread);
    let ran = vect_db::catch_cancelled(|| {
        stop.run(&db, || {
            let mut held: Vec<Vec<u8>> = Vec::new();
            for &f in found.iter().cycle() {
                held.push(vec![1u8; 100 << 20]);
                let _ = vect_db::queries::local_cfg(&db, img, f);
                assert!(t.elapsed() < Duration::from_secs(60), "the leak was not stopped");
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    });
    let secs = t.elapsed().as_secs_f64();
    let peak = meter.finish().peak_private.unwrap_or(0);
    assert!(ran.is_none(), "the leaking read ran to the end");
    let refusal = stop.refusal().expect("a memory_ceiling refusal");
    let text = refusal.to_string();
    assert!(text.starts_with("memory_ceiling: leak 1 GB/s in h1 stopped"), "{text}");
    assert!(refusal.used < ceiling.hard && peak < ceiling.hard, "{text}; peak {peak}");
    // Процесс жив и считает: тот же запрос — снова.
    assert!(vect_db::queries::local_cfg(&db, img, found[0]).blocks().count() > 0);
    // Тот же корень сразу отказывает (не повтор пользователя).
    let again = vect_db::QueryStop::named("leak 1 GB/s in h1");
    assert!(vect_db::catch_cancelled(|| again.run(&db, || ())).is_none());
    assert!(again.refusal().is_some_and(|r| r.repeat));
    eprintln!(
        "leak 1 GB/s: stopped after {secs:.1} s at {} MiB (ceiling {} MiB, trip {} MiB), peak {} MiB — {text}",
        refusal.used >> 20,
        ceiling.hard >> 20,
        ceiling.trip_at() >> 20,
        peak >> 20
    );
}

fn h1(bits64: bool) {
    let h1 = hostile_pe::h1_scc(bits64, H1_FUNCTIONS, H1_CALLS);
    let o = walk("h1 scc 20000 x32 calls", &h1).expect("h1 opens");
    within("h1", &o);
    kernels("h1", &h1, None);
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
    let at_limit = hostile_pe::h1_scc(bits64, n, calls);
    let o = walk("h1 scc at SCC_MAX x8 calls", &at_limit).expect("h1 at the limit opens");
    within("h1 at SCC_MAX", &o);
    assert_eq!(o.largest_scc, n);
}

fn h2(bits64: bool) {
    // (h2) цепочка: прогрев не тратит стек; без прогрева — полоса глубины.
    let h2 = hostile_pe::h2_chain(bits64, H2_DEPTH);
    let o = walk("h2 chain 200000", &h2).expect("h2 opens");
    within("h2", &o);
    kernels("h2", &h2, None);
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

fn h3(bits64: bool) {
    // (h3) веер: 150 000 вызываемых у входа, 150 000 вызывающих у стока
    // (больше `CALLERS_MAX`).
    let h3 = hostile_pe::h3_fan(bits64, H3_FAN);
    let o = walk("h3 fan 150000", &h3).expect("h3 opens");
    within("h3", &o);
    kernels("h3", &h3, None);
    {
        let (db, img) = vect_db::open(&h3).unwrap();
        let found = functions(&db, img);
        let (entry, sink) = (found[0], *found.last().unwrap());
        let msgs = budget_messages(&db, img, sink);
        assert!(msgs.iter().any(|m| m.contains("вызывающих")), "h3: no callers note: {msgs:?}");
        // MEM-1b: вход (1,65 млн операций Low) больше бюджета SSA — клик
        // получает отказ с числами, не ядро на гигабайты.
        let c = decompile_with_names(&db, img, Function::new(&db, entry), None);
        assert!(
            c.diagnostics.iter().any(|d| d.message.contains("больше бюджета SSA")),
            "h3: no SSA budget refusal: {:?}",
            c.diagnostics
        );
        kernels("h3 sink", &h3, Some(sink));
    }
    // MEM-1b: веер на краю бюджета SSA (95 % `SSA_OPS_MAX` операций Low у
    // входа) — SSA строится, и каждое ядро клика всё равно ≤ 512 МиБ: порог
    // выведен из памяти ядер, а не только из замера нормальных функций.
    let edge = edge_fan(bits64);
    kernels("h3 fan at the SSA budget", &edge, None);
    let (db, img) = vect_db::open(&edge).unwrap();
    let entry = Function::new(&db, functions(&db, img)[0]);
    assert!(vect_db::queries::vir_ssa(&db, img, entry).is_ok(), "the edge fan is under the budget");
}

/// Веер h3 с входом в ~95 % `SSA_OPS_MAX` операций Low: операций на вызов —
/// по пробе в 1000 вызовов.
fn edge_fan(bits64: bool) -> Vec<u8> {
    let probe = hostile_pe::h3_fan(bits64, 1000);
    let (db, img) = vect_db::open(&probe).unwrap();
    let entry = Function::new(&db, functions(&db, img)[0]);
    let per_call = vect_db::queries::vir_low(&db, img, entry).ir.len() as f64 / 1000.0;
    let n = (vect_db::SSA_OPS_MAX as f64 * 0.95 / per_call) as u32;
    hostile_pe::h3_fan(bits64, n)
}

fn h4(bits64: bool) {
    // (h4) перекрывающиеся инструкции.
    let h4 = hostile_pe::h4_overlap(bits64, H4_SEGMENTS);
    let o = walk("h4 overlap", &h4).expect("h4 opens");
    within("h4", &o);
    kernels("h4", &h4, None);
}

/// (h6) `mov rcx, [rsp+8]`, `add rcx, rcx` 24 times (x86: `ecx`), then
/// `H6_READS` times `mov eax, [rsp+rcx*4-64]; add edx, eax`: each read asks
/// the frame's bit-width proof whether its index may be negative, and the
/// doubling chain shares every operand — weighed once per value, not once
/// per path (2^17 a read before), the click stays within its limits.
fn h6(bits64: bool) {
    let rex: &[u8] = if bits64 { &[0x48] } else { &[] };
    let mut text = [rex, &[0x8B, 0x4C, 0x24, 0x08]].concat();
    for _ in 0..24 {
        text.extend(rex);
        text.extend([0x01, 0xC9]);
    }
    text.extend([0x31, 0xD2]);
    for _ in 0..H6_READS {
        text.extend([0x8B, 0x44, 0x8C, 0xC0, 0x01, 0xC2]);
    }
    text.extend([0x89, 0xD0, 0xC3]);
    let h6 = hostile_pe::pe(bits64, &text, 0);
    let o = walk("h6 doubling chain", &h6).expect("h6 opens");
    within("h6", &o);
    kernels("h6", &h6, None);
}

/// (h7) `mov ecx, [esp+4]; jmp L_n`, then `mov eax, [esp+ecx*4+8]; ret`
/// and `L_i: nop; jmp L_(i-1)` (`L_1` jumps to that read) — blocks in
/// address order, each reached only from the one above it. The x86 SP floor
/// of the indexed read is a fixpoint over predecessors: swept in block
/// order it moved one block a sweep (`H7_BLOCKS`² evaluations, unmetered);
/// by a worklist, once each. The SSA builder forwards the φ of each block
/// to the next one's: walked in full at every read, the forwarding chain
/// was quadratic too (now compressed); and so was the structurer's walk
/// past empty jump blocks from every block (now memoised, a minute before).
fn h7(bits64: bool) {
    let rex: &[u8] = if bits64 { &[0x48] } else { &[] };
    let mut text = [rex, &[0x8B, 0x4C, 0x24, 0x04 * (1 + u8::from(bits64))]].concat();
    let jmp_at = text.len();
    text.extend([0xE9, 0, 0, 0, 0]);
    let read = text.len();
    text.extend([0x8B, 0x44, 0x8C, 0x08, 0xC3]);
    let rel = |from: usize, to: usize| (to as i64 - (from as i64 + 5)) as i32;
    let mut prev = read;
    for _ in 0..H7_BLOCKS {
        let here = text.len();
        text.push(0x90);
        text.push(0xE9);
        text.extend(rel(here + 1, prev).to_le_bytes());
        prev = here;
    }
    text[jmp_at + 1..jmp_at + 5].copy_from_slice(&rel(jmp_at, prev).to_le_bytes());
    let h7 = hostile_pe::pe(bits64, &text, 0);
    {
        let (db, img) = vect_db::open(&h7).expect("h7 opens");
        let f = Function::new(&db, functions(&db, img)[0]);
        let blocks = vect_db::queries::cfg(&db, img, f).blocks().count();
        assert!(blocks > H7_BLOCKS as usize, "h7: one function of the whole chain: {blocks}");
        let t = Instant::now();
        let fr = vect_db::frame(&db, img, f);
        let secs = t.elapsed();
        eprintln!("h7 frame: {:.1} s, done {}", secs.as_secs_f64(), fr.done);
        assert!(secs <= H7_FRAME_MAX, "h7: frame {secs:?} > {H7_FRAME_MAX:?}");
    }
    let o = walk("h7 backward chain", &h7).expect("h7 opens");
    within("h7", &o);
    kernels("h7", &h7, None);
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
