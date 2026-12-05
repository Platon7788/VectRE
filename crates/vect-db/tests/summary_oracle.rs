//! Ворота `summary_oracle` (CS-1, дизайн CS §6.1): утверждения локальной
//! сводки о регистрах против исполнения.
//!
//! Каждая найденная функция каждого бинаря корпуса (`corpus/build/*.exe`)
//! исполняется в `remu64::Engine`: образ — по секциям (код — только чтение
//! и исполнение), стек, у каждого общего регистра своё значение — указатель
//! в середину своей нулевой страницы арены (разыменовать можно, совпасть с
//! другим нельзя), у каждого xmm — свой узор, возврат — на метку. Для
//! прогона, который дошёл до метки:
//!
//! - регистр из `preserved` равен входному (на x86 — младшие 32 бита);
//! - изменившийся регистр — в `may_write`;
//! - SP после возврата — вход + адрес возврата + `purge`;
//! - тем же прогоном — `preserved` сигнатуры B1 (локальной);
//! - тем же прогоном — те же утверждения **полной** сводки (CS-2,
//!   `vect_db::summary`): сводки вызываемых сужают `may_write` и расширяют
//!   `preserved`, и ложь там опаснее всего (дизайн CS §8).
//!
//! Ложное утверждение — провал с адресом функции и регистром. Прогон, не
//! дошедший до возврата (топливо, страница, импорт без загрузчика,
//! прерывание — `int 0x29` у `__fastfail`), — «не проверено», число
//! печатается. Путь исполнения один, утверждения — о всех путях: ворота
//! ловят ложь, а не доказывают истину; что они умеют её ловить — второй
//! тест (сводка «сохраняет всё»).
//!
//! Топливо — `VECTRE_SUMMARY_FUEL` (по умолчанию 20 000 инструкций).

mod common;

use common::corpus::corpus_pairs;
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, HookManager, Permission, Register as R, RunStop};
use vect_db::queries::{Function, functions};
use vect_decomp::signature::{
    Kept, KeptHow, LocalSummary, Proof, Signature, Summary, Written, summary_registers,
};
use vect_decomp::{Abi, Partial};
use vect_image::Image;
use vect_ir::Varnode;

const STACK_PAGE: u64 = 0x1000_0000;
const STACK_SIZE: u64 = 0x1_0000;
/// SP вызывающего до `call`: 16-выровнен, под ним тень Win64.
const STACK: u64 = STACK_PAGE + 0xC000;
const ARENA: u64 = 0x2000_0000;
/// По странице арены на общий регистр.
const ARENA_STRIDE: u64 = 0x1_0000;
const RET_ADDR: u64 = 0x3000_0000;

const GP: [R; 16] = [
    R::RAX,
    R::RCX,
    R::RDX,
    R::RBX,
    R::RSP,
    R::RBP,
    R::RSI,
    R::RDI,
    R::R8,
    R::R9,
    R::R10,
    R::R11,
    R::R12,
    R::R13,
    R::R14,
    R::R15,
];
const XMM: [R; 16] = [
    R::XMM0,
    R::XMM1,
    R::XMM2,
    R::XMM3,
    R::XMM4,
    R::XMM5,
    R::XMM6,
    R::XMM7,
    R::XMM8,
    R::XMM9,
    R::XMM10,
    R::XMM11,
    R::XMM12,
    R::XMM13,
    R::XMM14,
    R::XMM15,
];

fn fuel() -> usize {
    std::env::var("VECTRE_SUMMARY_FUEL").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

/// Входное значение общего регистра `n`.
fn gp_seed(n: usize) -> u64 {
    ARENA + n as u64 * ARENA_STRIDE + 0x8000
}

/// Входное значение `xmm{n}`.
fn xmm_seed(n: usize) -> u128 {
    (0x5A5A_C3C3_0000_0000_u128 << 64) | (0xA5A5_0000_0000_0000 | n as u128)
}

/// Регистр сводки → (общий / xmm, номер).
fn reg_of(v: Varnode) -> (bool, usize) {
    if v.offset >= 256 {
        (false, ((v.offset - 256) / 16) as usize)
    } else {
        (true, (v.offset / 8) as usize)
    }
}

/// Движок с образом: код — чтение и исполнение, данные и заголовок —
/// чтение и запись; стек, арена и метка возврата.
fn engine_for(image: &Image) -> Engine<OwnedMemory> {
    let mode = if image.bits() == 64 { EngineMode::Mode64 } else { EngineMode::Mode32 };
    let mut e = Engine::<OwnedMemory>::new(mode);
    let map = |e: &mut Engine<OwnedMemory>, va: u64, len: u64, perm: Permission| {
        let start = va & !0xFFF;
        let end = (va + len + 0xFFF) & !0xFFF;
        let mut a = start;
        while a < end {
            if !e.memory.is_mapped(a) {
                e.memory.map(a, 0x1000, perm).expect("map");
            }
            a += 0x1000;
        }
    };
    let base = image.base();
    let first = image.sections().iter().map(|s| s.start).min().unwrap_or(base + 0x1000);
    if let Some(h) = image.bytes_at(base, (first - base) as usize) {
        map(&mut e, base, first - base, Permission::READ | Permission::WRITE);
        let _ = e.memory.write(base, &h);
    }
    for s in image.sections() {
        let len = s.end.saturating_sub(s.start);
        if len == 0 {
            continue;
        }
        let perm = if s.executable {
            Permission::READ | Permission::EXEC
        } else {
            Permission::READ | Permission::WRITE
        };
        map(&mut e, s.start, len, perm);
        if let Some(b) = image.bytes_at(s.start, len as usize) {
            // Запись в страницы кода — мимо прав, как загрузчик.
            let _ = e.memory.write_code(s.start, &b);
        }
    }
    map(&mut e, STACK_PAGE, STACK_SIZE, Permission::READ | Permission::WRITE);
    map(&mut e, ARENA, 16 * ARENA_STRIDE, Permission::READ | Permission::WRITE);
    map(&mut e, RET_ADDR, 0x1000, Permission::ALL);
    e
}

/// Останавливает прогон на любом прерывании.
struct Trap;

impl HookManager<OwnedMemory> for Trap {
    fn on_interrupt(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        _intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        engine.emu_stop();
        Ok(())
    }
}

#[derive(Default)]
struct Tally {
    functions: usize,
    returned: usize,
    preserved_checked: [usize; 2],
    written_checked: usize,
    violations: Vec<String>,
    /// `preserved` локальной сигнатуры B1 тем же прогоном: проверено, ложных.
    sig_checked: usize,
    sig_false: Vec<String>,
}

/// Что показал один прогон, дошедший до возврата.
struct Outcome {
    /// Регистры сводки, чьё значение на возврате не входное.
    changed: Vec<Varnode>,
    /// SP после возврата и SP, который обещает `purge`.
    sp: (u64, u64),
}

/// Исполнить `entry` со входом из [`gp_seed`]/[`xmm_seed`]. `None` — не
/// дошло до возврата.
fn run(e: &mut Engine<OwnedMemory>, bits: u32, entry: u64, purge: u32) -> Option<Outcome> {
    let wide = bits == 64;
    let mask = if wide { u64::MAX } else { 0xFFFF_FFFF };
    for (n, r) in GP.iter().enumerate() {
        if n != 4 {
            e.reg_write(*r, gp_seed(n) & mask);
        }
    }
    let xmms = if wide { 16 } else { 8 };
    for (n, r) in XMM.iter().take(xmms).enumerate() {
        e.xmm_write(*r, xmm_seed(n));
    }
    e.reg_write(R::RFLAGS, 0x202);
    let sp = if wide { STACK - 0x20 - 8 } else { STACK - 4 };
    let ret = if wide {
        RET_ADDR.to_le_bytes().to_vec()
    } else {
        (RET_ADDR as u32).to_le_bytes().to_vec()
    };
    e.memory.write(sp, &ret).ok()?;
    e.reg_write(R::RSP, sp);
    // Прерывание (`int 0x29` — `__fastfail`, `int3`, `syscall`) кончает путь:
    // за ним исполнитель пошёл бы дальше, а процесс — нет.
    // Возврат — только `RunStop::Until` (remu64 сказал, что дошёл до
    // RET_ADDR); `Stopped` от `Trap`, исчерпание топлива и любой будущий
    // вариант — ранняя остановка: её регистры не результат.
    let mut trap = Trap;
    match e.emu_start_with_reason(entry, RET_ADDR, 0, fuel(), &mut trap).ok()? {
        RunStop::Until => assert_eq!(e.reg_read(R::RIP), RET_ADDR, "Until at {entry:#x}"),
        _ => return None,
    }
    let ptr = if wide { 8 } else { 4 };
    let changed = summary_registers(&Abi::for_bits(bits))
        .into_iter()
        .filter(|&r| {
            let (is_gp, n) = reg_of(r);
            if is_gp {
                e.reg_read(GP[n]) & mask != gp_seed(n) & mask
            } else {
                e.xmm_read(XMM[n]) != xmm_seed(n)
            }
        })
        .collect();
    Some(Outcome { changed, sp: (e.reg_read(R::RSP) & mask, sp + ptr + u64::from(purge)) })
}

/// Утверждения сводки о регистрах — локальной или полной.
struct Claims<'a> {
    may_write: &'a [Written],
    preserved: &'a [Kept],
    purge: u32,
}

impl Claims<'_> {
    fn keeps(&self, r: Varnode) -> Option<Kept> {
        self.preserved.iter().copied().find(|k| k.reg == r)
    }
}

fn local_claims(s: &LocalSummary) -> Claims<'_> {
    Claims { may_write: &s.may_write, preserved: &s.preserved, purge: s.purge }
}

fn full_claims(s: &Summary) -> Claims<'_> {
    Claims { may_write: &s.may_write, preserved: &s.preserved, purge: s.purge }
}

/// Сверить сводку с прогоном.
fn judge(bits: u32, entry: u64, s: &Claims<'_>, o: &Outcome, tally: &mut Tally) {
    if o.sp.0 != o.sp.1 {
        tally
            .violations
            .push(format!("{entry:#x}: SP {:#x} != {:#x} (purge {})", o.sp.0, o.sp.1, s.purge));
    }
    for r in summary_registers(&Abi::for_bits(bits)) {
        let changed = o.changed.contains(&r);
        if let Some(k) = s.keeps(r) {
            tally.preserved_checked[usize::from(k.proof == Proof::AssumedCallee)] += 1;
            if changed {
                tally
                    .violations
                    .push(format!("{entry:#x}: {r:?} заявлен сохранённым ({k:?}), а изменён"));
            }
        } else if changed {
            tally.written_checked += 1;
        }
        if changed && !s.may_write.iter().any(|w| w.reg == r) {
            tally.violations.push(format!("{entry:#x}: {r:?} изменён, а в may_write нет"));
        }
    }
}

/// Что получает судья одного прогона.
struct Run<'a> {
    bits: u32,
    entry: u64,
    local: &'a LocalSummary,
    /// Полная сводка, если она `done`.
    full: Option<&'a Summary>,
    sig: &'a Signature,
    outcome: &'a Outcome,
}

/// Судья: прогон, ведомость локальной сводки, ведомость полной.
type JudgeOne<'a> = dyn FnMut(&Run<'_>, &mut Tally, &mut Tally) + 'a;

impl Tally {
    /// Прибавить ведомость одного бинаря.
    fn add(&mut self, t: Tally, name: &str) {
        self.functions += t.functions;
        self.returned += t.returned;
        self.preserved_checked[0] += t.preserved_checked[0];
        self.preserved_checked[1] += t.preserved_checked[1];
        self.written_checked += t.written_checked;
        self.violations.extend(t.violations.into_iter().map(|v| format!("{name}: {v}")));
        self.sig_checked += t.sig_checked;
        self.sig_false.extend(t.sig_false.into_iter().map(|v| format!("{name}: {v}")));
    }

    fn line(&self) -> String {
        format!(
            "сводок {}, вернулись {}, сохранённых проверено {} (доказ.) + {} (допущ.), \
             испорченных {}, ложных {}",
            self.functions,
            self.returned,
            self.preserved_checked[0],
            self.preserved_checked[1],
            self.written_checked,
            self.violations.len()
        )
    }
}

/// Прогнать корпус: `judge_one` получает сводки, локальную сигнатуру и
/// прогон каждой функции с локальной сводкой `done`, дошедшей до возврата.
/// Ведомости — локальной сводки и полной.
fn each_run(judge_one: &mut JudgeOne<'_>) -> (Tally, Tally) {
    let mut all = Tally::default();
    let mut all_full = Tally::default();
    for (exe, _) in corpus_pairs() {
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let image = img.parsed(&db);
        let bits = image.bits();
        let mut e = engine_for(image);
        let mut t = Tally::default();
        let mut tf = Tally::default();
        for &entry in functions(&db, img).iter() {
            let f = Function::new(&db, entry);
            let s: &Partial<LocalSummary> = vect_db::local_summary(&db, img, f);
            if !s.done {
                continue;
            }
            t.functions += 1;
            let full = vect_db::summary(&db, img, f);
            let full = full.done.then_some(&full.value);
            tf.functions += usize::from(full.is_some());
            let Some(o) = run(&mut e, bits, entry, s.value.purge) else { continue };
            t.returned += 1;
            tf.returned += usize::from(full.is_some());
            let sig = &vect_db::local_signature(&db, img, f).value;
            let r = Run { bits, entry, local: &s.value, full, sig, outcome: &o };
            judge_one(&r, &mut t, &mut tf);
        }
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        eprintln!(
            "{name}: {}; B1 preserved {} / ложных {}; полная: {}",
            t.line(),
            t.sig_checked,
            t.sig_false.len(),
            tf.line()
        );
        all.add(t, &name);
        all_full.add(tf, &name);
    }
    (all, all_full)
}

#[test]
fn summary_claims_hold_under_execution() {
    let (all, full) = each_run(&mut |r, t, tf| {
        judge(r.bits, r.entry, &local_claims(r.local), r.outcome, t);
        if let Some(s) = r.full {
            judge(r.bits, r.entry, &full_claims(s), r.outcome, tf);
        }
        for &reg in &r.sig.preserved {
            t.sig_checked += 1;
            if r.outcome.changed.contains(&reg) {
                t.sig_false.push(format!("{:#x}: {reg:?}", r.entry));
            }
        }
    });
    eprintln!(
        "ИТОГ: {} ({:.1} % вернулись); B1 preserved {} / ложных {}",
        all.line(),
        100.0 * all.returned as f64 / all.functions.max(1) as f64,
        all.sig_checked,
        all.sig_false.len()
    );
    eprintln!("ИТОГ полной сводки: {}", full.line());
    for v in all.violations.iter().chain(&all.sig_false).take(40) {
        eprintln!("  {v}");
    }
    for v in full.violations.iter().take(40) {
        eprintln!("  полная: {v}");
    }
    assert!(all.returned * 4 >= all.functions, "оракул проверил меньше четверти функций");
    assert!(all.violations.is_empty(), "{} ложных утверждений сводки", all.violations.len());
    assert!(all.sig_false.is_empty(), "{} ложных preserved сигнатуры", all.sig_false.len());
    assert!(full.returned * 4 >= full.functions, "оракул проверил меньше четверти полных сводок");
    assert!(
        full.violations.is_empty(),
        "{} ложных утверждений полной сводки",
        full.violations.len()
    );
}

/// Оракул умеет падать: сводка «сохраняет всё, не портит ничего» на тех же
/// прогонах лжёт о каждом изменившемся регистре.
#[test]
fn the_oracle_catches_a_summary_that_keeps_everything() {
    let (all, _) = each_run(&mut |r, t, _| {
        let preserved: Vec<Kept> = summary_registers(&Abi::for_bits(r.bits))
            .into_iter()
            .map(|reg| Kept { reg, how: KeptHow::Untouched, proof: Proof::Proven })
            .collect();
        let liar = Claims { may_write: &[], preserved: &preserved, purge: r.local.purge };
        judge(r.bits, r.entry, &liar, r.outcome, t);
    });
    assert!(all.returned > 0);
    // По два на каждый изменившийся регистр: «заявлен сохранённым» и «нет в
    // may_write».
    assert!(all.violations.len() > 1000, "{}", all.violations.len());
}
