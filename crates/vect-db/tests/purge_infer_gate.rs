//! Оракул вывода снятий стека (`vect_analysis::infer_call_purges`).
//!
//! Истина без внешних данных: у вызова функции *внутри* образа снятие
//! известно по её `ret N` (`queries::purge_sites` → `by_body`). Оракул
//! прячет все такие снятия функции разом — вывод видит их так же, как
//! импорт или `call reg`, — выводит их заново из баланса стека и сравнивает
//! с `ret N`. Это строже настоящего применения: там известные снятия
//! участвуют в уравнениях, здесь каждое из них — лишнее неизвестное.
//!
//! Счёт раздельный по [`PurgeKind`]: доказанное снятие обязано совпадать
//! всегда (`purges_of` подставляет в SSA только его), догадка меряется,
//! чтобы решение «догадки в SSA не идут» было замером, а не верой.
//!
//! - Корпус x86 (`corpus_gate`-бинари) — ворота: ни одного неверного
//!   доказанного снятия и не меньше [`MIN_PROVEN_SHARE`] доказанных.
//! - Настоящие образы — `VECTRE_PURGE_IMAGES` (пути через `;`), `--ignored`:
//!   печать тех же счётчиков (Engine.dll, SysWOW64).
//!
//! **Замер 2026-11-10** (корпус и восемь образов: Engine.dll AdenLand,
//! SysWOW64 kernelbase, user32, ntdll, gdi32full, shell32, mshtml, combase):
//! спрятано 587 428 вызовов, доказано 170 365, неверных доказанных — 1;
//! догадки верны в 82 % (Engine.dll — 56 %), поэтому в SSA идут только
//! доказанные. Единственный промах — Engine.dll `0x35aeb78`: дамп без имён
//! импорта, `TerminateProcess(GetCurrentProcess())` обработчика `/GS` не
//! узнать (R21, просьба rdex 10); на деле там снятие известно по телу
//! вызываемого, и вывод не применяется.
//!
//! Что оракул нашёл и что исправлено по нему (было 269 неверных на тех же
//! образах): очистка `add esp` как факт — только при возврате к сильной
//! точке покоя с покрытием всего положенного (частичное покрытие —
//! совпадение, остаток — снятие кадра); `sub esp, N` в теле — место под
//! аргумент, не точка покоя; `push ecx` в прологе — не сохранение;
//! `TerminateProcess` своего процесса и `RpcRaiseException` не
//! возвращаются; функция, пишущая SP из памяти (`__EH_prolog3`), — не
//! «ret 0», а `StackEffect::Reshapes`; слияние, откуда `ret` недостижим,
//! SP не связывает.

mod common;
use common::corpus::*;

use vect_analysis::{PurgeKind, infer_call_purges};
use vect_db::ImageInput;
use vect_db::queries::{Function, functions, purge_sites, vir_low};
use vect_ir::ImageHashMap;

/// Нижняя граница доли доказанных среди спрятанных на корпусе x86: замер
/// 2026-11-10 — 4013 из 9435 (42.5 %).
const MIN_PROVEN_SHARE: f64 = 0.42;

#[derive(Debug, Default)]
struct Tally {
    hidden: usize,
    proven_ok: usize,
    proven_bad: usize,
    guess_ok: usize,
    guess_bad: usize,
    no_answer: usize,
    /// Первые неверные доказанные — для разбора.
    bad: Vec<String>,
}

impl Tally {
    fn add(&mut self, o: &Tally) {
        self.hidden += o.hidden;
        self.proven_ok += o.proven_ok;
        self.proven_bad += o.proven_bad;
        self.guess_ok += o.guess_ok;
        self.guess_bad += o.guess_bad;
        self.no_answer += o.no_answer;
        self.bad.extend(o.bad.iter().take(20usize.saturating_sub(self.bad.len())).cloned());
    }

    fn line(&self, name: &str) -> String {
        let pct = |n: usize, d: usize| if d == 0 { 0.0 } else { 100.0 * n as f64 / d as f64 };
        let proven = self.proven_ok + self.proven_bad;
        let guess = self.guess_ok + self.guess_bad;
        format!(
            "{name}: hidden {}, proven {proven} ({:.1}%, wrong {}), guessed {guess} (right {:.1}%), no answer {}",
            self.hidden,
            pct(proven, self.hidden),
            self.proven_bad,
            pct(self.guess_ok, guess),
            self.no_answer,
        )
    }
}

fn measure(db: &vect_db::Database, img: ImageInput, name: &str) -> Tally {
    let mut t = Tally::default();
    for entry in functions(db, img) {
        let low = vir_low(db, img, Function::new(db, entry));
        if low.bits == 64 || !low.is_complete() {
            continue;
        }
        let sites = purge_sites(db, img, low);
        if sites.by_body.is_empty() {
            continue;
        }
        let mut unknown = sites.unknown.clone();
        unknown.extend(sites.by_body.keys().copied());
        unknown.sort_unstable();
        let hidden = sites.by_body.len();
        t.hidden += hidden;
        let Some(got) =
            infer_call_purges(low, &ImageHashMap::default(), &unknown, &sites.reshaping)
        else {
            t.no_answer += hidden;
            continue;
        };
        for (&at, &truth) in &sites.by_body {
            match got.purges.get(&at) {
                None => t.no_answer += 1,
                Some(&(p, PurgeKind::Proven)) if p == truth => t.proven_ok += 1,
                Some(&(p, PurgeKind::Proven)) => {
                    t.proven_bad += 1;
                    if t.bad.len() < 20 {
                        t.bad.push(format!("{name} {entry:#x} call {at:#x}: {p} vs ret {truth}"));
                    }
                }
                Some(&(p, PurgeKind::Guessed)) if p == truth => t.guess_ok += 1,
                Some(_) => t.guess_bad += 1,
            }
        }
    }
    t
}

#[test]
fn every_proven_purge_matches_the_callee_ret_on_the_x86_corpus() {
    let mut total = Tally::default();
    for (exe, _pdb) in corpus_pairs() {
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        if !name.contains("-x86-") {
            continue;
        }
        let (db, img) = vect_db::open(&std::fs::read(&exe).unwrap()).unwrap();
        let t = measure(&db, img, &name);
        println!("{}", t.line(&name));
        total.add(&t);
    }
    println!("{}", total.line("x86 corpus"));
    assert!(total.hidden > 0, "the corpus has in-image x86 calls");
    assert!(total.bad.is_empty() && total.proven_bad == 0, "wrong proven purges: {:#?}", total.bad);
    let share = (total.proven_ok as f64) / (total.hidden as f64);
    assert!(share >= MIN_PROVEN_SHARE, "proven share {share:.3} < {MIN_PROVEN_SHARE}");
}

#[test]
#[ignore = "замер на настоящих образах: VECTRE_PURGE_IMAGES=путь;путь"]
fn purge_inference_on_real_images() {
    let paths = std::env::var("VECTRE_PURGE_IMAGES").unwrap_or_default();
    let mut total = Tally::default();
    for path in paths.split(';').filter(|p| !p.is_empty()) {
        let Some((db, img)) = std::fs::read(path).ok().and_then(|b| vect_db::open(&b).ok()) else {
            println!("{path}: не открылся");
            continue;
        };
        let name = std::path::Path::new(path).file_name().unwrap().to_string_lossy().into_owned();
        let t = measure(&db, img, &name);
        println!("{}", t.line(&name));
        total.add(&t);
    }
    println!("{}", total.line("total"));
    println!("wrong proven: {:#?}", total.bad);
}
