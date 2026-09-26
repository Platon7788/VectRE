//! Оракул кэша (спек §7): инкрементальная база против базы без мемо.
//!
//! Стадия A4 обещает одно: после патча кэш отвечает так же, как если бы всё
//! сосчитали заново. Обещание проверяется числом — [`step`] патчит байт,
//! считает SSA всех функций на живой базе, считает пересчёты, потом открывает
//! *свежую* базу, накладывает на неё те же патчи до первого запроса и
//! сравнивает — по `PartialEq` результата `vir_ssa`, а печать идёт только в
//! текст расхождения. У свежей базы нет ни одного мемо — для salsa это и
//! есть «с нуля»: каждый запрос исполняется по патченным страницам. Байты
//! файла с наложенными патчами здесь не строятся: образ не отдаёт отображения
//! адреса в смещение файла, а `patch` по адресу говорит то же самое.
//!
//! Переписи (`census`, `ssa_census`) сверяются со свежей базой только на
//! последнем шаге прогона (рулинг R5): свежая база считает каждый вердикт с
//! нуля — `compare_one` на четырёх состояниях по всем функциям, — и делать
//! это K раз на образ было бы ценой ворот, а не проверкой. Мемо переписей
//! на живой базе заводит [`warm`] — до первого патча, как и `vir_ssa`: так
//! последний шаг сверяет со свежей базой не перепись, посчитанную только
//! что с нуля, а мемо, K раз перепроверенное по зависимостям, — и дефект
//! учёта зависимостей в запросах по функции ему виден. SSA каждой функции
//! сверяется на каждом шаге.
//!
//! Расхождение — дефект учёта зависимостей (страница прочитана мимо salsa,
//! `PartialEq` результата неполон, нахлёст не обновлён) и чинится в
//! `pages`/`queries`, а не здесь.

use std::collections::BTreeSet;

use vect_analysis::{CodeSource, SsaBuildError};
use vect_ir::SsaFunc;

use crate::queries::{Function, cfg, functions, vir_ssa};
use crate::{Database, Db, ImageInput, PageSource, PatchError, census, open, patch, ssa_census};

/// Один запланированный патч: байт `addr` в теле функции `function` получает
/// значение `byte`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchPlan {
    pub function: u64,
    pub addr: u64,
    pub byte: u8,
}

/// Где кэш разошёлся со свежей базой: функция и первая отличающаяся строка.
/// `function: None` — расхождение переписи по всему образу, не функции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheDivergence {
    pub function: Option<u64>,
    pub what: String,
}

/// Итог одного шага [`step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrementalReport {
    /// Сколько функций нашла инкрементальная база после патча.
    pub functions: usize,
    /// У скольких из них `vir_ssa` исполнился заново.
    pub reexecuted_ssa: usize,
    /// У скольких — `cfg` (читатели патченной страницы, включая тех, чей граф
    /// не изменился и откатился по дате).
    pub reexecuted_cfg: usize,
    pub divergences: Vec<CacheDivergence>,
    /// Переписи `census` и `ssa_census(CENSUS_STATES)` инкрементальной базы
    /// равны переписям свежей — по `PartialEq`, поле за полем. `None` — на
    /// этом шаге не сверялись (шаг не последний). Неравенство лежит и в
    /// `divergences` — с `function: None`: у переписи нет функции.
    pub census_equal: Option<bool>,
}

/// Сколько состояний у `ssa_census` в сравнении: те же четыре, что у ворот
/// A3 (спек §7).
pub const CENSUS_STATES: usize = 4;

/// Xorshift64 — детерминированный выбор без зависимостей: одно зерно даёт
/// один план на любой машине.
struct XorShift(u64);

impl XorShift {
    fn new(seed: u64) -> Self {
        // Нулевое состояние xorshift не покидает никогда — подменяем.
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Зерно по умолчанию — одно у ворот и у `vectre incremental`, чтобы число из
/// журнала воспроизводилось командой.
pub const SEED: u64 = 0xA4_2026;

/// Спланировать `k` патчей по функциям из `functions(db, img)`.
///
/// Функция — случайная по xorshift от `seed`; байт — середина первого её
/// блока длиной ≥ 4 (не вход функции: патч входа менял бы, что такое
/// функция, а измеряется пересчёт её тела); значение — старый байт `^ 0x01`,
/// не `nop`: как правило, меняется и семантика, а где нет (бит REX.B у
/// RIP-относительного операнда), подъём равен прежнему, и что `vir_ssa` тогда
/// не исполняется заново — тоже число оракула. Функции без такого блока
/// пропускаются, адреса не повторяются. План короче `k`, только если
/// кандидатов в образе меньше — попыток конечное число.
pub fn plan_patches(db: &dyn Db, img: ImageInput, k: usize, seed: u64) -> Vec<PatchPlan> {
    let all = functions(db, img);
    let mut rng = XorShift::new(seed);
    let mut plan: Vec<PatchPlan> = Vec::with_capacity(k);
    if all.is_empty() {
        return plan;
    }
    let src = PageSource::new(db, img);
    let attempts = k.saturating_mul(16).saturating_add(all.len());
    for _ in 0..attempts {
        if plan.len() == k {
            break;
        }
        let function = all[(rng.next() % all.len() as u64) as usize];
        let graph = cfg(db, img, Function::new(db, function));
        let Some((_, block)) = graph.blocks().find(|(_, b)| b.end - b.start >= 4) else { continue };
        let addr = block.start + (block.end - block.start) / 2;
        if addr == function || plan.iter().any(|p| p.addr == addr) {
            continue;
        }
        // Блок графа лежит в коде — иначе `recover_cfg` его бы не построил.
        let Some(old) = src.bytes_at(addr, 1) else { continue };
        plan.push(PatchPlan { function, addr, byte: old[0] ^ 0x01 });
    }
    plan
}

/// Имя запроса из записи `executed`: `vir_ssa(Id(7))` → `vir_ssa`.
fn name(entry: &str) -> &str {
    entry.split('(').next().unwrap_or(entry)
}

/// Прогреть базу: `vir_ssa` всех функций и обе переписи (`census`,
/// `ssa_census(CENSUS_STATES)`), буфер пересчётов — очищен. Возвращает
/// число функций. Без прогрева первый [`step`] считал бы пересчётом всё, что
/// просто ещё не считалось, а последний сверял бы со свежей базой перепись,
/// посчитанную с нуля только что (см. шапку модуля).
pub fn warm(db: &mut Database, img: ImageInput) -> usize {
    let entries = functions(db, img);
    for &entry in entries {
        vir_ssa(db, img, Function::new(db, entry));
    }
    census(db, img);
    ssa_census(db, img, CENSUS_STATES);
    db.take_executed();
    entries.len()
}

/// Результат `vir_ssa` функции: `Err` такой же законный результат запроса,
/// как и `Ok`, и сравниваются они по `PartialEq` — структурой, не печатью.
fn ssa_of(db: &Database, img: ImageInput, entry: u64) -> &Result<SsaFunc, SsaBuildError> {
    vir_ssa(db, img, Function::new(db, entry))
}

/// Текст SSA или ошибки — только чтобы назвать строку расхождения.
fn ssa_text(ssa: &Result<SsaFunc, SsaBuildError>) -> String {
    match ssa {
        Ok(ssa) => ssa.to_string(),
        Err(e) => format!("{e}"),
    }
}

/// Строка расхождения двух SSA, уже неравных по `PartialEq`: первая
/// отличающаяся строка печати. Если печать совпала, — сказать это, а не
/// молчать: структуры различаются тем, чего `Display` не показывает.
fn ssa_difference(
    cached: &Result<SsaFunc, SsaBuildError>,
    recomputed: &Result<SsaFunc, SsaBuildError>,
) -> String {
    let (cached, recomputed) = (ssa_text(cached), ssa_text(recomputed));
    if cached == recomputed {
        return "структуры различаются, печать совпадает".to_owned();
    }
    let (line, l, r) = first_difference(&cached, &recomputed);
    format!("строка {line}: кэш `{l}`, свежая `{r}`")
}

/// Первая строка, которой тексты различаются: `(номер, слева, справа)`.
fn first_difference<'a>(a: &'a str, b: &'a str) -> (usize, &'a str, &'a str) {
    let mut left = a.lines();
    let mut right = b.lines();
    let mut n = 1;
    loop {
        match (left.next(), right.next()) {
            (Some(l), Some(r)) if l == r => n += 1,
            (l, r) => return (n, l.unwrap_or("<конец>"), r.unwrap_or("<конец>")),
        }
    }
}

/// Строка расхождения двух переписей: первая отличающаяся строка их
/// `{:#?}` — поле за полем, как их печатает `Debug`.
fn census_difference<T: std::fmt::Debug>(what: &str, cached: &T, recomputed: &T) -> String {
    let (cached, recomputed) = (format!("{cached:#?}"), format!("{recomputed:#?}"));
    let (line, l, r) = first_difference(&cached, &recomputed);
    format!("{what}: строка {line}: кэш `{l}`, свежая `{r}`")
}

/// Один шаг оракула: наложить `next` на живую базу, пересчитать, сверить со
/// свежей базой, на которой лежат `applied` и `next`.
///
/// Пересчёты считаются по одной функции: `vir_ssa(f)`, затем `take_executed`
/// — и записи относятся к `f`. Ручки функций создаются вне запросов: у
/// интернированного значения, созданного внутри запроса, чья длительность
/// `LOW`, salsa вправе
/// отобрать идентификатор. `next` добавляется в `applied` в конце; патч, который
/// не лёг (`plan_patches` выбирает только адреса в коде, но план — значение, и
/// его можно составить руками), — `Err`, и в `applied` не попадает.
///
/// `compare_census` — сверять ли переписи: вызывающий ставит `true` на
/// последнем шаге прогона (см. шапку модуля).
pub fn step(
    db: &mut Database,
    img: ImageInput,
    file: &[u8],
    applied: &mut Vec<PatchPlan>,
    next: PatchPlan,
    compare_census: bool,
) -> Result<IncrementalReport, PatchError> {
    patch(db, next.addr, &[next.byte])?;
    db.take_executed();

    let entries: Vec<u64> = functions(db, img).clone();
    let (mut reexecuted_cfg, mut reexecuted_ssa) = (0, 0);
    for &entry in &entries {
        vir_ssa(db, img, Function::new(db, entry));
        for e in db.take_executed() {
            match name(&e) {
                "cfg" => reexecuted_cfg += 1,
                "vir_ssa" => reexecuted_ssa += 1,
                _ => {}
            }
        }
    }

    let (mut fresh, fimg) = open(file).expect("the file opened once already");
    for p in applied.iter().chain(std::iter::once(&next)) {
        patch(&mut fresh, p.addr, &[p.byte])?;
    }

    // Множества функций — по возрастанию адреса, и расхождения в том же
    // порядке: по адресу, у общих функций — сверка SSA.
    let mut divergences = Vec::new();
    let cached_set: BTreeSet<u64> = entries.iter().copied().collect();
    let fresh_set: BTreeSet<u64> = functions(&fresh, fimg).iter().copied().collect();
    for &entry in cached_set.union(&fresh_set) {
        let what = match (cached_set.contains(&entry), fresh_set.contains(&entry)) {
            (true, true) => {
                let (cached, recomputed) = (ssa_of(db, img, entry), ssa_of(&fresh, fimg, entry));
                if cached == recomputed {
                    continue;
                }
                ssa_difference(cached, recomputed)
            }
            (false, true) => "есть в свежей базе, нет в кэше".to_owned(),
            (true, false) => "есть в кэше, нет в свежей базе".to_owned(),
            (false, false) => unreachable!("an element of a union lies in a side"),
        };
        divergences.push(CacheDivergence { function: Some(entry), what });
    }

    let census_equal = compare_census.then(|| {
        let mut equal = true;
        let (cached, recomputed) = (census(db, img), census(&fresh, fimg));
        if cached != recomputed {
            equal = false;
            divergences.push(CacheDivergence {
                function: None,
                what: census_difference("census", cached, recomputed),
            });
        }
        let (cached, recomputed) =
            (ssa_census(db, img, CENSUS_STATES), ssa_census(&fresh, fimg, CENSUS_STATES));
        if cached != recomputed {
            equal = false;
            divergences.push(CacheDivergence {
                function: None,
                what: census_difference("ssa_census", cached, recomputed),
            });
        }
        equal
    });

    applied.push(next);
    Ok(IncrementalReport {
        functions: entries.len(),
        reexecuted_ssa,
        reexecuted_cfg,
        divergences,
        census_equal,
    })
}
