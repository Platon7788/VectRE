//! Ворота памяти — модель памяти по слоям
//! (`docs/architecture/2026-09-25-memory-model.md`).
//!
//! Что проверяется — не потолок в мегабайтах, а форма роста:
//!
//! 1. **L1 растёт линейно с малой константой.** Автоанализ
//!    ([`function_summary`] на каждую функцию — ровно то, что зовёт воркер
//!    UI) оставляет в базе CFG функций, и прирост частных байт на блок CFG
//!    не больше [`L1_BYTES_PER_BLOCK`] — на каждом из образов разного
//!    масштаба. Регрессия вида «мемо текста/IR на функцию» даёт килобайты
//!    на блок и валит ворота на любом образе.
//! 2. **L2 — плато, а не рост.** Листинг ([`listing`], представление)
//!    всех функций строится и отпускается: память после второй половины
//!    прохода не выше, чем после первой, с допуском [`L2_SLACK_MB`] на
//!    фрагментацию кучи. Мемоизируй листинг снова — вторая половина
//!    добавит сотни мегабайт на крупном образе.
//! 3. **Клики декомпиляции держат рабочий набор, а не замыкание** (BD-11).
//!    `high` + печать C по 200 функциям с вытеснением L2 после каждого
//!    клика, как воркер UI: остаток на функцию, до которой дошли клики, не
//!    больше [`CLICK_KEPT_KB_PER_FN`], повтор тех же кликов — не больше
//!    [`CLICK_SLACK_MB`]. То же без вытеснения — отчёт
//!    `decompile_clicks_report` (opt-in, `--ignored`).
//!
//! Образы — из System32 (есть на любой машине разработчика) трёх масштабов;
//! `VECTRE_MEMORY_SAMPLE=<путь>` добавляет свой (L2.exe владельца, дамп) и
//! заменяет combase в воротах кликов. Нет образа — он пропускается. Замер —
//! частные байты процесса, поэтому тесты файла идут по очереди (`SERIAL`).
//!
//! Замеры 2026-09-25/26 (release): см. таблицы в модели памяти.
#![allow(clippy::print_stderr)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_db::queries::{Function, functions};
use vect_db::{INTERACTIVE_WORKING_SET, function_summary, listing, open_path};

/// Прирост частных байт на блок CFG после автоанализа. Замер: 120–320
/// байт на блок (CFG ~75 байт на блок + рёбра зависимостей salsa на
/// страницы и вызываемых + сводки noreturn); удвоенный запас — на
/// разброс аллокатора, не на новые мемо на функцию.
const L1_BYTES_PER_BLOCK: f64 = 640.0;

/// Допуск плато L2: вторая половина прохода по листингам может поднять
/// частные байты не больше чем на столько (фрагментация кучи, рабочие
/// буферы самой большой функции).
const L2_SLACK_MB: f64 = 64.0;

/// Потолок остатка после кликов с вытеснением (BD-11), на функцию, до
/// которой дошли клики (замыкание по графу вызовов). Замер на combase: живых
/// данных ~5 КБ (CFG, сигнатура, пустые мемо с рёбрами), всего 22–36 КБ —
/// остальное страницы кучи, которые держат выжившие мелкие объекты после
/// переходного пика клика (с базой они уходят). Без вытеснения — ~190 КБ.
const CLICK_KEPT_KB_PER_FN: f64 = 80.0;

/// Допуск повторного прохода по тем же кликам: вытесненное считается
/// заново и снова вытесняется, память не копится.
const CLICK_SLACK_MB: f64 = 64.0;

/// Частные байты — на процесс: тесты этого файла мерят по очереди.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn private_mb() -> f64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0.0 };
    let Ok(mut s) = System::new() else { return 0.0 };
    s.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    s.process(pid).map_or(0.0, |p| p.virtual_memory() as f64 / 1_048_576.0)
}

fn samples() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = [
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\System32\combase.dll",
        r"C:\Windows\System32\shell32.dll",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(p) = std::env::var_os("VECTRE_MEMORY_SAMPLE") {
        out.push(PathBuf::from(p));
    }
    out.retain(|p| vect_image::test_input::present(p));
    out
}

/// Сколько мемо держит каждый запрос — чтобы регрессия ворот сразу
/// называла виновника («мемо `X` на каждую функцию»). `memory_usage`
/// берёт базу исключительно: клонов быть не должно. Вытесненное мемо (без
/// значения, с рёбрами) тоже считается. Возвращает число мемо по имени.
fn print_memos(db: &mut vect_db::Database, top: usize) -> HashMap<String, usize> {
    let info = (db as &mut dyn salsa::Database).memory_usage();
    let mut q: Vec<_> = info.queries.iter().collect();
    q.sort_by_key(|(name, i)| (std::cmp::Reverse(i.count()), format!("{name:?}")));
    for (name, i) in q.iter().take(top) {
        eprintln!(
            "    memo {name:?}: {} entries, {} KB inline, {} KB metadata (edges)",
            i.count(),
            i.size_of_fields() / 1024,
            i.size_of_metadata() / 1024
        );
    }
    q.iter().map(|(name, i)| (name.to_string(), i.count())).collect()
}

struct Measured {
    functions: usize,
    blocks: u64,
    l1_mb: f64,
    l2_first_mb: f64,
    l2_second_mb: f64,
}

fn measure(path: &Path) -> Measured {
    let (db, img) = open_path(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    db.set_telemetry(false);
    let found = functions(&db, img).clone();
    // Точка отсчёта — после discovery: она сама по себе не предмет ворот.
    let base = private_mb();
    let t = Instant::now();
    let mut blocks = 0u64;
    for &a in &found {
        blocks += u64::from(function_summary(&db, img, Function::new(&db, a)).blocks);
    }
    let after_l1 = private_mb();
    let l1_secs = t.elapsed().as_secs_f64();
    // L2: листинг каждой функции — построить и отпустить.
    let half = found.len() / 2;
    let mut sink = 0usize;
    for &a in &found[..half] {
        sink += listing(&db, img, Function::new(&db, a)).blocks.len();
    }
    let after_first = private_mb();
    for &a in &found[half..] {
        sink += listing(&db, img, Function::new(&db, a)).blocks.len();
    }
    let after_second = private_mb();
    let mut db = db;
    let _ = print_memos(&mut db, 8);
    eprintln!(
        "{}: {} fns, {blocks} blocks, L1 +{:.1} MB ({:.0} B/block, {:.0} B/fn, {:.2} ms/fn), \
         L2 half +{:.1} MB, second half +{:.1} MB ({sink} listed blocks)",
        path.display(),
        found.len(),
        after_l1 - base,
        (after_l1 - base) * 1_048_576.0 / blocks.max(1) as f64,
        (after_l1 - base) * 1_048_576.0 / found.len().max(1) as f64,
        l1_secs * 1000.0 / found.len().max(1) as f64,
        after_first - after_l1,
        after_second - after_first,
    );
    Measured {
        functions: found.len(),
        blocks,
        l1_mb: after_l1 - base,
        l2_first_mb: after_first - after_l1,
        l2_second_mb: after_second - after_first,
    }
}

#[test]
fn autoanalyze_memory_is_linear_in_cfg_and_listing_is_a_plateau() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let samples = samples();
    if samples.is_empty() {
        vect_image::test_input::missing(format_args!("no sample images on this host"));
        return;
    }
    for path in &samples {
        let m = measure(path);
        if m.functions == 0 {
            continue;
        }
        let per_block = m.l1_mb * 1_048_576.0 / m.blocks.max(1) as f64;
        assert!(
            per_block <= L1_BYTES_PER_BLOCK,
            "{}: autoanalyze keeps {per_block:.0} B per CFG block (budget {L1_BYTES_PER_BLOCK}) — \
             something per-function heavy is memoized again",
            path.display()
        );
        assert!(
            m.l2_second_mb <= L2_SLACK_MB,
            "{}: listing pass keeps growing (+{:.1} MB over the first half, +{:.1} MB over the \
             second) — listings are retained instead of released",
            path.display(),
            m.l2_first_mb,
            m.l2_second_mb
        );
    }
}

/// Образ для ворот кликов: `VECTRE_MEMORY_SAMPLE` или combase.dll (15,8k
/// функций; клики по первым 200 функциям поднимают по графу вызовов
/// замыкание в ~9,3 тыс. функций — худший случай System32, на котором BD-11
/// и заведён).
fn click_sample() -> Option<PathBuf> {
    let path = std::env::var_os("VECTRE_MEMORY_SAMPLE")
        .map_or_else(|| PathBuf::from(r"C:\Windows\System32\combase.dll"), PathBuf::from);
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{} not present", path.display()));
        None
    }
}

/// Сколько кликов: `VECTRE_MEMORY_CLICKS` или 200.
fn click_count() -> usize {
    std::env::var("VECTRE_MEMORY_CLICKS").ok().and_then(|s| s.parse().ok()).unwrap_or(200)
}

struct Clicks {
    clicks: usize,
    /// Функции, до которых дошли клики (мемо `vir_low` — и живые, и
    /// вытесненные): замыкание по графу вызовов.
    touched: usize,
    /// Всё, что осталось после первого прохода кликов.
    kept_mb: f64,
    /// Прирост за второй проход по тем же функциям.
    repeat_mb: f64,
    /// Наибольший прирост одного клика до вытеснения — переходный пик.
    heaviest: (f64, u64),
    ms_per_click: f64,
}

/// Один «клик» — то, что считает полный снимок UI
/// (`vect-ui::worker::snapshot::snapshot_of`): `high` (маска подозрительного) и
/// `decompile_with_names` (читает `high`, `structure`, `signature`,
/// `types`).
fn click(db: &vect_db::Database, img: vect_db::ImageInput, entry: u64) {
    let f = Function::new(db, entry);
    let _ = vect_db::high(db, img, f);
    let _ = vect_db::decompile_with_names(db, img, f, None);
}

/// Клики по первым `clicks` функциям образа, дважды: второй проход по тем
/// же функциям — это «вернулся к уже открытому». При 200 кликах второй
/// проход переходит 256-е вытеснение — новую ревизию salsa (счётчик отмен
/// восьмибитный): её цена тоже в замере. С `evict` — рабочий набор
/// [`INTERACTIVE_WORKING_SET`] и [`vect_db::Database::try_evict_l2`] после
/// каждого клика, как воркер UI между заданиями.
fn click_pass(path: &Path, clicks: usize, evict: bool) -> Clicks {
    let (mut db, img) = open_path(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    db.set_telemetry(false);
    if evict {
        db.set_decomp_working_set(INTERACTIVE_WORKING_SET);
    }
    let found = functions(&db, img).clone();
    let n = clicks.min(found.len());
    let base = private_mb();
    let t = Instant::now();
    let mut heaviest = (0.0f64, 0u64);
    let mut after_first = base;
    let mut slowest_evict_ms = 0.0f64;
    for pass in 0..2 {
        for &a in &found[..n] {
            let before = private_mb();
            click(&db, img, a);
            let grown = private_mb() - before;
            if grown > heaviest.0 {
                heaviest = (grown, a);
            }
            if evict {
                let t = Instant::now();
                assert!(db.try_evict_l2(), "no other handles here — eviction must not be refused");
                slowest_evict_ms = slowest_evict_ms.max(t.elapsed().as_secs_f64() * 1000.0);
            }
        }
        if pass == 0 {
            after_first = private_mb();
        }
    }
    let end = private_mb();
    let ms_per_click = t.elapsed().as_secs_f64() * 1000.0 / (2 * n).max(1) as f64;
    let counts = print_memos(&mut db, 16);
    // Затронутые клики функции — те, чьи L1 остались в базе: до MEM-1a
    // каждую поднимал `vir_low` (Low вызываемых для `stack_effect`, SSA
    // вызывающих для сигнатуры), теперь L1 строит Low/SSA транзитно, и мемо
    // `vir_low` есть только у кликнутых — счёт по `call_facts` /
    // `stack_effect` (L1 на функцию).
    let touched = ["vir_low", "call_facts", "stack_effect"]
        .iter()
        .filter_map(|q| counts.get(*q).copied())
        .max()
        .unwrap_or(0);
    drop(db);
    let released = private_mb();
    eprintln!(
        "{}: {n} clicks ({}): {touched} functions touched, kept +{:.0} MB ({:.1} KB per touched \
         function), repeated clicks +{:.1} MB, {ms_per_click:.1} ms/click; heaviest click {:#x} \
         +{:.0} MB before eviction, slowest eviction {slowest_evict_ms:.1} ms; +{:.0} MB once \
         the database is dropped",
        path.display(),
        if evict { "working set, evicted after each" } else { "no eviction" },
        after_first - base,
        (after_first - base) * 1024.0 / touched.max(1) as f64,
        end - after_first,
        heaviest.1,
        heaviest.0,
        released - base,
    );
    Clicks {
        clicks: n,
        touched,
        kept_mb: after_first - base,
        repeat_mb: end - after_first,
        heaviest,
        ms_per_click,
    }
}

/// Слой L2 конвейера декомпиляции — рабочий набор, а не весь сеанс (BD-11).
///
/// Без вытеснения 200 кликов по combase держат +1,75 ГБ: клик поднимает
/// сигнатуры транзитивно вызываемых, а их Low/SSA/кадры оставались в базе —
/// ~190 КБ на каждую из ~9,3 тыс. затронутых функций. С рабочим набором и
/// вытеснением между кликами (как воркер UI) остаются L1 (сигнатуры, CFG,
/// пустые мемо с рёбрами зависимостей), рабочий набор и страницы кучи,
/// которые держат выжившие мелкие объекты после переходного пика клика.
///
/// Проверяется: остаток на затронутую функцию — не больше
/// MEM-1a («L1 не читает L2»): Low/SSA/кадры вызываемых и вызывающих
/// строятся транзитно, мемо L2 остаются только у кликнутых — combase, 200
/// кликов: остаток 273 → 83 МБ (30 → 10 КБ на затронутую функцию),
/// тяжелейший клик +1218 → +39 МБ, самое долгое вытеснение 679 → 0,6 мс.
///
/// [`CLICK_KEPT_KB_PER_FN`] (без вытеснения — ~190 КБ, ворота падают:
/// `decompile_clicks_report`); повторный проход по тем же функциям — не
/// больше [`CLICK_SLACK_MB`] (вытеснение и пересчёт не копят память).
#[test]
fn decompile_clicks_keep_a_working_set() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(path) = click_sample() else { return };
    let c = click_pass(&path, click_count(), true);
    if c.clicks == 0 {
        return;
    }
    let per_fn_kb = c.kept_mb * 1024.0 / c.touched.max(1) as f64;
    assert!(
        per_fn_kb <= CLICK_KEPT_KB_PER_FN,
        "{}: {} clicks keep {:.0} MB = {per_fn_kb:.0} KB per touched function (budget \
         {CLICK_KEPT_KB_PER_FN}) — the decompile pipeline's L2 outlives the working set \
         (heaviest click {:#x} +{:.0} MB, {:.1} ms/click)",
        path.display(),
        c.clicks,
        c.kept_mb,
        c.heaviest.1,
        c.heaviest.0,
        c.ms_per_click
    );
    assert!(
        c.repeat_mb <= CLICK_SLACK_MB,
        "{}: repeating the same {} clicks grew memory by {:.1} MB (slack {CLICK_SLACK_MB}) — \
         eviction and recomputation accumulate",
        path.display(),
        c.clicks,
        c.repeat_mb
    );
}

/// То же без вытеснения — «до» BD-11 и проверка ворот на живость. Отчёт,
/// не ворота.
#[test]
#[ignore = "report: cargo test -p vect-db --release --test memory_gate -- --ignored --nocapture"]
fn decompile_clicks_report() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(path) = click_sample() else { return };
    let _ = click_pass(&path, click_count(), false);
}

/// Потолок исключительного участка вытеснения ≥ 1 ГиБ L2 (MEM-2, дизайн
/// §3.2 п. 2): под исключительным доступом salsa только отцепляет значения
/// (`vect_db::reclaim`), освобождает их поток-утилизатор. До MEM-2 —
/// 250–400 МБ/с прямо в вытеснении (INV-2: 2–17 с отлучки слота).
const EVICT_EXCLUSIVE_MS: f64 = 50.0;

/// Сколько L2 копить перед вытеснением.
const EVICT_TARGET_MB: f64 = 1024.0;

/// Клики без вытеснения, пока L2 не вырастет на [`EVICT_TARGET_MB`]
/// (или функции не кончатся); затем — одно вытеснение до рабочего набора.
/// `inline` — освобождать на месте, как до MEM-2. Возвращает (прирост МБ,
/// кликов, мс исключительного участка, мс до освобождения всего, МБ после).
fn evict_gigabyte(path: &Path, inline: bool) -> (f64, usize, f64, f64, f64) {
    let (mut db, img) = open_path(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    db.set_telemetry(false);
    db.set_decomp_working_set(INTERACTIVE_WORKING_SET);
    let found = functions(&db, img).clone();
    let base = private_mb();
    let mut clicks = 0;
    for &a in found.iter().rev() {
        click(&db, img, a);
        clicks += 1;
        if clicks % 64 == 0 && private_mb() - base >= EVICT_TARGET_MB {
            break;
        }
    }
    let grown = private_mb() - base;
    vect_db::reclaim::free_inline(inline);
    let t = Instant::now();
    assert!(db.try_evict_l2(), "no other handles here — eviction must not be refused");
    let exclusive = t.elapsed().as_secs_f64() * 1000.0;
    assert!(vect_db::reclaim::flush(std::time::Duration::from_secs(600)), "reaper stuck");
    let freed = t.elapsed().as_secs_f64() * 1000.0;
    vect_db::reclaim::free_inline(false);
    let after = private_mb() - base;
    drop(db);
    let _ = vect_db::reclaim::flush(std::time::Duration::from_secs(600));
    (grown, clicks, exclusive, freed, after)
}

/// MEM-2: вытеснение гигабайта L2 держит базу не дольше
/// [`EVICT_EXCLUSIVE_MS`]; то же с освобождением на месте — строка «до».
#[test]
fn evicting_a_gigabyte_is_a_short_exclusive_section() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(path) = click_sample() else { return };
    let mut rows = Vec::new();
    for inline in [true, false] {
        let (grown, clicks, exclusive, freed, after) = evict_gigabyte(&path, inline);
        eprintln!(
            "{}: {clicks} clicks without eviction, L2 +{grown:.0} MB; eviction {} — exclusive \
             {exclusive:.1} ms, all freed after {freed:.0} ms, +{after:.0} MB left",
            path.display(),
            if inline { "freeing inline (before MEM-2)" } else { "deferred to the reaper" },
        );
        rows.push((inline, grown, exclusive));
    }
    let (_, grown, exclusive) = rows[1];
    if grown < EVICT_TARGET_MB / 2.0 {
        eprintln!("  L2 grew only {grown:.0} MB — the image is too small for the gate, skipped");
        return;
    }
    assert!(
        exclusive <= EVICT_EXCLUSIVE_MS,
        "{}: evicting {grown:.0} MB of L2 held the database {exclusive:.1} ms (limit \
         {EVICT_EXCLUSIVE_MS}) — values are freed inside the exclusive section",
        path.display()
    );
}
