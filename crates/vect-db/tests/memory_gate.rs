//! Ворота памяти автоанализа — модель памяти по слоям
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
//!
//! Образы — из System32 (есть на любой машине разработчика) трёх масштабов;
//! `VECTRE_MEMORY_SAMPLE=<путь>` добавляет свой (L2.exe владельца, дамп).
//! Нет образа — он пропускается. Замер — частные байты процесса, поэтому
//! тесты файла идут по очереди (`SERIAL`); отчёт о конвейере декомпиляции
//! (`decompile_working_set_report`) — opt-in, `--ignored`.
//!
//! Замеры 2026-09-25 (release): см. таблицу в модели памяти.
#![allow(clippy::print_stderr)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_db::queries::{Function, functions};
use vect_db::{function_summary, listing, open_path};

/// Прирост частных байт на блок CFG после автоанализа. Замер: 120–320
/// байт на блок (CFG ~75 байт на блок + рёбра зависимостей salsa на
/// страницы и вызываемых + сводки noreturn); удвоенный запас — на
/// разброс аллокатора, не на новые мемо на функцию.
const L1_BYTES_PER_BLOCK: f64 = 640.0;

/// Допуск плато L2: вторая половина прохода по листингам может поднять
/// частные байты не больше чем на столько (фрагментация кучи, рабочие
/// буферы самой большой функции).
const L2_SLACK_MB: f64 = 64.0;

/// Частные байты — на процесс: тесты этого файла мерят по очереди.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn private_mb() -> f64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0.0 };
    let mut s = System::new();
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
    out.retain(|p| p.is_file());
    out
}

/// Сколько мемо держит каждый запрос — чтобы регрессия ворот сразу
/// называла виновника («мемо `X` на каждую функцию»). `memory_usage`
/// берёт базу исключительно: клонов быть не должно.
fn print_memos(db: &mut vect_db::Database, top: usize) {
    let info = (db as &mut dyn salsa::Database).memory_usage();
    let mut q: Vec<_> = info.queries.iter().collect();
    q.sort_by_key(|(name, i)| (std::cmp::Reverse(i.count()), format!("{name:?}")));
    for (name, i) in q.iter().take(top) {
        eprintln!(
            "    memo {name:?}: {} entries, {} KB inline",
            i.count(),
            i.size_of_fields() / 1024
        );
    }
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
    print_memos(&mut db, 8);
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
        eprintln!("skipping: no sample images on this host");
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

/// Слой L2 конвейера декомпиляции: что остаётся в базе после `high` —
/// «клика» по функциям — по первым `VECTRE_MEMORY_CLICKS` (200) функциям
/// образа `VECTRE_MEMORY_SAMPLE` (по умолчанию combase.dll).
///
/// Отчёт, не ворота (`#[ignore]`): сегодня в UI мемо конвейера живут весь
/// сеанс (BD-11 в плане укрепления) — `high` одной функции поднимает
/// сигнатуры и кадры транзитивно вызываемых, и их Low/SSA остаются. Когда
/// BD-11 сделает L2 рабочим набором, отчёт станет воротами плато, как у
/// листинга.
#[test]
#[ignore = "report: cargo test -p vect-db --release --test memory_gate -- --ignored --nocapture"]
fn decompile_working_set_report() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = std::env::var_os("VECTRE_MEMORY_SAMPLE")
        .map_or_else(|| PathBuf::from(r"C:\Windows\System32\combase.dll"), PathBuf::from);
    if !path.is_file() {
        eprintln!("skipping: {} not present", path.display());
        return;
    }
    let clicks: usize =
        std::env::var("VECTRE_MEMORY_CLICKS").ok().and_then(|s| s.parse().ok()).unwrap_or(200);
    let (db, img) = open_path(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    db.set_telemetry(false);
    let found = functions(&db, img).clone();
    let base = private_mb();
    let t = Instant::now();
    let mut heaviest = (0.0f64, 0u64);
    for &a in found.iter().take(clicks) {
        let before = private_mb();
        let _ = vect_db::high(&db, img, Function::new(&db, a));
        let grown = private_mb() - before;
        if grown > heaviest.0 {
            heaviest = (grown, a);
        }
    }
    let n = clicks.min(found.len()).max(1);
    let kept = private_mb() - base;
    eprintln!(
        "{}: high() of {n} functions keeps +{kept:.0} MB ({:.2} MB/click, {:.1} ms/click); \
         heaviest click {:#x} +{:.0} MB",
        path.display(),
        kept / n as f64,
        t.elapsed().as_secs_f64() * 1000.0 / n as f64,
        heaviest.1,
        heaviest.0
    );
    let mut db = db;
    print_memos(&mut db, 12);
}
