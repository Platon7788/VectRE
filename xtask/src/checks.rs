//! `cargo xtask check` и `cargo xtask gates` — локальная замена CI (ENG-1).
//!
//! CI в облаке у проекта нет: всё собирается локально, рядом с соседями
//! `../remu64` и `../egui-custom-mods`. Эти две команды — то, что иначе
//! делал бы конвейер: быстрый набор перед коммитом и тяжёлые ворота перед
//! слиянием. Каждая печатает таблицу «шаг — итог — время» и выходит не нулём,
//! если хоть один обязательный шаг упал. Имена шагов после команды
//! (`cargo xtask gates corpus_gate mirror_test`) запускают только их.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::bail;

use crate::corpus::repo_root;
use crate::disk;

/// Имя переменной строгого режима — то же, что `vect_image::test_input::STRICT_ENV`
/// (xtask не зависит от крейтов воркспейса).
const STRICT_ENV: &str = "VECTRE_GATES_STRICT";

/// Один шаг: имя для таблицы и фильтра, аргументы `cargo`.
struct Step {
    name: &'static str,
    args: &'static [&'static str],
    /// Провал не роняет итог — только `WARN` в таблице (cargo-deny: находки
    /// RustSec приходят без наших изменений).
    advisory: bool,
    /// Внешняя подкоманда cargo, без которой шаг пропускается с пометкой.
    needs: Option<&'static str>,
    /// Переменные окружения шага (`RUSTDOCFLAGS` у документации).
    env: &'static [(&'static str, &'static str)],
}

const fn step(name: &'static str, args: &'static [&'static str]) -> Step {
    Step { name, args, advisory: false, needs: None, env: &[] }
}

/// Предупреждения rustdoc — ошибки (битая или неоднозначная ссылка в доках).
const DOC_WARNINGS: &[(&str, &str)] = &[("RUSTDOCFLAGS", "-Dwarnings")];

/// Быстрый набор: формат, clippy, тесты без ворот, cargo-deny. 10–15 минут
/// с догоняющей сборкой (прогон 2026-09-23 — 12,5 мин без `fmt`).
const CHECK: &[Step] = &[
    // Без `--all`: `--all` форматирует и path-зависимости (`../remu64`,
    // `../egui-custom-mods`), они не rustfmt-чистые под своим конфигом.
    // `cargo fmt --check` в корне виртуального воркспейса смотрит только
    // его члены.
    step("fmt", &["fmt", "--check"]),
    step("clippy", &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]),
    // Сборка пользователя — без фич dev-зависимостей. `--all-targets` тянет
    // тест-таргеты, и их dev-зависимости включают фичи крейтов воркспейса
    // (`vect-ui/test-harness`) и для библиотеки: предупреждение обычной
    // сборки (код, живой только под `test-harness`) там не видно. Без тестов
    // и примеров resolver 2 фичи dev-зависимостей не объединяет.
    step("clippy-shipped", &["clippy", "--workspace", "--lib", "--bins", "--", "-D", "warnings"]),
    // MCP-1: документация всех членов без предупреждений rustdoc — в обоих
    // вариантах: публичном (то, что видит пользователь крейта) и с
    // приватными элементами (`vect-ui` ссылается на приватное нарочно).
    Step {
        name: "doc",
        args: &["doc", "--workspace", "--no-deps"],
        advisory: false,
        needs: None,
        env: DOC_WARNINGS,
    },
    Step {
        name: "doc-private",
        args: &["doc", "--workspace", "--no-deps", "--document-private-items"],
        advisory: false,
        needs: None,
        env: DOC_WARNINGS,
    },
    step(
        "tests",
        &[
            "test",
            "--workspace",
            "--exclude",
            "vect-db",
            "--exclude",
            "vect-lift",
            "--exclude",
            "vect-mcp",
            "--exclude",
            "vect-cli",
        ],
    ),
    step(
        "tests-db",
        &[
            "test",
            "-p",
            "vect-db",
            "--lib",
            "--test",
            "calls_test",
            "--test",
            "calls_shared_test",
            "--test",
            "census_patch_test",
            "--test",
            "data_export_test",
            "--test",
            "data_refs_test",
            "--test",
            "decomp_query_test",
            "--test",
            "discovery_cancel_test",
            "--test",
            "facts_query_test",
            "--test",
            "find_test",
            "--test",
            "fingerprint_test",
            "--test",
            "frame_names_test",
            "--test",
            "hardening_test",
            "--test",
            "image_query_test",
            "--test",
            "listing_test",
            "--test",
            "noreturn_test",
            "--test",
            "open_path_test",
            "--test",
            "pdb_attachment_test",
            "--test",
            "oracle_test",
            "--test",
            "out_of_ssa_regress",
            "--test",
            "pages_test",
            "--test",
            "patch_test",
            "--test",
            "queries_test",
            "--test",
            "rdex_cancel_test",
            "--test",
            "refusal_diag_test",
            "--test",
            "search_logic_test",
            "--test",
            "search_name_test",
            "--test",
            "slot_test",
            "--test",
            "snapshot_test",
            "--test",
            "structure_ctor_test",
            "--test",
            "user_seeds_test",
            "--test",
            "working_set_test",
        ],
    ),
    step(
        "tests-lift",
        &[
            "test",
            "-p",
            "vect-lift",
            "--lib",
            "--test",
            "coverage",
            "--test",
            "intrinsic_test",
            "--test",
            "regfile_test",
        ],
    ),
    step(
        "tests-mcp",
        &[
            "test",
            "-p",
            "vect-mcp",
            "--lib",
            "--bins",
            "--test",
            "contract_test",
            "--test",
            "tools_test",
            "--test",
            "search_pages_test",
            "--test",
            "security_test",
            "--test",
            "docs_test",
            "--test",
            "stdio_test",
            "--test",
            "project_test",
            "--test",
            "workspace_test",
            "--test",
            "tasks_test",
            "--test",
            "concurrency_test",
            "--test",
            "cancel_test",
            "--test",
            "gui_backend_test",
            "--test",
            "journal_test",
            "--test",
            "dump_test",
            "--test",
            "wow64_boundary_test",
            "--test",
            "heaps_test",
            "--test",
            "bridge_test",
            "--test",
            "sessions_test",
            "--test",
            "provenance_test",
            "--test",
            "bridge_notify_test",
            "--test",
            "classes_test",
        ],
    ),
    step(
        "tests-cli",
        &[
            "test",
            "-p",
            "vect-cli",
            "--bins",
            "--test",
            "census_test",
            "--test",
            "decomp_cli_test",
            "--test",
            "not_a_pe_test",
            "--test",
            "project_cli_test",
            "--test",
            "real_image_test",
            "--test",
            "search_cli_test",
            "--test",
            "ssa_real_image_test",
            "--test",
            "xrefs_cli_test",
        ],
    ),
    Step {
        name: "deny",
        args: &["deny", "check", "--hide-inclusion-graph"],
        advisory: true,
        needs: Some("deny"),
        env: &[],
    },
];

/// Тяжёлые ворота, в release — как их гоняют журналы стадий.
const GATES: &[Step] = &[
    step("corpus_gate", &["test", "-p", "vect-db", "--release", "--test", "corpus_gate"]),
    step("oracle_mode64", &["test", "-p", "vect-lift", "--release", "--test", "oracle_mode64"]),
    step("zero_count", &["test", "-p", "vect-lift", "--release", "--test", "zero_count_test"]),
    step("oracle_mode32", &["test", "-p", "vect-lift", "--release", "--test", "oracle_mode32"]),
    step("structure_gate", &["test", "-p", "vect-db", "--release", "--test", "structure_gate"]),
    step("high_gate", &["test", "-p", "vect-db", "--release", "--test", "high_gate"]),
    // CS-0 (C-01): напечатанный C полной функции читает только определённое
    // на всех путях — проверка самого текста C по корпусу (и образам из
    // VECTRE_HONESTY_IMAGES); безымянное чтение без определения — провал.
    step("c_honesty_gate", &["test", "-p", "vect-db", "--release", "--test", "c_honesty_gate"]),
    // O4-lite (DQ-1): модель напечатанного C после выхода из SSA против SSA.
    step("out_of_ssa_gate", &["test", "-p", "vect-db", "--release", "--test", "out_of_ssa_gate"]),
    step("frame_gate", &["test", "-p", "vect-db", "--release", "--test", "frame_gate"]),
    step("signature_gate", &["test", "-p", "vect-db", "--release", "--test", "signature_gate"]),
    // Без MSVC ворота падают: xtask ставит строгий режим (VECTRE_GATES_STRICT).
    step("oracle3_gate", &["test", "-p", "vect-db", "--release", "--test", "oracle3_gate"]),
    step("incremental_gate", &["test", "-p", "vect-db", "--release", "--test", "incremental_gate"]),
    // Модель памяти (docs/architecture/2026-09-25-memory-model.md): наклон
    // L1 на блок CFG и плато L2 на образах System32 трёх масштабов.
    step("memory_gate", &["test", "-p", "vect-db", "--release", "--test", "memory_gate"]),
    // MEM-1a: враждебные PE (h1–h5) — открытие, листинг, автоанализ и прогрев
    // сигнатур в пределах 2 ГиБ и 5 мин на образ, бюджеты с диагностикой;
    // MEM-1b: ядро клика ≤ 512 МиБ на вызов, утечка 1 ГБ/с — отказ сторожа.
    step("hostile_gate", &["test", "-p", "vect-db", "--release", "--test", "hostile_gate"]),
    step("mirror_test", &["test", "-p", "vect-mcp", "--release", "--test", "mirror_test"]),
    // MG-3: GUI-хост MCP (App без окна) == отдельный `vectre-mcp` на пяти
    // системных образах (`#[ignore]` в обычном прогоне) и корпусе.
    step(
        "gui_mirror_test",
        &[
            "test",
            "-p",
            "vect-ui",
            "--release",
            "--test",
            "gui_mirror_test",
            "--",
            "--include-ignored",
        ],
    ),
    step("ssa_census_test", &["test", "-p", "vect-cli", "--release", "--test", "ssa_census_test"]),
    // Отпечаток открытия образа (rdex_parity.recorded): без шага в воротах он
    // устарел незамеченным — FunctionBounds получил поля handler и
    // unwind_info, а эталон не перезаписали (найдено в EXT-1).
    step(
        "rdex_parity",
        &["test", "-p", "vect-image", "--release", "--test", "rdex_parity", "--", "--ignored"],
    ),
];

/// Замеры, не ворота: файлы, где каждый тест `#[ignore]` и только печатает
/// таблицу (сверок с порогом нет). В `check`/`gates` их не гонять — там они
/// были бы пустым «0 passed, N ignored»; `cargo xtask measure <имя>`
/// запускает их явно, в release, с `--ignored --nocapture`.
const MEASURE: &[Step] = &[
    // R7 стадия 0: карта функций rdex против наших семян и PDB.
    step(
        "function_map_parity",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "function_map_parity",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // RV-F3: ускорение восьми `ssa` kernel32 параллельно против подряд —
    // бывший порог по часам `eight_readers_share_one_cache`.
    step(
        "concurrency_speedup",
        &[
            "test",
            "-p",
            "vect-mcp",
            "--release",
            "--test",
            "concurrency_speedup",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // PR-6: цена профайлера в CPU на пути UI — потоки пула и процесс,
    // off / зоны / учёт памяти, каждый прогон отдельным процессом
    // (`vect-ui/src/app/cpu_cost.rs`, `docs/profiling.md`).
    step(
        "profiler_cpu_cost",
        &[
            "test",
            "-p",
            "vect-ui",
            "--release",
            "--lib",
            "app::cpu_cost",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // RV-H H4: цена покадровых путей UI (пачки функций, листинг дампа и
    // нулевых регионов, навигатор, счётчик «проанализировано», пауза,
    // `va_bits`) на образе размера mshtml и дампе с 20 000 регионов
    // (`vect-ui/src/app/frame_cost.rs`).
    step(
        "ui_frame_cost",
        &[
            "test",
            "-p",
            "vect-ui",
            "--release",
            "--lib",
            "app::frame_cost",
            "--",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ],
    ),
    // MG-3 / MG-8: 100 `decompile` агента через GUI-хост и 100 кликов
    // пользователя по тем же функциям combase (каждый путь — в своём
    // процессе) — частная память GUI до, в пике и после.
    step(
        "gui_agent_memory",
        &[
            "test",
            "-p",
            "vect-ui",
            "--release",
            "--test",
            "gui_memory_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-2: сценарий INV-2 в GUI-хосте (App без окна, Engine.dll) — 8
    // агентов × 1000 вызовов, `gui_goto` × 1000 (и под давлением памяти):
    // живая куча, частные байты, задержки, барьеры вытеснения.
    step(
        "agent_load",
        &[
            "test",
            "-p",
            "vect-ui",
            "--release",
            "--test",
            "agent_load_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-2: отдельный `vectre-mcp` — 200 `decompile`, `ssa_census`, цена
    // имён проекта на вызов.
    step(
        "headless_load",
        &[
            "test",
            "-p",
            "vect-mcp",
            "--release",
            "--test",
            "headless_load_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-1a: образ с протектором (L2Reborn `L2.exe`) в GUI без окна —
    // листинг, автоанализ, прогрев сигнатур; пик частной памяти.
    step(
        "gui_hostile",
        &[
            "test",
            "-p",
            "vect-ui",
            "--release",
            "--test",
            "gui_hostile_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // F12: `MemoryTrait::stretch_at` на пути дампа — A/B по памяти rdex и
    // обёртке без него (`from_mapped_memory`, типы из памяти).
    step(
        "stretch_at_measure",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "stretch_at_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // PR-1: клики декомпиляции по combase под `prof-alloc` — удержанное и
    // churn по местам выделения (вход BD-11b/d).
    step(
        "decompile_clicks_alloc",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "decompile_clicks_alloc",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // RV-H H2: `goto`, операторы в копиях хвостов и байты C — lua и kernel32.
    step(
        "structure_size_metrics",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "structure_size_metrics",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // DQ-1/DQ-20: строки и копии напечатанного C на lua.
    step(
        "out_of_ssa_metrics",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "out_of_ssa_metrics",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // FID-1: тождество функций по отпечатку (без раскладки) — корпус,
    // выборка System32, пары версий WinSxS; цена отпечатка на образ.
    step(
        "function_identity",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "function_identity",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-1a: SCC, вызывающие, высота конденсации, замыкание — откуда
    // пороги бюджетов межпроцедурного анализа (`vect_db::call_budget`).
    step(
        "call_budgets",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "call_budgets",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-1b: правдоподобие областей кода — корпус и System32 без единого
    // исключения, протекторы — что исключено (`VECTRE_PLAUS_EXTRA`).
    step(
        "plausibility",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "plausibility_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-1b: операций Low на функцию (кого задевает `SSA_OPS_MAX`).
    step(
        "ssa_budget",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "ssa_budget",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // MEM-1a: стек на уровень рекурсии `signature` (откуда `DEPTH_BAND`).
    step(
        "stack_probe",
        &[
            "test",
            "-p",
            "vect-db",
            "--release",
            "--test",
            "stack_probe",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
];

pub fn check(args: &[String]) -> anyhow::Result<()> {
    run("check", CHECK, args)
}

pub fn gates(args: &[String]) -> anyhow::Result<()> {
    remu64_status(&repo_root());
    run("gates", GATES, args)
}

pub fn measure(args: &[String]) -> anyhow::Result<()> {
    run("measure", MEASURE, args)
}

/// Оракулы сверяются с живым `../remu64`: отставшая или грязная копия даёт
/// расхождения, которые не про VectRE. Только предупреждение — ни `pull`, ни
/// `fetch` (соседа отсюда не трогаем); «behind» — относительно последнего
/// `fetch`, который делал сам разработчик.
fn remu64_status(root: &Path) {
    let dir = root.join("..").join("remu64");
    let out = Command::new("git").arg("-C").arg(&dir).args(["status", "-sb"]).output();
    let text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        Ok(o) => {
            eprintln!(
                "warning: git status in {} failed: {}",
                dir.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return;
        }
        Err(e) => {
            eprintln!("warning: git status in {}: {e}", dir.display());
            return;
        }
    };
    let mut lines = text.lines();
    let head = lines.next().unwrap_or_default();
    let dirty: Vec<&str> = lines.collect();
    println!("remu64: {head}");
    if head.contains("behind") {
        eprintln!(
            "warning: ../remu64 is behind its upstream — pull it yourself before trusting oracle gates"
        );
    }
    if !head.starts_with("## main") {
        eprintln!("warning: ../remu64 is not on main");
    }
    if !dirty.is_empty() {
        eprintln!("warning: ../remu64 has {} uncommitted change(s):", dirty.len());
        for line in dirty.iter().take(10) {
            eprintln!("  {line}");
        }
    }
}

enum Outcome {
    Pass,
    Fail,
    Warn,
    Skipped(&'static str),
}

fn run(what: &str, steps: &[Step], filter: &[String]) -> anyhow::Result<()> {
    for f in filter {
        if !steps.iter().any(|s| s.name == f) {
            let names: Vec<&str> = steps.iter().map(|s| s.name).collect();
            bail!("unknown {what} step {f:?}; steps: {}", names.join(", "));
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    // Строгий режим тестов (RV-A): недостающий вход — паника, а не молчаливый
    // «skipped» внутри PASS. Своё значение (`VECTRE_GATES_STRICT=0`) у
    // разработчика сильнее.
    let strict = std::env::var(STRICT_ENV).unwrap_or_else(|_| "1".into());
    println!("{STRICT_ENV}={strict}");
    // APPDIR-1: тест, забывший свой `VECTRE_APP_DIR`, не тронет крошки владельца.
    let given = std::env::var_os("VECTRE_APP_DIR").filter(|d| !d.is_empty());
    let app_dir = given.clone().map_or_else(
        || std::env::temp_dir().join(format!("vectre-xtask-app-{}", std::process::id())),
        std::path::PathBuf::from,
    );
    let root = repo_root();
    // Страж диска (RV-F1): перед каждым шагом — ниже порога чистит свой
    // `target`, ниже минимума останавливает прогон (см. `disk.rs`).
    let guard = disk::Guard::new(&cargo, &root)?;
    let mut rows: Vec<(&str, Outcome, Duration)> = Vec::new();
    for s in steps.iter().filter(|s| filter.is_empty() || filter.iter().any(|f| f == s.name)) {
        if let Err(e) = guard.ensure() {
            report(what, &rows);
            return Err(e.context(format!("{what} stopped before step {}", s.name)));
        }
        if let Some(sub) = s.needs
            && !has_subcommand(&cargo, sub)
        {
            println!("\n=== {}: skipped, cargo-{sub} is not installed", s.name);
            rows.push((s.name, Outcome::Skipped("not installed"), Duration::ZERO));
            continue;
        }
        println!("\n=== {}: cargo {}", s.name, s.args.join(" "));
        let started = Instant::now();
        let ok = Command::new(&cargo)
            .current_dir(&root)
            .env(STRICT_ENV, &strict)
            .env("VECTRE_APP_DIR", &app_dir)
            .envs(s.env.iter().copied())
            .args(s.args)
            .status()
            .map(|st| st.success())
            .unwrap_or_else(|e| {
                eprintln!("cannot run cargo: {e}");
                false
            });
        let outcome = match (ok, s.advisory) {
            (true, _) => Outcome::Pass,
            (false, true) => Outcome::Warn,
            (false, false) => Outcome::Fail,
        };
        rows.push((s.name, outcome, started.elapsed()));
    }

    let _ = given.is_none().then(|| std::fs::remove_dir_all(&app_dir));
    let failed = report(what, &rows);
    if failed > 0 {
        bail!("{failed} {what} step(s) failed");
    }
    Ok(())
}

/// Таблица «шаг — итог — время»; возвращает число проваленных шагов.
fn report(what: &str, rows: &[(&str, Outcome, Duration)]) -> usize {
    println!("\n{what}:");
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(4);
    let mut failed = 0;
    for (name, outcome, took) in rows {
        let status = match outcome {
            Outcome::Pass => "PASS".to_owned(),
            Outcome::Fail => {
                failed += 1;
                "FAIL".to_owned()
            }
            Outcome::Warn => "WARN (advisory)".to_owned(),
            Outcome::Skipped(why) => format!("SKIP ({why})"),
        };
        println!("  {name:<width$}  {status:<16} {:>7.1}s", took.as_secs_f64());
    }
    failed
}

fn has_subcommand(cargo: &str, sub: &str) -> bool {
    Command::new(cargo)
        .args([sub, "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    //! Ограда списков (RV-A): каждый тест-таргет каждого крейта (`tests/*.rs`,
    //! `tests/*/main.rs`) гоняется хоть одним шагом `check`/`gates` или
    //! назван замером в [`MEASURE`]. Раньше списки `--test` вели руками, и
    //! шесть файлов `vect-db` не ходили нигде.

    use std::collections::{BTreeMap, BTreeSet};

    use super::{CHECK, GATES, MEASURE, Step};
    use crate::corpus::repo_root;

    /// Крейт → его тест-таргеты, по файлам в `tests/`.
    fn test_targets() -> BTreeMap<String, BTreeSet<String>> {
        let root = repo_root();
        let mut dirs: Vec<_> = std::fs::read_dir(root.join("crates"))
            .expect("crates/")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.join("Cargo.toml").is_file())
            .collect();
        dirs.push(root.join("xtask"));
        let mut out = BTreeMap::new();
        for dir in dirs {
            let name = dir.file_name().unwrap().to_string_lossy().into_owned();
            let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
            assert!(
                manifest.contains(&format!("name = \"{name}\"")),
                "{}: package name differs from the directory",
                dir.display()
            );
            assert!(
                !manifest.contains("[[test]]") && !manifest.contains("autotests"),
                "{name}: explicit test targets — teach this guard about them"
            );
            let mut targets = BTreeSet::new();
            if let Ok(entries) = std::fs::read_dir(dir.join("tests")) {
                for p in entries.flatten().map(|e| e.path()) {
                    let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                    if p.extension().is_some_and(|e| e == "rs")
                        || (p.is_dir() && p.join("main.rs").is_file())
                    {
                        targets.insert(stem);
                    }
                }
            }
            out.insert(name, targets);
        }
        out
    }

    /// `(крейт, таргет)` каждого `-p <крейт> … --test <таргет>` шага.
    fn named(steps: &[Step]) -> BTreeSet<(String, String)> {
        let mut out = BTreeSet::new();
        for s in steps {
            let krate = s.args.windows(2).find(|w| w[0] == "-p").map(|w| w[1]);
            for w in s.args.windows(2).filter(|w| w[0] == "--test") {
                let krate = krate.unwrap_or_else(|| panic!("{}: --test without -p", s.name));
                out.insert((krate.to_owned(), w[1].to_owned()));
            }
        }
        out
    }

    /// Крейты, чьи тесты целиком идут в `cargo test --workspace` шага `tests`.
    fn whole_crates(targets: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
        let ws = CHECK
            .iter()
            .find(|s| s.args.first() == Some(&"test") && s.args.contains(&"--workspace"))
            .expect("the workspace test step");
        let excluded: BTreeSet<&str> =
            ws.args.windows(2).filter(|w| w[0] == "--exclude").map(|w| w[1]).collect();
        targets.keys().filter(|k| !excluded.contains(k.as_str())).cloned().collect()
    }

    #[test]
    fn every_test_target_is_in_some_list() {
        let targets = test_targets();
        assert!(targets.len() > 10, "found only {} crates", targets.len());
        let whole = whole_crates(&targets);
        let mut listed = named(CHECK);
        listed.extend(named(GATES));
        let measured = named(MEASURE);
        let mut missing = Vec::new();
        for (krate, files) in &targets {
            if whole.contains(krate) {
                continue;
            }
            for t in files {
                let key = (krate.clone(), t.clone());
                if !listed.contains(&key) && !measured.contains(&key) {
                    missing.push(format!("{krate}: tests/{t}"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "test targets in no `check`/`gates` step and not a MEASURE entry \
             (xtask/src/checks.rs):\n  {}",
            missing.join("\n  ")
        );
    }

    #[test]
    fn every_listed_test_target_exists() {
        let targets = test_targets();
        let mut all = named(CHECK);
        all.extend(named(GATES));
        all.extend(named(MEASURE));
        let stale: Vec<String> = all
            .iter()
            .filter(|(k, t)| !targets.get(k).is_some_and(|ts| ts.contains(t)))
            .map(|(k, t)| format!("{k}: {t}"))
            .collect();
        assert!(
            stale.is_empty(),
            "listed test targets that do not exist:\n  {}",
            stale.join("\n  ")
        );
    }

    /// `check` линтует и сборку пользователя: шаг clippy по `--lib --bins`
    /// без `--all-targets`/`--tests`/`--examples`/`--benches` — иначе фичи
    /// dev-зависимостей (`vect-ui/test-harness`) попадут и в библиотеку, и
    /// предупреждение обычной сборки не будет видно (F26).
    #[test]
    fn check_lints_the_shipped_targets_without_dev_features() {
        let dev = ["--all-targets", "--tests", "--examples", "--benches", "--all-features"];
        let shipped = CHECK.iter().find(|s| {
            s.args.first() == Some(&"clippy")
                && s.args.contains(&"--workspace")
                && s.args.contains(&"--lib")
                && s.args.contains(&"--bins")
                && !s.args.iter().any(|a| dev.contains(a))
                && s.args.windows(2).any(|w| w == ["-D", "warnings"])
        });
        assert!(shipped.is_some(), "no clippy step over the shipped targets in CHECK");
    }

    /// Замер не прячет ворота: в [`MEASURE`] только то, чего нет в `check`
    /// и `gates`, и шаги с одним именем не повторяются между командами.
    #[test]
    fn measurements_are_not_also_gates() {
        let mut listed = named(CHECK);
        listed.extend(named(GATES));
        let both: Vec<_> = named(MEASURE).intersection(&listed).cloned().collect();
        assert!(both.is_empty(), "both measured and gated: {both:?}");
    }
}
