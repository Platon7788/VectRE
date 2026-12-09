//! `cargo xtask check` и `cargo xtask gates` — локальная замена CI (ENG-1).
//!
//! CI в облаке у проекта нет: всё собирается локально, рядом с соседями
//! `../remu64` и `../egui-custom-mods`. Эти две команды — то, что иначе
//! делал бы конвейер: быстрый набор перед коммитом и тяжёлые ворота перед
//! слиянием. Каждая печатает таблицу «шаг — итог — время» и выходит не нулём,
//! если хоть один обязательный шаг упал. Имена шагов после команды
//! (`cargo xtask gates corpus_gate mirror_test`) запускают только их.

use std::collections::BTreeSet;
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
    /// Дописать `--test <имя>` каждого таргета из [`check_targets`].
    every_test: bool,
    /// Запустить команду отдельно на каждый член воркспейса (`-p <крейт>`).
    per_package: bool,
}

const fn step(name: &'static str, args: &'static [&'static str]) -> Step {
    Step {
        name,
        args,
        advisory: false,
        needs: None,
        env: &[],
        every_test: false,
        per_package: false,
    }
}

/// Предупреждения rustdoc — ошибки (битая или неоднозначная ссылка в доках).
const DOC_WARNINGS: &[(&str, &str)] = &[("RUSTDOCFLAGS", "-Dwarnings")];

/// Быстрый набор: формат, clippy, тесты без ворот, cargo-deny. 10–15 минут
/// с догоняющей сборкой (прогон 2026-09-23 — 12,5 мин без `fmt`).
const CHECK: &[Step] = &[
    // Без `--all`: `--all` форматирует и path-зависимости (`../remu64`,
    // `../egui-custom-mods`), они не rustfmt-чистые под своим конфигом.
    // `cargo fmt --check` в корне виртуального воркспейса смотрит только
    // его члены. По пакету: один `cargo fmt` на весь воркспейс зовёт один
    // rustfmt со всеми корнями таргетов (пути `\\?\`, >400 файлов), и
    // командная строка Windows (32 767 символов) не вмещает её (os error 206).
    Step {
        name: "fmt",
        args: &["fmt", "--check"],
        advisory: false,
        needs: None,
        env: &[],
        every_test: false,
        per_package: true,
    },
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
        every_test: false,
        per_package: false,
    },
    Step {
        name: "doc-private",
        args: &["doc", "--workspace", "--no-deps", "--document-private-items"],
        advisory: false,
        needs: None,
        env: DOC_WARNINGS,
        every_test: false,
        per_package: false,
    },
    // TGT-1: один `cargo test --workspace` вместо `tests` + `tests-db` +
    // `tests-lift` + `tests-mcp` + `tests-cli`. Набор тот же: `--lib --bins`
    // всех членов и каждый тест-таргет, кроме ворот и замеров (их гоняют
    // `gates`/`measure` в release) — список считает xtask по файлам
    // ([`check_targets`]). Один выбор пакетов — одно объединение фич, один
    // граф сборки на весь `check` (см. `test_targets.rs`). `--no-fail-fast`:
    // первый упавший таргет не прячет остальные — отчёт называет все.
    Step {
        name: "tests",
        args: &["test", "--workspace", "--no-fail-fast", "--lib", "--bins"],
        advisory: false,
        needs: None,
        env: &[],
        every_test: true,
        per_package: false,
    },
    // Доктесты — отдельной командой (`--doc` не сочетается с выбором
    // таргетов), тем же выбором пакетов.
    step("doctests", &["test", "--workspace", "--doc"]),
    Step {
        name: "deny",
        args: &["deny", "check", "--hide-inclusion-graph"],
        advisory: true,
        needs: Some("deny"),
        env: &[],
        every_test: false,
        per_package: false,
    },
];

/// Тяжёлые ворота, в release — как их гоняют журналы стадий. Выбор пакетов —
/// `--workspace`, как у `check` (TGT-1): с `-p <крейт>` у каждого крейта свой
/// набор фич, и шаги разных крейтов пересобирали release-граф (замер
/// 2026-10-10: 33 мин сборки из 79 мин ворот). Имя тест-таргета ворот или
/// замера уникально в воркспейсе — `--test` берёт таргет из любого члена
/// (ограда `gate_and_measure_targets_are_unique`).
const GATES: &[Step] = &[
    step("corpus_gate", &["test", "--workspace", "--release", "--test", "corpus_gate"]),
    step("oracle_mode64", &["test", "--workspace", "--release", "--test", "oracle_mode64"]),
    step("zero_count", &["test", "--workspace", "--release", "--test", "zero_count_test"]),
    step("oracle_mode32", &["test", "--workspace", "--release", "--test", "oracle_mode32"]),
    step("structure_gate", &["test", "--workspace", "--release", "--test", "structure_gate"]),
    step("high_gate", &["test", "--workspace", "--release", "--test", "high_gate"]),
    // CS-0 (C-01): напечатанный C полной функции читает только определённое
    // на всех путях — проверка самого текста C по корпусу (и образам из
    // VECTRE_HONESTY_IMAGES); безымянное чтение без определения — провал.
    step("c_honesty_gate", &["test", "--workspace", "--release", "--test", "c_honesty_gate"]),
    // STR-1: строки образа против литералов MSVC корпуса (полнота ≥ 0,99,
    // точность ≥ 0,95) и эталона `corpus/strings/literals.c` (всё ровно).
    step("strings_gate", &["test", "--workspace", "--release", "--test", "strings_gate"]),
    // O4-lite (DQ-1): модель напечатанного C после выхода из SSA против SSA.
    step("out_of_ssa_gate", &["test", "--workspace", "--release", "--test", "out_of_ssa_gate"]),
    step("frame_gate", &["test", "--workspace", "--release", "--test", "frame_gate"]),
    step("purge_infer_gate", &["test", "--workspace", "--release", "--test", "purge_infer_gate"]),
    step("signature_gate", &["test", "--workspace", "--release", "--test", "signature_gate"]),
    // CS-1: утверждения локальной сводки (сохранён / в may_write / снятие SP)
    // и `preserved` сигнатуры — против исполнения функций корпуса в remu64;
    // ложное утверждение — провал.
    step("summary_oracle", &["test", "--workspace", "--release", "--test", "summary_oracle"]),
    // CS-2: полная сводка по SCC на корпусе — инварианты, неподвижная точка
    // ≤ 3 итераций, сверка числа параметров с PDB (замер).
    step("summary_gate", &["test", "--workspace", "--release", "--test", "summary_gate"]),
    // Без MSVC ворота падают: xtask ставит строгий режим (VECTRE_GATES_STRICT).
    step("oracle3_gate", &["test", "--workspace", "--release", "--test", "oracle3_gate"]),
    // Original machine code vs compiled C on permanent synthetic audit witnesses.
    step(
        "c_reliability_gate",
        &["test", "--workspace", "--release", "--test", "c_reliability_gate"],
    ),
    step("incremental_gate", &["test", "--workspace", "--release", "--test", "incremental_gate"]),
    // Модель памяти (docs/architecture/2026-09-25-memory-model.md): наклон
    // L1 на блок CFG и плато L2 на образах System32 трёх масштабов.
    step("memory_gate", &["test", "--workspace", "--release", "--test", "memory_gate"]),
    // MEM-1a: враждебные PE (h1–h5) — открытие, листинг, автоанализ и прогрев
    // сигнатур в пределах 2 ГиБ и 5 мин на образ, бюджеты с диагностикой;
    // MEM-1b: ядро клика ≤ 512 МиБ на вызов, утечка 1 ГБ/с — отказ сторожа.
    step("hostile_gate", &["test", "--workspace", "--release", "--test", "hostile_gate"]),
    // CAS-1: кэш анализа — ответы с кэшем и без равны по корпусу, второе
    // открытие не считает ничего, порча и два процесса — 0 неверных
    // ответов, переоткрытие Engine.dll ≤ 1 с; дайджесты продуктов пинуются
    // с версией (`xtask/cache_digests.txt`).
    step("cache_gate", &["test", "--workspace", "--release", "--test", "cache_gate"]),
    step("cache_versions", &["test", "--workspace", "--release", "--test", "cache_versions"]),
    // SIG-0: база сигнатур на всём корпусе `vectre-sigpack/2` (PE x86/x64) —
    // ни один пакет не отвергнут, каждая запись равна записи пакета,
    // индексы ровно по записям, повторный импорт пуст, открытие и поиск
    // с порогами.
    step("sigdb_gate", &["test", "--workspace", "--release", "--test", "sigdb_gate"]),
    step("mirror_test", &["test", "--workspace", "--release", "--test", "mirror_test"]),
    // MG-3: GUI-хост MCP (App без окна) == отдельный `vectre-mcp` на пяти
    // системных образах (`#[ignore]` в обычном прогоне) и корпусе.
    step(
        "gui_mirror_test",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "gui_mirror_test",
            "--",
            "--include-ignored",
        ],
    ),
    step("ssa_census_test", &["test", "--workspace", "--release", "--test", "ssa_census_test"]),
    // Отпечаток открытия образа (rdex_parity.recorded): без шага в воротах он
    // устарел незамеченным — FunctionBounds получил поля handler и
    // unwind_info, а эталон не перезаписали (найдено в EXT-1).
    step(
        "rdex_parity",
        &["test", "--workspace", "--release", "--test", "rdex_parity", "--", "--ignored"],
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
            "--workspace",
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
            "--workspace",
            "--release",
            "--test",
            "concurrency_speedup",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // EH-FLOW E0: функции с заметкой C++ EH на `Engine.dll` владельца — по
    // видам заметки, только `ExceptionFlow` или с другими диагностиками;
    // TSV по функциям и сравнение двух прогонов (`VECTRE_EH_LIST`/`_BASE`).
    step(
        "eh_flow_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "eh_flow_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // RGN-1: папка дампа регионов владельца (AdenLand, 1,2 ГБ) — открытие,
    // прочитанное при открытии, скан всех байт, ключ папки.
    step(
        "snapshot_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "snapshot_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // CS-3: что вызов портит в декомпиляции — `done`, диагностики выхода
    // из SSA по классам, чтения неопределённого, время; корпус и выборка
    // образов вне корпуса (`VECTRE_CLOBBER_IMAGES`).
    step(
        "call_clobber_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "call_clobber_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // CAS-1b (R39 rdex): переоткрытие на границах rdex (`open_pe`,
    // `function_map`, `rdex_names`) и до первого экрана — без кэша, с
    // записью, с полным кэшем; пик памяти.
    step(
        "reopen_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "reopen_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // 2a2 (O2 rdex): записанные векторы паритета каждой папки дампа под
    // корнем дампов (`VECTRE_DUMP_ROOT`) — ключ, куски, счёт RGN; один TSV.
    step(
        "dump_folder_recorded",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "dump_folder_recorded",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // F22: восстановление типов модуля (rdex после ARCH-AUDIT-3d) на папке
    // дампа владельца и больших модулях как PE — время, vtable'ы, `NotRead`.
    step(
        "types_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "types_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // RGN-3: один файл сырого региона кода владельца (AdenLand, 48 МБ RX) —
    // открытие, функции от начала региона, время, прочитанное окнами.
    step(
        "region_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "region_measure",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
            "--release",
            "--test",
            "stretch_at_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // STR-2: строки скана и по ссылке по видам на System32 и целях —
    // текст каждой в `target/strings-measure/<тег>` (сравнение прогонов).
    step(
        "strings",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "strings_measure",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
    // F21: карта данных модуля (rdex K3) на большом дампе владельца — время
    // и пик на модуль, строки диагностики по кодам (`PE0262`).
    step(
        "data_map_measure",
        &[
            "test",
            "--workspace",
            "--release",
            "--test",
            "data_map_measure",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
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
            "--workspace",
            "--release",
            "--test",
            "stack_probe",
            "--",
            "--ignored",
            "--nocapture",
        ],
    ),
];

/// Ворота, которые `check` гоняет и в debug: их обычные (не `#[ignore]`)
/// тесты быстрые, а `check` — то, что запускают перед каждым коммитом.
/// Остальные ворота и замеры в debug не идут (так было и до TGT-1).
const ALSO_IN_CHECK: &[&str] = &["gui_mirror_test"];

/// Имена `--test` шагов.
fn test_names(steps: &[Step]) -> BTreeSet<&'static str> {
    steps
        .iter()
        .flat_map(|s| s.args.windows(2).filter(|w| w[0] == "--test").map(|w| w[1]))
        .collect()
}

/// Тест-таргеты шага `tests`: все тест-таргеты воркспейса, кроме ворот и
/// замеров (и кроме [`ALSO_IN_CHECK`] из них).
fn check_targets(root: &Path) -> anyhow::Result<BTreeSet<String>> {
    let mut skip = test_names(GATES);
    skip.extend(test_names(MEASURE));
    skip.retain(|t| !ALSO_IN_CHECK.contains(t));
    let mut all = crate::test_targets::names(root)?;
    all.retain(|t| !skip.contains(t.as_str()));
    Ok(all)
}

/// Полный прогон (без фильтра шагов) при успехе пишет штамп для
/// `cargo xtask publish` (см. `check_stamp.rs`).
pub fn check(args: &[String]) -> anyhow::Result<()> {
    let root = repo_root();
    let start = args.is_empty().then(|| crate::check_stamp::begin(&root));
    run("check", CHECK, args)?;
    if let Some(start) = start {
        let strict = std::env::var(STRICT_ENV).unwrap_or_else(|_| "1".into()) == "1";
        crate::check_stamp::finish(&root, start, strict);
    }
    Ok(())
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
    let app_dir = crate::app_dir::RunAppDir::new(); // APPDIR-1, см. `app_dir.rs`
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
        let mut args: Vec<String> = s.args.iter().map(|a| (*a).to_owned()).collect();
        let mut shown = s.args.join(" ");
        if s.every_test {
            let targets = check_targets(&root)?;
            shown += &format!(" --test <{} targets: all but gates and measures>", targets.len());
            args.extend(targets.into_iter().flat_map(|t| ["--test".to_owned(), t]));
        }
        let packages: Vec<Option<String>> = if s.per_package {
            crate::test_targets::by_crate(&root)?.into_keys().map(Some).collect()
        } else {
            vec![None]
        };
        if s.per_package {
            shown += &format!(" -p <each of {} members>", packages.len());
        }
        println!("\n=== {}: cargo {shown}", s.name);
        let started = Instant::now();
        let mut ok = true;
        for package in &packages {
            let mut cmd = Command::new(&cargo);
            cmd.current_dir(&root)
                .env(STRICT_ENV, &strict)
                .env(crate::app_dir::ENV, app_dir.path())
                .envs(s.env.iter().copied())
                .args(&args);
            if let Some(p) = package {
                cmd.args(["-p", p]);
            }
            // Все пакеты, а не до первого провала: отчёт называет каждый.
            ok &= cmd.status().map(|st| st.success()).unwrap_or_else(|e| {
                eprintln!("cannot run cargo: {e}");
                false
            });
        }
        let outcome = match (ok, s.advisory) {
            (true, _) => Outcome::Pass,
            (false, true) => Outcome::Warn,
            (false, false) => Outcome::Fail,
        };
        rows.push((s.name, outcome, started.elapsed()));
    }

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
    //! Ограда списков (RV-A, TGT-1): каждый тест-таргет каждого крейта
    //! (`tests/*.rs`, `tests/*/main.rs`) гоняется шагом `tests` (список
    //! считается) либо назван в воротах или замерах; все `cargo test` шагов
    //! `check`/`gates` выбирают один и тот же набор пакетов — `--workspace`.

    use std::collections::BTreeMap;

    use super::{ALSO_IN_CHECK, CHECK, GATES, MEASURE, Step, check_targets, test_names};
    use crate::corpus::repo_root;
    use crate::test_targets;

    #[test]
    fn every_test_target_is_in_some_list() {
        let root = repo_root();
        let all = test_targets::names(&root).unwrap();
        assert!(all.len() > 100, "found only {} test targets", all.len());
        let mut covered = check_targets(&root).unwrap();
        covered.extend(test_names(GATES).into_iter().map(str::to_owned));
        covered.extend(test_names(MEASURE).into_iter().map(str::to_owned));
        assert_eq!(covered, all, "test targets in no step and not a MEASURE entry");
        // Ворота и замеры в debug не идут, кроме названных.
        let check = check_targets(&root).unwrap();
        for t in test_names(GATES).into_iter().chain(test_names(MEASURE)) {
            assert_eq!(check.contains(t), ALSO_IN_CHECK.contains(&t), "{t}");
        }
    }

    #[test]
    fn every_listed_test_target_exists() {
        let all = test_targets::names(&repo_root()).unwrap();
        let mut listed = test_names(GATES);
        listed.extend(test_names(MEASURE));
        listed.extend(ALSO_IN_CHECK);
        let stale: Vec<_> = listed.iter().filter(|t| !all.contains(**t)).collect();
        assert!(stale.is_empty(), "listed test targets that do not exist: {stale:?}");
    }

    /// `--workspace --test <имя>` берёт таргет с этим именем в каждом члене:
    /// имя ворот или замера — ровно у одного крейта, иначе шаг молча гонял
    /// бы и чужой таргет.
    #[test]
    fn gate_and_measure_targets_are_unique() {
        let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (krate, targets) in test_targets::by_crate(&repo_root()).unwrap() {
            for t in targets {
                owners.entry(t).or_default().push(krate.clone());
            }
        }
        for t in test_names(GATES).into_iter().chain(test_names(MEASURE)) {
            assert_eq!(owners.get(t).map(Vec::len), Some(1), "{t}: {:?}", owners.get(t));
        }
    }

    /// TGT-1: объединение фич cargo зависит от выбора пакетов; один выбор —
    /// один граф. `-p`/`--exclude` у `cargo test` в `check`/`gates` снова
    /// пересобирали бы граф на каждом шаге. Замеры с `--lib <фильтр>`
    /// остаются на `-p` (иначе собрались бы тесты всех библиотек).
    #[test]
    fn test_steps_select_the_whole_workspace() {
        let mut steps: Vec<&Step> = CHECK.iter().chain(GATES).collect();
        steps.extend(MEASURE.iter().filter(|s| !s.args.contains(&"--lib")));
        for s in steps.into_iter().filter(|s| s.args.first() == Some(&"test")) {
            assert!(s.args.contains(&"--workspace"), "{}: no --workspace", s.name);
            assert!(
                !s.args.iter().any(|a| matches!(*a, "-p" | "--package" | "--exclude")),
                "{}: a package selection of its own",
                s.name
            );
        }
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

    /// Замер не прячет ворота: в [`MEASURE`] только то, чего нет в `gates`.
    #[test]
    fn measurements_are_not_also_gates() {
        let both: Vec<_> = test_names(MEASURE).intersection(&test_names(GATES)).copied().collect();
        assert!(both.is_empty(), "both measured and gated: {both:?}");
    }
}
