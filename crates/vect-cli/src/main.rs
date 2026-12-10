//! Командная строка VectRE — зеркало запросов (спек A4 §8).
//!
//! Команды анализа открывают базу (`vect_db::open`) и зовёт запросы:
//! `functions`, `cfg`, `xrefs`, `search`, `ssa`, `census`, `ssa-census` — запросы с теми же
//! именами, `incremental` — оракул кэша. Одно исключение — `vir`: блок он
//! берёт из `cfg`, а каждую инструкцию декодирует и поднимает сам по байтам
//! из `PageSource` — печать «инструкция → операции» пословно та же, что была
//! до базы, а запроса с таким разрезом нет. `emulate` не открывает базу.

#![forbid(unsafe_code)]

mod emulate_cmd;
mod memory;
mod perf;
mod prewarm;
mod prof;
mod project_cmd;
mod regions;
mod runtime;
mod sigdb_cmd;
mod triage_cmd;

use project_cmd::{
    apply_seeds, load_project, project_add, project_comment, project_new, project_open,
    project_rename, project_undo,
};

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use vect_db::oracle::{PatchPlan, SEED, plan_patches, step, warm};
use vect_db::queries::{Function, cfg as cfg_of, disassembler, vir_low, vir_ssa, vir_ssa_raw};
use vect_db::{
    Database, ImageInput, PageSource, abi_of, decompile as decompile_of, decompile_with_names,
    frame as frame_of, high as high_of, signature as signature_of, structure as structure_of,
    types as types_of,
};
use vect_lift::x86::X86Lifter;

#[derive(Parser)]
#[command(name = "vectre", version, about = "VectRE — reverse engineering engine")]
struct Cli {
    /// Записать профиль прогона в файл `.prof` (prof-core): зоны запросов
    /// базы — открытие, discovery, CFG, подъём, SSA, конвейер декомпиляции.
    /// Смотреть — окном профайлера VectRE (F11 → «Сравнение» → загрузить
    /// базу) или `prof` из `useful-lib/prof-cli`; см. `docs/profiling.md`.
    #[arg(long, global = true, value_name = "FILE")]
    prof: Option<PathBuf>,
    /// Отчёт о времени анализа (LOG-1) после вывода команды, в stderr: по
    /// фазе (открытие, поиск функций, перепись) строка человеку и машинная
    /// `perf v=5 …` с версией и коммитом; см. `docs/perf-log.md`. stdout
    /// команды не меняется.
    #[arg(long, global = true)]
    perf: bool,
    /// MEM-1b: потолок частной памяти процесса, ГиБ (сторож памяти + Job
    /// Object Windows); без флага — меньшее из 60 % RAM и «RAM − 4 ГиБ»,
    /// допустимо 2 ГиБ … 90 % RAM (выше умолчания — на ответственности
    /// запустившего). Команда, остановленная сторожем, кончается ошибкой
    /// `memory_ceiling: …`.
    #[arg(long, global = true, value_name = "GIB")]
    memory_ceiling: Option<u64>,
    /// RGN-3: база сырого региона памяти (файл без заголовка PE, обычно
    /// `.bin`), шестнадцатеричная. Только вместе с `--bits`. Файл с именем
    /// дампера `region_<BASE16>_<SIZE8>_<PROT>.bin` берёт базу из имени и
    /// без флагов; флаг сильнее имени.
    #[arg(long, global = true, value_name = "HEX", value_parser = parse_addr)]
    base: Option<u64>,
    /// RGN-3: разрядность сырого региона, 32 или 64 (вместе с `--base`).
    #[arg(long, global = true, value_name = "32|64", value_parser = parse_bits)]
    bits: Option<u32>,
    /// RGN-3: сырой регион — данные (без поиска функций); без флага — код
    /// (обнаружение функций от начала региона).
    #[arg(long, global = true)]
    data: bool,
    /// Искать на этом компьютере файлы модулей дампа, чьих страниц в нём нет
    /// (`MiniDumpNormal`): по путям, записанным в дампе, и в
    /// `_NT_SYMBOL_PATH`. Без флага открытие дампа не ищет ничего.
    #[arg(long, global = true)]
    module_files: bool,
    #[command(subcommand)]
    command: Command,
}

impl Cli {
    /// `--module-files` — выбор для дампа этой команды.
    fn allow_module_files(&self) -> Result<()> {
        if self.module_files {
            let Some(path) = self.command.region_path() else {
                bail!("--module-files is about a dump; this command opens none");
            };
            vect_image::allow_module_files(std::path::Path::new(path))
                .with_context(|| format!("--module-files {path}"))?;
        }
        Ok(())
    }

    /// RGN-3: ответ «база и разрядность» из флагов — для файла команды
    /// (`vect_image::remember_region`). Флаги порознь — ошибка с тем, чего
    /// не хватает.
    fn remember_region(&self) -> Result<()> {
        let (base, bits) = match (self.base, self.bits) {
            (None, None) if !self.data => return Ok(()),
            (Some(base), Some(bits)) => (base, bits),
            _ => bail!(
                "a raw region needs both --base 0x<hex> and --bits 32|64 (--data is optional)"
            ),
        };
        let Some(path) = self.command.region_path() else {
            bail!("--base/--bits/--data name a raw region file; this command opens none");
        };
        let params = vect_image::RegionParams { base, bits, code: !self.data };
        vect_image::remember_region(std::path::Path::new(path), params);
        Ok(())
    }
}

impl Command {
    /// Образ, который команда открывает (для SHA-256 в отчёте `--perf`).
    fn image_path(&self) -> Option<&str> {
        match self {
            Command::Functions { path, .. }
            | Command::Cfg { path, .. }
            | Command::Xrefs { path, .. }
            | Command::Search { path, .. }
            | Command::Vir { path, .. }
            | Command::Ssa { path, .. }
            | Command::Signature { path, .. }
            | Command::Frame { path, .. }
            | Command::High { path, .. }
            | Command::Structure { path, .. }
            | Command::Decompile { path, .. }
            | Command::Deobf { path, .. }
            | Command::Types { path, .. }
            | Command::Census { path, .. }
            | Command::SsaCensus { path, .. }
            | Command::Incremental { path, .. }
            | Command::Warm { path }
            | Command::Triage { path }
            | Command::Threads { path }
            | Command::Regions { path, .. } => Some(path),
            Command::Project { .. } | Command::Sigdb { .. } | Command::Emulate(_) => None,
        }
    }

    /// Файл, к которому относятся `--base`/`--bits` (RGN-3): образ команды
    /// или добавляемый в проект.
    fn region_path(&self) -> Option<&str> {
        match self {
            Command::Project { command: ProjectCommand::Add { image, .. } } => Some(image),
            other => other.image_path(),
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Выполнить одну выбранную функцию PE в ограниченной гостевой среде.
    Emulate(emulate_cmd::Options),
    /// Перечислить найденные функции.
    Functions {
        /// Путь к PE-образу.
        path: String,
        /// Открытый `.vectre`: имена — overlay ?? export ?? pdb ?? `sub_*`.
        #[arg(long)]
        project: Option<String>,
    },
    /// Напечатать CFG одной функции.
    Cfg {
        path: String,
        /// Адрес начала функции, например `0x140001000`.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Кодовые xrefs функции: кто её зовёт и кого зовёт она (прямые `call`
    /// между найденными функциями). Данных (dw в .rdata) нет.
    Xrefs {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
        /// Открытый `.vectre`: имена — overlay ?? export ?? pdb ?? `sub_*`,
        /// как у MCP-инструмента `xrefs`.
        #[arg(long)]
        project: Option<String>,
    },
    /// Поиск по образу: name / string / insn / hex / pattern / comment.
    Search {
        path: String,
        /// Режим: `name`, `string`, `insn`, `hex`, `pattern`, `comment`.
        #[arg(long, value_parser = parse_search_mode)]
        mode: vect_db::SearchMode,
        /// Строка поиска (для hex/pattern — байты, `??` только в pattern).
        query: String,
        /// Адрес текущей функции — только для `--mode insn`.
        #[arg(long, value_parser = parse_addr)]
        addr: Option<u64>,
        /// Открытый `.vectre`: overlay-имена в `name` / `comment`, как у
        /// MCP-инструмента `search`.
        #[arg(long)]
        project: Option<String>,
    },
    /// Напечатать VIR одного базового блока рядом с породившими его
    /// инструкциями.
    Vir {
        path: String,
        /// Адрес начала блока.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Напечатать SSA одной функции после проходов.
    Ssa {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
        /// Печатать SSA до проходов — как её построил построитель.
        #[arg(long)]
        raw: bool,
    },
    /// Сигнатура функции: параметры, возврат, соглашение, сохраняемые
    /// регистры. Функция, которую разобрать не удалось, тоже получает ответ
    /// — с диагностикой и кодом выхода 0 (запрос отвечает всегда).
    Signature {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Кадр стека функции: слоты, точки вызова, выходы. Как и `signature`,
    /// отвечает на любую функцию — неполный ответ объясняется диагностикой.
    Frame {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// VIR-High функции: деревья выражений, переменные, операторы блоков.
    /// Функция, которую разобрать не удалось, тоже получает ответ — с
    /// диагностикой и кодом выхода 0 (запрос отвечает всегда).
    High {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Дерево регионов функции: `if`/`while`/`switch` как слова дерева, не C.
    /// Функция, которую разобрать не удалось, тоже получает ответ — с
    /// диагностикой и кодом выхода 0 (запрос отвечает всегда).
    Structure {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Печать C функции. Функция, которую разобрать не удалось, тоже получает
    /// ответ — с диагностикой и кодом выхода 0 (запрос отвечает всегда).
    Decompile {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
        /// Открытый `.vectre`: имена — overlay ?? export ?? pdb ?? `sub_*`.
        #[arg(long)]
        project: Option<String>,
    },
    /// Диагностики деобфа (`recovered` / Flattening / OpaquePredicate /
    /// VmDispatcher) и краткий C. `decompile` уже идёт через `high()` —
    /// отдельной кнопки «включить G» нет. Функция, которую разобрать не
    /// удалось, тоже получает ответ — с диагностикой и кодом выхода 0.
    Deobf {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Файл `.vectre`: создать, открыть, добавить образ, rename, undo.
    Project {
        #[command(subcommand)]
        command: ProjectCommand,
    },
    /// Типы функции: PDB TPI и вывод по High. Нет PDB — выведенные типы,
    /// не ошибка. Функция, которую разобрать не удалось, тоже получает ответ
    /// — с диагностикой и кодом выхода 0.
    Types {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Перепись покрытия лифтера по всему образу.
    Census {
        path: String,
        /// Сколько строк таблицы печатать.
        #[arg(long, default_value_t = 40)]
        top: usize,
        /// Печатать и таблицу интринсиков.
        #[arg(long)]
        intrinsics: bool,
    },
    /// Перепись SSA по всему образу: Low против SSA после проходов на
    /// каждой функции.
    SsaCensus {
        path: String,
        /// Сколько начальных состояний прогонять на функцию (до 32).
        #[arg(long, default_value_t = 4)]
        states: usize,
    },
    /// Оракул кэша: K патчей по одному байту, после каждого — сравнение
    /// базы с базой без мемо на тех же патчах. Код выхода 1 при расхождении.
    Incremental {
        path: String,
        /// Сколько патчей наложить.
        #[arg(long, default_value_t = 8)]
        patches: usize,
    },
    /// MEM-1a: автоанализ и прогрев сигнатур, как в GUI, — функции, CFG,
    /// компоненты графа вызовов, сигнатуры снизу вверх; время фаз, пик
    /// памяти, сработавшие бюджеты.
    Warm { path: String },
    /// W1: сводка файла PE для разбора образца — хэши (SHA-256, authentihash,
    /// imphash, Rich), чем собран, .NET, overlay, защиты, находки rdex.
    Triage { path: String },
    /// W1: нити дампа со стеками и «где упало» — как MCP `threads` и
    /// Debug-панель GUI.
    Threads { path: String },
    /// MEM-1b: области кода и решение о каждой (правдоподобие, решение
    /// пользователя из `--project`): исключённая — без межпроцедурного.
    Regions {
        path: String,
        #[arg(long)]
        project: Option<String>,
    },
    /// SIG-0: база сигнатур функций — импорт корпуса, сводка, поиск,
    /// проверка, уплотнение.
    Sigdb {
        #[command(subcommand)]
        command: sigdb_cmd::SigdbCommand,
    },
}

#[derive(Subcommand)]
enum ProjectCommand {
    /// Создать пустой `.vectre`.
    New {
        /// Путь к новому файлу.
        path: String,
    },
    /// Открыть `.vectre` и напечатать список образов.
    Open { path: String },
    /// Добавить путь к образу (и sidecar PDB, если есть).
    Add {
        /// Файл `.vectre`.
        project: String,
        /// Путь к PE, minidump, папке дампа или файлу региона (`--base`,
        /// `--bits` — у региона без имени `region_…`).
        image: String,
        /// Путь к PDB; без флага — `{image}.pdb`, если файл есть.
        #[arg(long)]
        pdb: Option<String>,
    },
    /// Overlay-имя функции: `(image_id, rva)`.
    Rename {
        project: String,
        image_id: u64,
        #[arg(value_parser = parse_addr)]
        addr: u64,
        name: String,
        /// Файл образа: вместо пути, записанного в проекте.
        #[arg(long)]
        image: Option<String>,
    },
    /// Комментарий по адресу: `(image_id, rva)`. Пустой `text` — удалить.
    Comment {
        project: String,
        image_id: u64,
        #[arg(value_parser = parse_addr)]
        addr: u64,
        text: String,
        /// Файл образа: вместо пути, записанного в проекте.
        #[arg(long)]
        image: Option<String>,
    },
    /// Undo последней правки.
    Undo { project: String },
}

fn parse_addr(s: &str) -> Result<u64, String> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).map_err(|e| format!("not a hex address: {e}"))
}

fn parse_bits(s: &str) -> Result<u32, String> {
    match s.trim() {
        "32" => Ok(32),
        "64" => Ok(64),
        other => Err(format!("bitness is 32 or 64, not {other}")),
    }
}

fn parse_search_mode(s: &str) -> Result<vect_db::SearchMode, String> {
    s.parse()
}

fn main() -> Result<()> {
    vect_perf::own_libraries_only();
    runtime::init_tracing();
    runtime::install_panic_hook();
    vect_perf::set_build_from_env!();
    let cli = Cli::parse();
    cli.remember_region()?;
    cli.allow_module_files()?;
    let command = match cli.command {
        Command::Emulate(options) => {
            if cli.prof.is_some() || cli.perf {
                bail!("--prof and --perf are not available for a standalone emulation run");
            }
            return runtime::run_emulation(options, cli.memory_ceiling);
        }
        command => command,
    };
    let governor = memory::install(cli.memory_ceiling);
    // `--prof`: профайлер процесса с записью в файл; коллектор — фоновый:
    // без слива кольца потоков переполнились бы на первом же образе.
    let recording = cli.prof.as_deref().map(prof::Recording::start).transpose()?;
    let perf = cli.perf.then(|| perf::Collector::start(command.image_path()));
    // RV-H 24: паника команды не должна терять профиль и отчёт — сначала
    // закрыть файл и напечатать отчёт, потом продолжить размотку.
    // MEM-1a: команда — на потоке со стеком анализа (`ANALYSIS_STACK`):
    // `signature` без прогрева рекурсирует по графу вызовов, а у главного
    // потока Windows 1 МиБ. Паника потока приходит в `join`, как раньше в
    // `catch_unwind`.
    let outcome = std::thread::Builder::new()
        .name("vectre".into())
        .stack_size(vect_db::ANALYSIS_STACK)
        .spawn(move || memory::run_governed(|| run(command)))
        .context("spawning the command thread")?
        .join();
    governor.exit_clean();
    // После вывода команды и при ошибке тоже: отчёт об отказе открытия —
    // тоже отчёт.
    if let Some(perf) = perf {
        for line in perf.lines() {
            eprintln!("{line}");
        }
    }
    let written = recording.map(|r| {
        let path = r.path().to_owned();
        // Слить кольца и закрыть файл (индекс и подвал); ошибка записи —
        // ошибка команды, а не молчание.
        r.finish().map(|()| eprintln!("profile: {}", path.display()))
    });
    let result = match outcome {
        Ok(result) => result,
        Err(panic) => {
            if let Some(Err(e)) = written {
                eprintln!("{e:#}");
            }
            std::panic::resume_unwind(panic)
        }
    };
    match (result, written) {
        (Ok(()), Some(Err(e))) => Err(e),
        (Err(e), Some(Err(w))) => {
            eprintln!("{w:#}");
            Err(e)
        }
        (result, _) => result,
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Emulate(_) => bail!("standalone emulation must use its own governor"),
        Command::Functions { path, project } => functions(&path, project.as_deref()),
        Command::Cfg { path, addr } => cfg(&path, addr),
        Command::Xrefs { path, addr, project } => xrefs(&path, addr, project.as_deref()),
        Command::Search { path, mode, query, addr, project } => {
            search(&path, mode, &query, addr, project.as_deref())
        }
        Command::Vir { path, addr } => vir(&path, addr),
        Command::Ssa { path, addr, raw } => ssa(&path, addr, raw),
        Command::Signature { path, addr } => signature(&path, addr),
        Command::Frame { path, addr } => frame(&path, addr),
        Command::High { path, addr } => high(&path, addr),
        Command::Structure { path, addr } => structure(&path, addr),
        Command::Decompile { path, addr, project } => decompile(&path, addr, project.as_deref()),
        Command::Deobf { path, addr } => deobf(&path, addr),
        Command::Types { path, addr } => types(&path, addr),
        Command::Census { path, top, intrinsics } => census(&path, top, intrinsics),
        Command::SsaCensus { path, states } => ssa_census(&path, states),
        Command::Incremental { path, patches } => incremental(&path, patches),
        Command::Warm { path } => prewarm::run(&path),
        Command::Triage { path } => triage_cmd::run(&path),
        Command::Threads { path } => triage_cmd::threads(&path),
        Command::Regions { path, project } => regions::run(&path, project.as_deref()),
        Command::Sigdb { command } => sigdb_cmd::run(command),
        Command::Project { command } => match command {
            ProjectCommand::New { path } => project_new(&path),
            ProjectCommand::Open { path } => project_open(&path),
            ProjectCommand::Add { project, image, pdb } => {
                project_add(&project, &image, pdb.as_deref())
            }
            ProjectCommand::Rename { project, image_id, addr, name, image } => {
                project_rename(&project, image_id, addr, &name, image.as_deref())
            }
            ProjectCommand::Comment { project, image_id, addr, text, image } => {
                project_comment(&project, image_id, addr, &text, image.as_deref())
            }
            ProjectCommand::Undo { project } => project_undo(&project),
        },
    }
}

/// Открыть образ базой по пути: дамп rdex отображает, PE читает сам.
///
/// Телеметрия исполнений (`take_executed`) команде не нужна — её читает
/// только оракул (`incremental`), который включает её сам.
fn open(path: &str) -> Result<(Database, ImageInput)> {
    perf::open(path)
}

/// Имя из свёрнутой карты; адреса, которого там нет, — `sub_*`.
fn name_of(names: &BTreeMap<u64, String>, addr: u64) -> String {
    names
        .get(&addr)
        .cloned()
        .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None))
}

fn functions(path: &str, project: Option<&str>) -> Result<()> {
    let view = load_project(project, path)?;
    let (mut db, img) = open(path)?;
    apply_seeds(&mut db, img, view.as_ref());
    let image = img.parsed(&db);
    let found = perf::functions(&db, img, path);

    match view {
        Some(view) => {
            let names = vect_db::fold_names(&db, img, found, &view.overlay);
            let rows: Vec<(u64, String)> =
                found.iter().map(|&addr| (addr, name_of(&names, addr))).collect();
            print!("{}", vect_print::functions_named(path, image.bits(), image.base(), &rows));
        }
        None => {
            print!("{}", vect_print::functions(path, image.bits(), image.base(), &found[..]));
        }
    }
    Ok(())
}

fn cfg(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let cfg = cfg_of(&db, img, Function::new(&db, addr));

    if cfg.is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }

    print!("{}", vect_print::cfg(addr, cfg));
    Ok(())
}

/// Callers / callees текущей функции из `call_graph`. Цель вне `functions`
/// в граф не входит — как у запроса.
fn xrefs(path: &str, addr: u64, project: Option<&str>) -> Result<()> {
    let view = load_project(project, path)?;
    let (mut db, img) = open(path)?;
    apply_seeds(&mut db, img, view.as_ref());
    let overlay = view.map(|v| v.overlay).unwrap_or_default();
    let found = perf::functions(&db, img, path);
    if found.binary_search(&addr).is_err() {
        bail!("{addr:#x} is not a function in {path}");
    }
    let graph = vect_db::call_graph(&db, img);
    let names = vect_db::fold_names(&db, img, found, &overlay);
    let from = graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
    let to = graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
    print!("{}", vect_print::xrefs(addr, &xref_items(from, &names), &xref_items(to, &names)));
    Ok(())
}

fn search(
    path: &str,
    mode: vect_db::SearchMode,
    query: &str,
    addr: Option<u64>,
    project: Option<&str>,
) -> Result<()> {
    let view = load_project(project, path)?;
    let (mut db, img) = open(path)?;
    apply_seeds(&mut db, img, view.as_ref());
    let overlay = view.map(|v| v.overlay).unwrap_or_default();
    let found = perf::functions(&db, img, path);
    let names = vect_db::fold_names(&db, img, found, &overlay);
    let q = vect_db::SearchQuery { mode, query, insn_addr: addr, names: &names, overlay: &overlay };
    let (hits, truncated) =
        match vect_db::search_bounded(&db, img, &q, &vect_db::SearchOptions::default()) {
            Ok(found) => found,
            Err(vect_db::SearchError::NeedFunction { addr }) => {
                bail!("{addr:#x} is not a function in {path}")
            }
            Err(e) => bail!("{e}"),
        };
    print!("{}", vect_print::search(path, mode, query, &hits, truncated));
    Ok(())
}

fn xref_items(addrs: &[u64], names: &BTreeMap<u64, String>) -> Vec<vect_print::Xref> {
    addrs.iter().map(|&addr| vect_print::Xref { addr, name: name_of(names, addr) }).collect()
}

/// Один базовый блок в VIR, инструкция за инструкцией.
///
/// Печать идёт парами «машинный текст — операции, которые он породил»,
/// потому что в этом виде расхождение видно глазом: список операций сам по
/// себе не с чем сравнить.
fn vir(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let cfg = cfg_of(&db, img, Function::new(&db, addr));

    let entry = cfg.entry().context("не код")?;
    let block = cfg.block(entry);
    let bits = img.parsed(&db).bits();
    let dis = disassembler(bits);
    let lifter = X86Lifter::new(bits);
    let src = PageSource::new(&db, img);

    // Обход блока — декод, лифт и печать пары «инструкция → операции» — живёт
    // в `vect-print`: он один и тот же у CLI и у сервера.
    print!("{}", vect_print::vir(path, bits, block, &src, &dis, &lifter));
    Ok(())
}

/// SSA одной функции: то, что стадия A3 строит поверх подъёма, — блоки с
/// адресами, φ, операции над версиями слотов.
///
/// Функция с отказом лифтера не печатается вовсе: SSA по функции с дырами
/// лгала бы о том, какая версия куда доходит (`SsaBuildError::Incomplete`),
/// и вместо неё печатаются сами отказы — адрес и причина.
fn ssa(path: &str, addr: u64, raw: bool) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let lifted = vir_low(&db, img, f);
    if !lifted.is_complete() {
        print!("{}", vect_print::ssa_refusals(&lifted.refused));
        bail!("{addr:#x}: функция поднята не целиком, отказов {}", lifted.refused.len());
    }
    // Ошибка построителя — результат запроса, а не значение: в цепочку
    // `anyhow` идёт её текст, и печатается он так же, как печаталась бы она.
    let built = if raw { vir_ssa_raw(&db, img, f) } else { vir_ssa(&db, img, f) };
    let ssa = built
        .as_ref()
        .map_err(|e| anyhow::Error::msg(e.to_string()))
        .with_context(|| format!("{addr:#x}: SSA не построена"))?;

    print!(
        "{}",
        vect_print::ssa_header(
            path,
            img.parsed(&db).bits(),
            addr,
            lifted.end,
            ssa.blocks.len(),
            raw
        )
    );
    print!("{}", vect_print::ssa_body(lifted, ssa));
    Ok(())
}

/// Сигнатура функции.
///
/// Отказ печатается как ответ, а не как ошибка: запрос отвечает на любую
/// функцию (тотальность, спек §5.1), и то, чего он не смог, названо в
/// диагностиках. Ошибкой остаётся одно — адрес, который не код: там
/// отвечать не о чем.
fn signature(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let abi = abi_of(&db, img);
    print!("{}", vect_print::signature(path, bits, addr, signature_of(&db, img, f), &abi));
    Ok(())
}

/// Кадр стека функции — то же правило тотальности, что у `signature`.
fn frame(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let abi = abi_of(&db, img);
    print!("{}", vect_print::frame(path, bits, addr, frame_of(&db, img, f), &abi));
    Ok(())
}

/// VIR-High функции — то же правило тотальности, что у `signature`.
fn high(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    print!("{}", vect_print::high(path, bits, addr, high_of(&db, img, f)));
    Ok(())
}

/// Дерево регионов функции — то же правило тотальности, что у `high`.
fn structure(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let h = high_of(&db, img, f);
    print!("{}", vect_print::structure(path, bits, addr, structure_of(&db, img, f), &h.value));
    Ok(())
}

/// Печать C функции — то же правило тотальности, что у `high`: не-код —
/// ошибка, иначе текст даже при `done == false`.
fn decompile(path: &str, addr: u64, project: Option<&str>) -> Result<()> {
    let view = load_project(project, path)?;
    let (mut db, img) = open(path)?;
    apply_seeds(&mut db, img, view.as_ref());
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let printed = match view {
        Some(view) => {
            // MEM-2: имена по адресу — печати нужны только вызываемые.
            let found = perf::functions(&db, img, path);
            let names = vect_db::FoldedNames::new(&db, img, found, &view.overlay);
            let p = decompile_with_names(&db, img, f, Some(&names));
            vect_print::decompile_text(path, bits, addr, &p)
        }
        None => vect_print::decompile_text(path, bits, addr, decompile_of(&db, img, f)),
    };
    print!("{printed}");
    Ok(())
}

/// Диагностики recovered и краткий C — то же правило тотальности, что у
/// `decompile`: не-код — ошибка, иначе текст даже при `done == false`.
fn deobf(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    print!("{}", vect_print::deobf_text(path, bits, addr, decompile_of(&db, img, f)));
    Ok(())
}

/// Типы функции — то же правило тотальности, что у `high`: не-код —
/// ошибка, иначе текст даже при `done == false`. Нет PDB — не ошибка.
fn types(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    print!("{}", vect_print::types(path, bits, addr, types_of(&db, img, f)));
    Ok(())
}

/// Перепись покрытия лифтера: не впечатление от пары примеров, а число по
/// всем блокам всех найденных функций образа.
fn census(path: &str, top: usize, intrinsics: bool) -> Result<()> {
    let (db, img) = open(path)?;
    let total = perf::functions(&db, img, path).len();
    let c = perf::walk(vect_perf::Phase::Census, path, total, || {
        let c = vect_db::census(&db, img);
        (c, c.functions)
    });

    print!("{}", vect_print::census(path, img.parsed(&db).bits(), c, top, intrinsics));
    print!("{}", regions::census_note(&db, img).unwrap_or_default());
    Ok(())
}

/// Перепись SSA (спек §2): сколько функций поднято целиком, сколько
/// согласны с Low на всех состояниях, сколько — по отказу, сколько
/// разошлись (обязано быть ноль), и что стало с флагами.
fn ssa_census(path: &str, states: usize) -> Result<()> {
    let (db, img) = open(path)?;
    // Время в выводе — как было: поиск функций и перепись вместе.
    let started = std::time::Instant::now();
    let total = perf::functions(&db, img, path).len();
    let c = perf::walk(vect_perf::Phase::SsaCensus, path, total, || {
        let c = vect_db::ssa_census(&db, img, vect_db::clamp_states(states));
        (c, c.functions)
    });
    let elapsed = started.elapsed();

    print!("{}", vect_print::ssa_census(path, img.parsed(&db).bits(), c, Some(elapsed)));
    Ok(())
}

/// Оракул кэша (спек A4 §2, §7): число, которым стадия отвечает за
/// инкрементальность. Каждая строка — один патч: сколько `cfg` и `vir_ssa`
/// исполнились заново из всех функций, сошёлся ли кэш со свежей базой и
/// сошлись ли переписи — их свежая база считает с нуля, и сверяются они на
/// последнем шаге (рулинг R5), на остальных — «не проверялась».
fn incremental(path: &str, patches: usize) -> Result<()> {
    let (mut db, img) = open(path)?;
    // Оракул считает пересчёты по телеметрии — ей здесь быть.
    db.set_telemetry(true);
    // `step` открывает свежую базу из байтов: оракул кэша — про PE. Дамп
    // отображается, не копируется, и патч дампа этот оракул не поддерживает.
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    if file.starts_with(b"MDMP") {
        bail!("{path}: оракул кэша работает по байтам PE; minidump отображается, не копируется");
    }
    let started = std::time::Instant::now();
    let total = warm(&mut db, img);
    let plan = plan_patches(&db, img, patches, SEED);
    println!(
        "{path}: {}-bit, {total} функций, прогрев {:.1} с, патчей {} (зерно {SEED:#x})",
        img.parsed(&db).bits(),
        started.elapsed().as_secs_f64(),
        plan.len()
    );
    if plan.is_empty() {
        bail!("нет функций с блоком ≥ 4 байт — нечего патчить");
    }
    if plan.len() < patches {
        println!("  в образе нашлось меньше мест для патча, чем запрошено");
    }
    println!(
        "  {:>3}  {:>18}  {:>18}  {:>4}  {:>12}  {:>12}  {:>11}  перепись",
        "шаг", "функция", "адрес", "байт", "cfg заново", "ssa заново", "расхождений"
    );

    let mut applied: Vec<PatchPlan> = Vec::new();
    let (mut ssa_sum, mut cfg_sum, mut diverged) = (0usize, 0usize, 0usize);
    let steps = plan.len();
    for (i, next) in plan.into_iter().enumerate() {
        let (function, addr, byte) = (next.function, next.addr, next.byte);
        let r = step(&mut db, img, &file, &mut applied, next, i + 1 == steps)
            .with_context(|| format!("шаг {i}: патч {addr:#x} не лёг"))?;
        let census = match r.census_equal {
            Some(true) => "равна",
            Some(false) => "РАЗОШЛАСЬ",
            None => "не проверялась",
        };
        println!(
            "  {i:>3}  {function:#18x}  {addr:#18x}  {byte:#04x}  {:>5} / {:<5}  {:>5} / {:<5}  {:>11}  {census}",
            r.reexecuted_cfg,
            r.functions,
            r.reexecuted_ssa,
            r.functions,
            r.divergences.len()
        );
        for d in r.divergences.iter().take(10) {
            match d.function {
                Some(f) => println!("       {f:#018x}  {}", d.what),
                None => println!("       {:>18}  {}", "перепись", d.what),
            }
        }
        ssa_sum += r.reexecuted_ssa;
        cfg_sum += r.reexecuted_cfg;
        diverged += r.divergences.len();
    }
    let steps = applied.len().max(1) as f64;
    println!(
        "  итог: за патч в среднем cfg {:.1}, ssa {:.1} из {total} ({:.2}%); расхождений {diverged}; время {:.1} с",
        cfg_sum as f64 / steps,
        ssa_sum as f64 / steps,
        100.0 * ssa_sum as f64 / steps / total.max(1) as f64,
        started.elapsed().as_secs_f64()
    );
    if diverged > 0 {
        bail!("кэш разошёлся со свежей базой: {diverged}");
    }
    Ok(())
}
