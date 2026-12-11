//! Командная строка VectRE — зеркало запросов (спек A4 §8).
//!
//! Команды анализа открывают базу (`vect_db::open`) и зовёт запросы:
//! `functions`, `cfg`, `xrefs`, `search`, `ssa`, `census`, `ssa-census` — запросы с теми же
//! именами, `incremental` — оракул кэша. Одно исключение — `vir`: блок он
//! берёт из `cfg`, а каждую инструкцию декодирует и поднимает сам по байтам
//! из `PageSource` — печать «инструкция → операции» пословно та же, что была
//! до базы, а запроса с таким разрезом нет. `emulate` не открывает базу.

#![forbid(unsafe_code)]

mod dump_cmd;
mod emulate_cmd;
mod function_cmd;
mod image_cmd;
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
use vect_db::queries::{Function, cfg as cfg_of};
use vect_db::{Database, ImageInput};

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
    /// Офлайн: не искать на этом компьютере файлы модулей дампа, чьих
    /// страниц в нём нет (`MiniDumpNormal`). По умолчанию ищутся — по пути,
    /// записанному в дампе (только с буквой диска), и в локальных папках
    /// `_NT_SYMBOL_PATH`; принимается только тот самый модуль (проверяет rdex).
    /// Тот же флаг выключает поиск PDB вне папки образа (путь компоновщика,
    /// локальные хранилища символов).
    #[arg(long, global = true)]
    no_module_files: bool,
    #[command(subcommand)]
    command: Command,
}

impl Cli {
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
            | Command::Objects { path }
            | Command::Receivers { path, .. }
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
    /// W1: перепись живых объектов C++ дампа по классам (rdex K2) — как
    /// MCP `objects` и перепись окна «Кучи» GUI. Дорого на больших дампах.
    Objects { path: String },
    /// Живые объекты дампа, на которых можно звать виртуальный метод, с
    /// `this` для `vectre emulate … --abi thiscall` — как MCP `receivers`.
    Receivers {
        path: String,
        #[arg(value_parser = parse_addr)]
        method: u64,
    },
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
    if cli.no_module_files {
        vect_image::set_module_files(false);
    }
    // SYM-1: PDB модулей Windows с сервера символов — кроме офлайна.
    vect_db::set_symbol_download(!cli.no_module_files);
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
        Command::Vir { path, addr } => function_cmd::vir(&path, addr),
        Command::Ssa { path, addr, raw } => function_cmd::ssa(&path, addr, raw),
        Command::Signature { path, addr } => function_cmd::signature(&path, addr),
        Command::Frame { path, addr } => function_cmd::frame(&path, addr),
        Command::High { path, addr } => function_cmd::high(&path, addr),
        Command::Structure { path, addr } => function_cmd::structure(&path, addr),
        Command::Decompile { path, addr, project } => {
            function_cmd::decompile(&path, addr, project.as_deref())
        }
        Command::Deobf { path, addr } => function_cmd::deobf(&path, addr),
        Command::Types { path, addr } => function_cmd::types(&path, addr),
        Command::Census { path, top, intrinsics } => image_cmd::census(&path, top, intrinsics),
        Command::SsaCensus { path, states } => image_cmd::ssa_census(&path, states),
        Command::Incremental { path, patches } => image_cmd::incremental(&path, patches),
        Command::Warm { path } => prewarm::run(&path),
        Command::Triage { path } => triage_cmd::run(&path),
        Command::Threads { path } => dump_cmd::threads(&path),
        Command::Objects { path } => dump_cmd::objects(&path),
        Command::Receivers { path, method } => dump_cmd::receivers(&path, method),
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
