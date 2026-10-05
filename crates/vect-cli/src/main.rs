//! Командная строка VectRE — зеркало запросов (спек A4 §8).
//!
//! Каждая команда открывает базу (`vect_db::open`) и зовёт запросы:
//! `functions`, `cfg`, `xrefs`, `search`, `ssa`, `census`, `ssa-census` — запросы с теми же
//! именами, `incremental` — оракул кэша. Одно исключение — `vir`: блок он
//! берёт из `cfg`, а каждую инструкцию декодирует и поднимает сам по байтам
//! из `PageSource` — печать «инструкция → операции» пословно та же, что была
//! до базы, а запроса с таким разрезом нет.

#![forbid(unsafe_code)]

mod perf;
mod prewarm;
mod prof;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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
use vect_project::{Project, input_annotation_key};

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
    /// `perf v=1 …` с версией и коммитом; см. `docs/perf-log.md`. stdout
    /// команды не меняется.
    #[arg(long, global = true)]
    perf: bool,
    #[command(subcommand)]
    command: Command,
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
            | Command::Warm { path } => Some(path),
            Command::Project { .. } => None,
        }
    }
}

#[derive(Subcommand)]
enum Command {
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
        /// Путь к PE или minidump.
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
    },
    /// Комментарий по адресу: `(image_id, rva)`. Пустой `text` — удалить.
    Comment {
        project: String,
        image_id: u64,
        #[arg(value_parser = parse_addr)]
        addr: u64,
        text: String,
    },
    /// Undo последней правки.
    Undo { project: String },
}

fn parse_addr(s: &str) -> Result<u64, String> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).map_err(|e| format!("not a hex address: {e}"))
}

fn parse_search_mode(s: &str) -> Result<vect_db::SearchMode, String> {
    s.parse()
}

/// ENG-12: журнал — `tracing` в stderr, фильтр из `RUST_LOG` (по умолчанию
/// `warn`: stdout — вывод команды, stderr без `RUST_LOG` остаётся тихим).
fn init_tracing() {
    use std::io::IsTerminal as _;
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
}

/// ENG-11: паника — одной записью в stderr: поток, место, сообщение и
/// бэктрейс (без `RUST_BACKTRACE`). Через `tracing`, если уровень `error`
/// у цели `panic` включён, иначе прямо в stderr — `RUST_LOG=off` не должен
/// прятать крах. Отмены salsa (`resume_unwind`) хук не видят.
/// Копия того же хука — в `vectre-mcp` (`crates/vect-mcp/src/main.rs`).
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let payload = info.payload();
        let msg = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("Box<dyn Any>");
        let location = info.location().map_or_else(
            || "<unknown>".into(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
        );
        let thread = std::thread::current();
        let thread = thread.name().unwrap_or("<unnamed>");
        let backtrace = std::backtrace::Backtrace::force_capture();
        if tracing::enabled!(target: "panic", tracing::Level::ERROR) {
            tracing::error!(target: "panic", "thread '{thread}' panicked at {location}: {msg}\n{backtrace}");
        } else {
            eprintln!("thread '{thread}' panicked at {location}: {msg}\n{backtrace}");
        }
    }));
}

fn main() -> Result<()> {
    init_tracing();
    install_panic_hook();
    vect_perf::set_build_from_env!();
    let cli = Cli::parse();
    // `--prof`: профайлер процесса с записью в файл; коллектор — фоновый:
    // без слива кольца потоков переполнились бы на первом же образе.
    let recording = cli.prof.as_deref().map(prof::Recording::start).transpose()?;
    let perf = cli.perf.then(|| perf::Collector::start(cli.command.image_path()));
    // RV-H 24: паника команды не должна терять профиль и отчёт — сначала
    // закрыть файл и напечатать отчёт, потом продолжить размотку.
    // MEM-1a: команда — на потоке со стеком анализа (`ANALYSIS_STACK`):
    // `signature` без прогрева рекурсирует по графу вызовов, а у главного
    // потока Windows 1 МиБ. Паника потока приходит в `join`, как раньше в
    // `catch_unwind`.
    let command = cli.command;
    let outcome = std::thread::Builder::new()
        .name("vectre".into())
        .stack_size(vect_db::ANALYSIS_STACK)
        .spawn(move || run(command))
        .context("spawning the command thread")?
        .join();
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
        Command::Project { command } => match command {
            ProjectCommand::New { path } => project_new(&path),
            ProjectCommand::Open { path } => project_open(&path),
            ProjectCommand::Add { project, image, pdb } => {
                project_add(&project, &image, pdb.as_deref())
            }
            ProjectCommand::Rename { project, image_id, addr, name } => {
                project_rename(&project, image_id, addr, &name)
            }
            ProjectCommand::Comment { project, image_id, addr, text } => {
                project_comment(&project, image_id, addr, &text)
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

fn image_paths_match(stored: &Path, given: &Path) -> bool {
    if stored == given {
        return true;
    }
    // Путь из `.vectre` — недоверенные данные: сетевой путь или устройство
    // не канонизируются (SMB-сессия с NTLM-ответом / вечное чтение).
    if vect_project::is_share_or_device(stored) {
        return false;
    }
    match (vect_project::canonical_path(stored), vect_project::canonical_path(given)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Что `--project` даёт команде: overlay имён образа и его
/// пользовательские seed'ы («Make function» UI).
struct ProjectView {
    overlay: BTreeMap<u64, String>,
    seeds: Vec<u64>,
}

fn load_project(project: Option<&str>, image_path: &str) -> Result<Option<ProjectView>> {
    let Some(path) = project else {
        return Ok(None);
    };
    let p = open_read(path)?;
    let given = Path::new(image_path);
    let found = p.images()?.into_iter().find(|img| image_paths_match(&img.path, given));
    let Some(id) = found.map(|i| i.id) else {
        return Ok(Some(ProjectView { overlay: BTreeMap::new(), seeds: Vec::new() }));
    };
    let overlay = p.names_of_image(id).with_context(|| format!("reading overlay of {path}"))?;
    let seeds =
        p.user_functions_of_image(id).with_context(|| format!("reading seeds of {path}"))?;
    Ok(Some(ProjectView { overlay, seeds }))
}

/// Seed'ы проекта (RVA) — во вход базы, как делает UI при открытии образа:
/// у `vectre` с `--project` тот же список функций, что у UI и сервера.
fn apply_seeds(db: &mut Database, img: ImageInput, view: Option<&ProjectView>) {
    let Some(view) = view.filter(|v| !v.seeds.is_empty()) else { return };
    let base = img.parsed(db).base();
    let vas: Vec<u64> =
        view.seeds.iter().map(|&key| vect_project::annotation_va(key, base)).collect();
    vect_db::set_user_seeds(db, img, std::sync::Arc::from(vas));
}

/// Имя из свёрнутой карты; адреса, которого там нет, — `sub_*`.
fn name_of(names: &BTreeMap<u64, String>, addr: u64) -> String {
    names
        .get(&addr)
        .cloned()
        .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None))
}

fn project_new(path: &str) -> Result<()> {
    Project::create(Path::new(path))?;
    println!("created {path}");
    Ok(())
}

/// `.vectre` на чтение: общий замок, без миграции старой схемы; занятый
/// файл (UI пишет) ждём с заявкой, как MCP.
fn open_read(path: &str) -> Result<vect_project::Held> {
    vect_project::open_patiently(Path::new(path), true, vect_project::PEER_WAIT)
        .with_context(|| format!("opening {path}"))
}

/// `.vectre` на запись (старая схема мигрирует с копией `.v<N>.bak`).
fn open_write(path: &str) -> Result<vect_project::Held> {
    let p = vect_project::open_patiently(Path::new(path), false, vect_project::PEER_WAIT)
        .with_context(|| format!("opening {path}"))?;
    if let Some(m) = p.migration() {
        eprintln!(
            "{path}: migrated from schema {}; the old file is kept as {}",
            m.from,
            m.backup.display()
        );
    }
    Ok(p)
}

/// RVA адреса `addr` образа `image_id`: запись — короткое чтение проекта,
/// разбор образа — с отпущенным проектом (UI в это время пишет).
fn rva_in_project(project: &str, image_id: u64, addr: u64) -> Result<u64> {
    let rec = open_read(project)?
        .image(image_id)?
        .with_context(|| format!("no image {image_id} in {project}"))?;
    if vect_project::is_share_or_device(&rec.path) {
        bail!("{}: network paths and devices are not opened", rec.path.display());
    }
    let image = vect_image::Image::open_path(&rec.path)
        .with_context(|| format!("parsing {}", rec.path.display()))?;
    Ok(input_annotation_key(addr, image.base(), rec.kind))
}

fn project_open(path: &str) -> Result<()> {
    let p = open_read(path)?;
    let images = p.images()?;
    println!("{path}: {} images", images.len());
    for img in &images {
        let kind = img.kind.as_str();
        match &img.pdb {
            Some(pdb) => {
                println!("  {}  {kind}  {}  pdb {}", img.id, img.path.display(), pdb.display())
            }
            None => println!("  {}  {kind}  {}", img.id, img.path.display()),
        }
    }
    Ok(())
}

fn project_add(project: &str, image: &str, pdb: Option<&str>) -> Result<()> {
    let sidecar = Path::new(image).with_extension("pdb");
    let pdb_buf: Option<PathBuf> =
        pdb.map(PathBuf::from).or_else(|| sidecar.is_file().then_some(sidecar));
    // Хеш образа — до открытия проекта: файл не заперт, пока он считается.
    let prepared = vect_project::prepare_image(Path::new(image), pdb_buf.as_deref())?;
    let id = open_write(project)?.add_prepared(&prepared)?;
    println!("added {id} {image}");
    Ok(())
}

fn project_rename(project: &str, image_id: u64, addr: u64, name: &str) -> Result<()> {
    let rva = rva_in_project(project, image_id, addr)?;
    open_write(project)?.rename_function(image_id, rva, name)?;
    println!("renamed {image_id} {addr:#x} -> {name}");
    Ok(())
}

/// Overlay-комментарий по адресу — тот же контракт, что у
/// `project_rename`: путь образа резолвится по `image_id`, `addr`
/// (VA, часто PDB) сворачивается в ключ через `input_annotation_key`. Пустой
/// `text` — маркер удаления (`Project::set_comment` пишет обе версии
/// в журнал OPS, undo вернёт).
fn project_comment(project: &str, image_id: u64, addr: u64, text: &str) -> Result<()> {
    let rva = rva_in_project(project, image_id, addr)?;
    open_write(project)?.set_comment(image_id, rva, text)?;
    let shown = if text.is_empty() { "<cleared>" } else { text };
    println!("comment {image_id} {addr:#x} := {shown}");
    Ok(())
}

fn project_undo(project: &str) -> Result<()> {
    open_write(project)?.undo()?;
    println!("undone");
    Ok(())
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
            let names =
                vect_db::fold_names(&db, img, perf::functions(&db, img, path), &view.overlay);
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
