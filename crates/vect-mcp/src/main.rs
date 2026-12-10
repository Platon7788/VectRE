//! `vectre-mcp` — MCP-сервер VectRE по Streamable HTTP на loopback или по
//! stdio.
//!
//! `--listen 127.0.0.1:7391` (по умолчанию); не-loopback адрес отвергается
//! при старте. Дверь (MCP-1): ключи агентов из `credentials.json`
//! (стабильны между запусками; ни одного — заводится `default`, секрет
//! печатается один раз), `--token <str>` — ещё и общий токен,
//! `--no-token` — без проверки явно. `--stdio` — для клиента, который сам
//! запускает процесс: при живом GUI с включённым хостом — мост к нему
//! (`vect_mcp::bridge`), иначе тот же сервер через stdin/stdout (дверь —
//! сам клиент). `--check` — самопроверка подключения. Журнал —
//! `tracing` в stderr, фильтр из `RUST_LOG` (по умолчанию `info`), в нём —
//! строка на каждый вызов (цель `vect_mcp::journal`, LOG-2); stdout
//! в stdio-режиме — протокол, и ничего больше туда не пишется.

use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use clap::Parser;
use rmcp::ServiceExt as _;
use rmcp::transport::stdio;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use vect_mcp::bridge::BridgeConfig;
use vect_mcp::{HostInfo, HttpConfig, VectServer, Workspace, router};

#[derive(Parser)]
#[command(name = "vectre-mcp", about = "MCP-сервер VectRE: инструменты — запросы vect-db")]
struct Cli {
    /// Адрес прослушивания; только loopback.
    #[arg(long, default_value = "127.0.0.1:7391")]
    listen: SocketAddr,
    /// Токен `Authorization: Bearer`; без флага генерируется и печатается.
    /// Пустой или с пробелом отвергается при старте (RV-H 35): прежде
    /// `--token ""` пускал любого с `Authorization: Bearer ` — выключить
    /// проверку можно только явным `--no-token`.
    #[arg(long, conflicts_with = "no_token", value_parser = parse_token)]
    token: Option<String>,
    /// Без токена: любой клиент на loopback допущен.
    #[arg(long)]
    no_token: bool,
    /// Транспорт stdio вместо HTTP: клиент запускает процесс сам. Запущен
    /// GUI с включённым хостом MCP — мост к нему (агент видит вкладки), иначе
    /// — отдельный сервер.
    #[arg(long, conflicts_with_all = ["listen", "token"])]
    stdio: bool,
    /// С `--stdio`: не присоединяться к GUI, всегда отдельный сервер.
    #[arg(long, requires = "stdio")]
    headless: bool,
    /// Operator-approved, absolute local PE. This starts a dedicated stdio
    /// handler and leaves every other VectRE tool off this connection.
    #[arg(long, value_name = "PE", requires_all = ["stdio", "headless", "allow_emulate_va"], conflicts_with_all = ["no_token", "no_module_files"])]
    allow_emulate_file: Option<std::path::PathBuf>,
    /// Exact operator-approved absolute VA (hex); no later target selection.
    #[arg(long, value_name = "HEX", requires = "allow_emulate_file", value_parser = parse_approved_va)]
    allow_emulate_va: Option<u64>,
    /// Имя агента — подпись его записей и строк журнала (`--stdio`; по HTTP
    /// имя даёт ключ агента).
    #[arg(long, value_name = "AGENT")]
    name: Option<String>,
    /// Самопроверка: найден ли GUI и его хост, куда подключится `--stdio`,
    /// `tools/list`, пробный `images`; код возврата для скриптов.
    #[arg(long, exclusive = true)]
    check: bool,
    /// Завести ключ агента `NAME` в `credentials.json`; секрет печатается
    /// один раз.
    #[arg(long, value_name = "NAME", exclusive = true)]
    add_key: Option<String>,
    /// Удалить ключ агента `NAME`: его секрет больше не открывает дверь.
    #[arg(long, value_name = "NAME", exclusive = true)]
    remove_key: Option<String>,
    /// Перечислить ключи агентов (без секретов).
    #[arg(long, exclusive = true)]
    list_keys: bool,
    /// MEM-1b: потолок частной памяти процесса, ГиБ (сторож памяти + Job
    /// Object Windows). Без флага — по умолчанию для машины: меньшее из
    /// 60 % RAM и «RAM − 4 ГиБ»; допустимо 2 ГиБ … 90 % RAM. Выше
    /// умолчания — на ответственности запустившего. Вызов, остановленный
    /// сторожем, отвечает ошибкой `memory_ceiling: …`, сервер жив.
    #[arg(long, value_name = "GIB")]
    memory_ceiling: Option<u64>,
    /// MEM-2: рабочий набор L2 на образ — сколько последних функций держат
    /// SSA, кадр, High и печать C между вызовами (остальное вытесняется и
    /// пересчитывается при возврате). Под давлением памяти сужается до 16.
    #[arg(long, value_name = "FUNCTIONS", default_value_t = vect_db::INTERACTIVE_WORKING_SET)]
    working_set: std::num::NonZeroUsize,
    /// Офлайн: не искать на этом компьютере файлы модулей дампов, чьих страниц
    /// в дампе нет. По умолчанию ищутся — по пути, записанному в дампе (только
    /// с буквой диска), и в локальных папках `_NT_SYMBOL_PATH`; принимается
    /// только тот самый модуль (проверяет rdex). У моста к GUI — настройка GUI.
    /// Тот же флаг выключает поиск PDB вне папки образа (путь компоновщика,
    /// локальные хранилища символов).
    #[arg(long)]
    no_module_files: bool,
}

/// Стек каждого потока рантайма — рабочих и блокирующих (`spawn_blocking`).
///
/// Запросы декомпилятора рекурсивны (salsa-запрос зовёт запрос вызываемых,
/// печать и построение дерева спускаются по вложенности); в debug-сборке
/// самая глубокая цепочка корпуса съедает ~1,3 МБ, а стек потока по
/// умолчанию — 2 МиБ у tokio и 1 МиБ у главного потока Windows. MEM-1a:
/// сигнатура без прогрева рекурсирует по графу вызовов до `DEPTH_BAND +
/// SCC_MAX` уровней — стек потоков анализа `vect_db::ANALYSIS_STACK`
/// (256 МиБ); резервируется он виртуально: физически занятые страницы
/// растут только с глубиной.
const THREAD_STACK: usize = vect_db::ANALYSIS_STACK;

fn main() -> anyhow::Result<()> {
    vect_perf::own_libraries_only();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(THREAD_STACK)
        .build()
        .context("building the tokio runtime")?;
    // Корневое будущее — тоже на рабочем потоке (с его стеком), а не на
    // главном потоке процесса, которому `block_on` отдал бы его.
    runtime.block_on(async { tokio::spawn(serve()).await.context("server task")? })
}

async fn serve() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    install_panic_hook();
    // LOG-1: версия, коммит и профиль в машинной строке отчётов.
    vect_perf::set_build_from_env!();
    let cli = Cli::parse();
    // MEM-1b: сторож памяти и Job Object; прошлый запуск, кончившийся
    // посреди вызова, — в журнал.
    let (governor, lines) = if cli.allow_emulate_file.is_some() {
        // The dedicated connection must not read or write ordinary app crumbs.
        let (governor, _job) = vect_perf::governor::install(emulation_ceiling(&cli), None);
        (governor, Vec::new())
    } else {
        vect_perf::governor::install_for_host(cli.memory_ceiling)
    };
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            tracing::info!("{line}");
        } else {
            tracing::warn!("{line}");
        }
    }
    let served = serve_with(cli).await;
    governor.exit_clean();
    served
}

async fn serve_with(cli: Cli) -> anyhow::Result<()> {
    match (cli.allow_emulate_file.as_ref(), cli.allow_emulate_va) {
        (Some(file), Some(entry)) if cli.stdio && cli.headless => {
            // No discovery, bridge, ordinary router or module provider in this branch.
            return vect_mcp::serve_approved_stdio(file.clone(), entry).await;
        }
        (None, None) => {}
        _ => bail!("operator approval requires --stdio --headless and both approval flags"),
    }
    if let Some(done) = keys_and_check(&cli).await {
        return done;
    }
    if cli.no_module_files {
        vect_image::set_module_files(false);
    }
    // SYM-1: PDB модулей Windows с сервера символов — кроме офлайна.
    vect_db::set_symbol_download(!cli.no_module_files);
    // Один токен на остановку: транспорт SDK (дочерний, в `router`),
    // переписи обычных инструментов (смотрят между функциями) и задачи
    // (`shutdown_tasks` роняет их будущие) — всё гаснет от Ctrl-C.
    let stop = CancellationToken::new();
    let discovery = vect_mcp::discovery::default_path();
    if cli.stdio {
        // MCP-1: мост — перед каждым вызовом смотрит файл обнаружения:
        // живой GUI с хостом — к нему (агент видит вкладки), иначе —
        // отдельный сервер в этом процессе; GUI закрыли или запустили —
        // следующий вызов уже у другого хоста.
        if !cli.headless
            && let Some(path) = &discovery
        {
            let host = HostInfo {
                transport: "stdio",
                door: "stdio",
                discovery: discovery.clone(),
                ..HostInfo::default()
            };
            let (stop, working_set, name) = (stop.clone(), cli.working_set, cli.name.clone());
            let local: vect_mcp::bridge::LocalServer =
                Arc::new(move || server(working_set, name.as_deref(), &stop, host.clone()));
            let cfg = BridgeConfig { discovery: path.clone(), name: cli.name.clone(), local };
            return vect_mcp::bridge::proxy(cfg).await;
        }
        tracing::info!(
            "serving over stdio (standalone: no VectRE GUI with its MCP host is running)"
        );
        let host = HostInfo { transport: "stdio", door: "stdio", discovery, ..HostInfo::default() };
        let server = server(cli.working_set, cli.name.as_deref(), &stop, host);
        server.serve(stdio()).await.context("initializing over stdio")?.waiting().await?;
        return Ok(());
    }
    if !cli.listen.ip().is_loopback() {
        bail!("{} is not a loopback address: only loopback (127.0.0.1) is served", cli.listen);
    }
    // MCP-1: ключи агентов из `credentials.json` — те же между запусками;
    // `--token` добавляет общий токен, `--no-token` открывает дверь явно.
    // Битый файл — отказ стартовать с его именем, а не «ключей нет» и новый
    // `default` поверх ключей пользователя.
    let keys = if cli.no_token {
        None
    } else {
        vect_mcp::credentials::default_path()
            .map(|p| vect_mcp::credentials::Credentials::try_load(&p))
            .transpose()?
    };
    let keys = keys.map(Arc::new);
    let mut first_secret = None;
    if let Some(k) = &keys
        && k.is_empty()
        && cli.token.is_none()
    {
        first_secret =
            Some(k.add(vect_mcp::caller::DEFAULT_KEY).context("creating the default key")?);
    }
    let door =
        match (cli.no_token, cli.token.is_some(), keys.as_ref().is_some_and(|k| !k.is_empty())) {
            (true, ..) => "no-token",
            (false, true, true) => "token+keys",
            (false, true, false) => "token",
            (false, false, _) => "keys",
        };
    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("binding {}", cli.listen))?;
    let addr = listener.local_addr()?;
    let sessions = Arc::new(vect_mcp::sessions::SessionBook::default());
    let host = HostInfo {
        listen: Some(addr),
        door,
        discovery,
        sessions: Some(Arc::clone(&sessions)),
        ..HostInfo::default()
    };
    let server = server(cli.working_set, cli.name.as_deref(), &stop, host);
    let cfg = HttpConfig {
        token: if cli.no_token { None } else { cli.token.clone() },
        port: addr.port(),
        keys: keys.clone(),
        sessions: Some(sessions),
        ..Default::default()
    };
    let app = router(server.clone(), cfg);

    eprintln!("vectre-mcp: listening on http://{addr}/mcp");
    if cli.no_token {
        eprintln!("vectre-mcp: no token (--no-token)");
    }
    if cli.token.is_some() {
        eprintln!("vectre-mcp: shared token from --token");
    }
    if let Some(k) = &keys {
        let names: Vec<String> = k.list().into_iter().map(|k| k.name).collect();
        eprintln!("vectre-mcp: agent keys from {}: {}", k.path().display(), names.join(", "));
    }
    if let Some(secret) = first_secret {
        eprintln!(
            "vectre-mcp: token {secret}\nvectre-mcp: (the key `default`, shown once; it stays the \
             same after a restart — `--add-key <name>` makes a key per agent)"
        );
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down");
            stop.cancel();
            server.shutdown_tasks();
        })
        .await
        .context("serving")?;
    Ok(())
}

/// Сервер этого процесса.
fn server(
    working_set: std::num::NonZeroUsize,
    name: Option<&str>,
    stop: &CancellationToken,
    host: HostInfo,
) -> VectServer {
    // SCR-2: знания образцов без проекта — в их хранилищах, каталог тот же,
    // что у GUI (`locations.txt`).
    let ws = Workspace::with_working_set(working_set);
    ws.set_sample_store(vect_perf::locations::samples_dir().map(|l| l.path));
    // CAS-1: кэш производного анализа — тот же корень, что у GUI;
    // `VECTRE_CACHE=off` — без кэша.
    let cache_off =
        std::env::var("VECTRE_CACHE").is_ok_and(|v| v.eq_ignore_ascii_case("off") || v == "0");
    if !cache_off {
        ws.set_analysis_cache(vect_perf::locations::cache_dir().map(|l| l.path));
    }
    // LOG-2: строка журнала на вызов (цель `vect_mcp::journal`, stderr).
    VectServer::new(Arc::new(ws))
        .with_shutdown_token(stop.child_token())
        .with_journal(Arc::new(vect_mcp::journal::TracingSink))
        .with_default_name(name)
        .with_host_info(host)
}

/// `--check` и ключи агентов: сделать и выйти (`Some`); иначе `None`.
async fn keys_and_check(cli: &Cli) -> Option<anyhow::Result<()>> {
    if cli.check {
        let path = vect_mcp::discovery::default_path();
        let checked = vect_mcp::check::run(path.as_deref()).await;
        print!("{}", checked.text);
        if !checked.ok {
            std::process::exit(1);
        }
        return Some(Ok(()));
    }
    let wants_keys = cli.add_key.is_some() || cli.remove_key.is_some() || cli.list_keys;
    if !wants_keys {
        return None;
    }
    let Some(path) = vect_mcp::credentials::default_path() else {
        return Some(Err(anyhow::anyhow!(
            "no app dir (VECTRE_APP_DIR, writable exe dir, %LOCALAPPDATA%) to keep credentials.json in"
        )));
    };
    let keys = match vect_mcp::credentials::Credentials::try_load(&path) {
        Ok(k) => k,
        Err(e) => return Some(Err(e.into())),
    };
    let done = (|| -> anyhow::Result<()> {
        if let Some(name) = &cli.add_key {
            let secret = keys.add(name)?;
            println!("key {name}: {secret}");
            println!("(shown once; saved as a hash in {})", keys.path().display());
            println!(
                "claude mcp add --transport http --scope user vectre http://127.0.0.1:7391/mcp \
                 --header \"Authorization: Bearer {secret}\""
            );
        } else if let Some(name) = &cli.remove_key {
            if keys.remove(name)? {
                println!("key {name} removed");
            } else {
                anyhow::bail!("no key named {name}");
            }
        } else {
            for k in keys.list() {
                println!(
                    "{}  created {}  last used {}",
                    k.name,
                    k.created,
                    k.last_used.unwrap_or(0)
                );
            }
        }
        Ok(())
    })();
    Some(done)
}

fn parse_approved_va(text: &str) -> Result<u64, &'static str> {
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected an absolute hexadecimal VA");
    }
    u64::from_str_radix(digits, 16).map_err(|_| "expected an absolute hexadecimal VA")
}

/// `--token`: правило [`vect_mcp::http::check_token`].
fn parse_token(s: &str) -> Result<String, String> {
    vect_mcp::http::check_token(s).map(|()| s.to_owned())
}

/// ENG-11: паника — одной записью в stderr (stdout в режиме `--stdio` —
/// протокол): поток, место, сообщение и бэктрейс (без `RUST_BACKTRACE`).
/// Через `tracing`, если уровень `error` у цели `panic` включён, иначе прямо
/// в stderr — `RUST_LOG=off` не должен прятать крах. Паника инструмента,
/// пойманная сервером, тоже оставляет запись с местом. Отмены salsa
/// (`resume_unwind`) хук не видят. Копия того же хука — в `vectre`
/// (`crates/vect-cli/src/main.rs`).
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

/// The dedicated emulation connection's ceiling: `--memory-ceiling` in GiB,
/// as on the ordinary host path (F4: it was read as bytes).
fn emulation_ceiling(cli: &Cli) -> vect_perf::governor::Ceiling {
    vect_perf::governor::ceiling_for_gib(cli.memory_ceiling)
}

#[cfg(test)]
mod approval_flag_tests {
    use super::*;

    #[test]
    fn the_emulation_ceiling_flag_is_gib() {
        use vect_perf::governor::{GIB, ceiling_for};
        let cli = Cli::try_parse_from([
            "vectre-mcp",
            "--stdio",
            "--headless",
            "--allow-emulate-file",
            "D:/authored.exe",
            "--allow-emulate-va",
            "0x401000",
            "--memory-ceiling",
            "3",
        ])
        .unwrap();
        assert_eq!(emulation_ceiling(&cli), ceiling_for(Some(3 * GIB)));
        assert_ne!(emulation_ceiling(&cli), ceiling_for(Some(3)));
    }

    #[test]
    fn approval_flags_require_dedicated_stdio_and_both_operator_values() {
        for bad in [
            &[
                "vectre-mcp",
                "--stdio",
                "--allow-emulate-file",
                "D:/authored.exe",
                "--allow-emulate-va",
                "401000",
            ][..],
            &["vectre-mcp", "--stdio", "--headless", "--allow-emulate-file", "D:/authored.exe"],
            &["vectre-mcp", "--allow-emulate-va", "401000"],
            &[
                "vectre-mcp",
                "--allow-emulate-file",
                "D:/authored.exe",
                "--allow-emulate-va",
                "401000",
            ],
        ] {
            assert!(Cli::try_parse_from(bad.iter().copied()).is_err(), "{bad:?}");
        }
        let cli = Cli::try_parse_from([
            "vectre-mcp",
            "--stdio",
            "--headless",
            "--allow-emulate-file",
            "D:/authored.exe",
            "--allow-emulate-va",
            "0x401000",
        ])
        .unwrap();
        assert_eq!(cli.allow_emulate_va, Some(0x401000));
    }
}
