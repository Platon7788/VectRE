//! `vectre-mcp` — MCP-сервер VectRE по Streamable HTTP на loopback или по
//! stdio.
//!
//! `--listen 127.0.0.1:7391` (по умолчанию); не-loopback адрес отвергается
//! при старте. Токен: `--token <str>` или сгенерированный (печатается в
//! stderr); `--no-token` отключает проверку явно. `--stdio` — тот же
//! сервер через stdin/stdout для клиента, который сам запускает процесс;
//! токена там нет (дверь — сам клиент, запустивший процесс). Журнал —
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
use vect_mcp::{HttpConfig, VectServer, Workspace, router};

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
    /// Транспорт stdio вместо HTTP: клиент запускает процесс сам.
    #[arg(long, conflicts_with_all = ["listen", "token"])]
    stdio: bool,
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
    let (governor, lines) = vect_perf::governor::install_for_host(cli.memory_ceiling);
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
    // Один токен на остановку: транспорт SDK (дочерний, в `router`),
    // переписи обычных инструментов (смотрят между функциями) и задачи
    // (`shutdown_tasks` роняет их будущие) — всё гаснет от Ctrl-C.
    let stop = CancellationToken::new();
    // LOG-2: строка журнала на вызов (цель `vect_mcp::journal`, stderr).
    let server = VectServer::new(Arc::new(Workspace::with_working_set(cli.working_set)))
        .with_shutdown_token(stop.child_token())
        .with_journal(Arc::new(vect_mcp::journal::TracingSink));
    if cli.stdio {
        tracing::info!("serving over stdio");
        server.serve(stdio()).await.context("initializing over stdio")?.waiting().await?;
        return Ok(());
    }
    if !cli.listen.ip().is_loopback() {
        bail!("{} is not a loopback address: only loopback (127.0.0.1) is served", cli.listen);
    }
    let token = match (cli.no_token, cli.token) {
        (true, _) => None,
        (false, Some(t)) => Some(t),
        (false, None) => Some(vect_mcp::http::fresh_token()),
    };

    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("binding {}", cli.listen))?;
    let addr = listener.local_addr()?;
    let app = router(server.clone(), HttpConfig { token: token.clone(), port: addr.port() });

    eprintln!("vectre-mcp: listening on http://{addr}/mcp");
    match &token {
        Some(t) => eprintln!("vectre-mcp: token {t}"),
        None => eprintln!("vectre-mcp: no token (--no-token)"),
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
