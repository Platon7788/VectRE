//! CLI process diagnostics and standalone emulation lifecycle.

use crate::{emulate_cmd, memory};
use anyhow::{Context, Result};

/// ENG-12: журнал — `tracing` в stderr, фильтр из `RUST_LOG` (по умолчанию
/// `warn`: stdout — вывод команды, stderr без `RUST_LOG` остаётся тихим).
pub(super) fn init_tracing() {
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
pub(super) fn install_panic_hook() {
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

pub(super) fn run_emulation(
    options: emulate_cmd::Options,
    memory_ceiling: Option<u64>,
) -> Result<()> {
    use std::io::Write as _;

    let governor = memory::install_ephemeral(memory_ceiling);
    let outcome = std::thread::Builder::new()
        .name("vectre-emulate".into())
        .stack_size(vect_db::ANALYSIS_STACK)
        .spawn(move || memory::run_governed_named("vectre emulate", || emulate_cmd::run(options)))
        .context("spawning the emulation thread")
        .map(|worker| worker.join());
    governor.exit_clean();
    let output = outcome?.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    // Print only after the governor accepted the result. Its errors don't
    // echo argv: explicit text arguments are data, not a diagnostic label.
    std::io::stdout().lock().write_all(&output)?;
    Ok(())
}
