//! Окно программы на `egui-host` (HOST-1): цикл winit, wgpu (DX12 → WARP),
//! темп кадров, трей, окно без системных декораций с тенью DWM и
//! пробуждения из потоков — общий хост egui-custom-mods. Здесь только то,
//! что принадлежит VectRE: журнал и профайлер процесса до окна, замок
//! единственного экземпляра, конфигурация окна и [`host::VectreApp`] —
//! мост `App` ↔ `egui_host::HostApp`.
//!
//! До HOST-1 здесь был свой цикл по образцу E-NxT (`gpu.rs`, `tray.rs`,
//! `event_loop/host.rs`): поверхность, повторы после её отказа, расписание
//! кадров с полом 60 к/с, тики логики свёрнутого окна. Всё это теперь
//! делает хост (критерии K1–K14 его README); пол кадров — по монитору.

mod host;
pub(crate) mod util;

use std::time::Duration;

use anyhow::{Result, anyhow};
use egui_host::{
    ChromeConfig, Host, HostConfig, HostError, Icon, PacingConfig, TrayConfig, TrayMode,
};

use crate::logs::{self, LogRing, RING_CAPACITY, RingBufferLayer};
use crate::profiling::{Options as ProfOptions, Profiling};
use crate::single_instance::{Forwarded, Listener};

/// Same `.ico` the Windows resource compiler embeds in the exe.
const VECTRE_ICO: &[u8] = include_bytes!("../../../app/VectRE.ico");

const MAIN_DEFAULT_WIDTH: f32 = 1200.0;
const MAIN_DEFAULT_HEIGHT: f32 = 800.0;
const MAIN_MIN_WIDTH: f32 = 850.0;
const MAIN_MIN_HEIGHT: f32 = 700.0;
const SCREEN_MARGIN: f32 = 60.0;
const SPLASH_WIDTH: f32 = 480.0;
const SPLASH_HEIGHT: f32 = 360.0;
/// Кадры окна без фокуса — не чаще 10 в секунду: анализ идёт, а смотрят
/// в другое окно.
const BACKGROUND_INTERVAL: Duration = Duration::from_millis(100);
/// UI-C-6: пауза между тиками логики свёрнутого окна, пока App занят
/// (ответы пула, автоанализ) — не busy-loop.
const HIDDEN_TICK: Duration = Duration::from_millis(250);
/// Пульс анализа на видимом окне: 10 Гц, не кадр монитора (тяжёлый UI
/// с полоской автоанализа на 60 Гц стоил несколько % CPU).
const ANALYSIS_PULSE: Duration = Duration::from_millis(100);

/// Сообщения окну от других потоков (`egui_host::Sender`).
#[derive(Debug)]
pub(crate) enum HostMsg {
    /// MG-7: пути второго запуска `vect-ui.exe`.
    Forward(Forwarded),
}

pub fn run(paths: Vec<std::path::PathBuf>, instance: Option<Listener>) -> Result<()> {
    crate::panic_hook::install();
    // До журнала, окна и воркера: `VECTRE_PROF=1` пишет и их запуск, а
    // события журнала становятся сообщениями таймлайна (слой профайлера).
    let mut profiling = Profiling::install(ProfOptions::from_env());
    init_tracing(&profiling);
    // Транспорт во внешний `prof-viewer` — после журнала: его итог виден.
    profiling.start_transport();
    // LOG-1: версия и коммит в машинной строке; отчёты — в консоль и
    // `logs/perf.log`.
    vect_perf::set_build_from_env!();
    crate::perf_log::install();
    let result = run_inner(paths, instance, profiling);
    if let Err(e) = &result {
        report_fatal(e);
    }
    result
}

fn run_inner(
    paths: Vec<std::path::PathBuf>,
    mut instance: Option<Listener>,
    profiling: Profiling,
) -> Result<()> {
    // GPU прогревается с этой строки, пока строится остальное.
    let host = Host::<HostMsg>::new().map_err(|e| anyhow!("{e}"))?;
    // MG-7: пересылки второго запуска — сообщением окну; закрытый хост
    // роняет сообщение, и второй слышит «закрываюсь».
    if let Some(listener) = instance.as_mut() {
        let tx = host.sender();
        listener.serve(move |fwd| tx.send(HostMsg::Forward(fwd)).is_ok());
    }
    let config = config()?;
    match host.run(config, |cc| host::VectreApp::new(cc, paths, profiling, instance)) {
        Ok(_) => Ok(()),
        // Паника уже в `panic-*.log` (хук процесса), `on_exit` отработал.
        Err(HostError::Panicked { message, .. }) => Err(anyhow!("VectRE panicked: {message}")),
        Err(e) => Err(anyhow!("{e}")),
    }
}

/// Окно: сплэш по центру, тень и тёмные системные элементы DWM, трей с
/// подтверждением выхода, фон — подложка темы (нет вспышки белым до
/// первого кадра).
fn config() -> Result<HostConfig> {
    let icon = Icon::from_ico(VECTRE_ICO).map_err(|e| anyhow!("window icon: {e}"))?;
    // Подписи меню — на языке программы с первого кадра (`label_tray`).
    let tray = TrayConfig::new(TrayMode::Always, "VectRE");
    Ok(HostConfig::new("VectRE")
        .icon(icon)
        .size(egui::vec2(SPLASH_WIDTH, SPLASH_HEIGHT))
        .resizable(true)
        .clear_color(crate::theme::ground())
        .chrome(ChromeConfig { shadow: true, dark_mode: true, round_corners: true })
        .tray(tray.quit_confirms(true))
        .pacing(PacingConfig { background_interval: BACKGROUND_INTERVAL })
        // Noto, Arabic, Material icons and the system fonts on demand —
        // before the first frame (`vect_theme::window_font_set`).
        .fonts(vect_theme::window_font_set()))
}

/// Release Windows has no console (`windows_subsystem = "windows"`).
/// Surface a blocking MessageBox so a failed boot is not silent.
/// Debug keeps the host console; skip the box and let `eprintln!` / tracing
/// do the talking.
fn report_fatal(err: &anyhow::Error) {
    tracing::error!("{err:#}");
    #[cfg(all(windows, not(debug_assertions)))]
    crate::chrome::win32::fatal_message_box(&format!("{err:#}"));
}

fn init_tracing(profiling: &Profiling) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer, fmt};

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(
            "info,\
             wgpu=warn,wgpu_core=warn,wgpu_hal=warn,wgpu_types=warn,\
             naga=warn,egui_wgpu=warn,egui=warn,egui_winit=warn,egui_host=info,\
             winit=warn,epaint=error,log=off",
        )
    });
    let fmt_layer = fmt::layer().with_filter(filter);

    let ring_filter = EnvFilter::new(logs::RING_ENV_FILTER);
    let ring = LogRing::new(RING_CAPACITY);
    logs::install_global_ring(ring.clone());
    let ring_layer = RingBufferLayer::new(ring).with_filter(ring_filter);
    // PROF-1: события журнала программы (те же цели, что у консоли) —
    // сообщения таймлайна egui-prof; без записи слой отвечает одной
    // загрузкой флага.
    let prof_layer = profiling.tracing_layer();

    if let Err(e) =
        tracing_subscriber::registry().with(fmt_layer).with(ring_layer).with(prof_layer).try_init()
    {
        // ENG-14: a second subscriber (tests, embedding) is not fatal, but say so.
        eprintln!("vect-ui: tracing subscriber not installed: {e}");
    }
}

#[cfg(test)]
mod tests;
