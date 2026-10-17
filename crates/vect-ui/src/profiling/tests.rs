use super::*;
use egui_prof::{ProfEvents, ProfStrings, SourceJump, SourceKind};

fn vars(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
}

#[test]
fn options_parse_the_environment() {
    assert_eq!(Options::parse(vars(&[])), Options::default());
    let all = Options::parse(vars(&[
        (ENV_PROF, "1"),
        (ENV_ALLOC, "on"),
        (ENV_ALLOC_SAMPLE, "4096"),
        (ENV_SHM, "true"),
    ]));
    assert!(all.record_at_start && all.shm);
    assert_eq!(all.alloc, Some(AllocOptions { depth: DEFAULT_STACK_DEPTH, sample_bytes: 4096 }));
    let depth =
        |v: &'static str| Options::parse(move |k| (k == ENV_ALLOC).then(|| v.to_owned())).alloc;
    assert_eq!(depth("nostack").map(|a| a.depth), Some(0));
    assert_eq!(depth("24").map(|a| a.depth), Some(24));
    assert_eq!(depth("99").map(|a| a.depth), Some(62));
    assert_eq!(depth("0"), None);
    assert_eq!(depth("off"), None);
    assert!(!Options::parse(vars(&[(ENV_PROF, "0")])).record_at_start);
}

/// Не установленный профайлер: макросы в него не пишут, тесты не делят
/// глобальный флаг записи.
fn local() -> Profiling {
    Profiling::with_profiler(Profiler::new(), Options::default())
}

#[test]
fn f11_opens_and_records_closing_stops_recording_but_keeps_history() {
    let mut p = local();
    assert!(!p.is_open() && !p.is_recording());
    assert!(p.panel.is_none(), "no collector threads until the window is opened");
    p.toggle();
    assert!(p.is_open() && p.is_recording());
    {
        let slot = prof_core::LocationSlot::new();
        let _z = p
            .profiler
            .as_ref()
            .expect("profiler")
            .zone(&slot, prof_core::Location::new("job", file!(), line!(), "t"));
    }
    let live = p.panel.as_ref().and_then(ProfPanel::live).expect("live history");
    live.flush();
    assert_eq!(live.read().zone_count(), 1);
    p.toggle();
    assert!(!p.is_open() && !p.is_recording());
    let live = p.panel.as_ref().and_then(ProfPanel::live).expect("history kept");
    assert_eq!(live.read().zone_count(), 1);
    // PR-4: закрытое окно отцепляет историю от профайлера (с
    // `VECTRE_PROF_SHM` запись шла бы и в скрытую историю).
    assert!(!live.is_attached(), "a hidden history is not a sink");
    p.toggle();
    assert!(p.panel.as_ref().is_some_and(ProfPanel::is_visible), "reopened — attached again");
}

/// PR-5: строки панели — на языке программы, смена без перезапуска.
#[test]
fn panel_strings_follow_the_locale() {
    let mut p = local();
    p.toggle();
    p.set_strings(Locale::En);
    assert_eq!(p.panel.as_ref().expect("panel").theme.strings, ProfStrings::en());
    p.set_strings(Locale::Ru);
    assert_eq!(p.panel.as_ref().expect("panel").theme.strings, ProfStrings::ru());
}

/// PROF-1: источник исследования C — живой процесс с подписью программы;
/// хост окна дописывает GPU, не меняя сессию (выбор и результаты живут).
#[test]
fn the_source_is_the_live_process_with_the_host_label() {
    let mut p = local();
    p.toggle();
    let source = p.panel.as_ref().expect("panel").workspace.source().clone();
    assert_eq!(source.kind, SourceKind::Live);
    assert!(source.capabilities.receiving && source.capabilities.clear);
    assert!(source.label.starts_with("VectRE "), "{}", source.label);
    p.set_host("dx12", "  NVIDIA GeForce RTX  ");
    let after = p.panel.as_ref().expect("panel").workspace.source().clone();
    assert_eq!(after.id, source.id, "same session — results and selection survive");
    assert!(after.label.ends_with("· dx12 · NVIDIA GeForce RTX"), "{}", after.label);
    // Хост до первого F11 — подпись ждёт панель.
    let mut q = local();
    q.set_host("vk", "GPU");
    q.toggle();
    assert!(q.panel.as_ref().expect("panel").workspace.source().label.ends_with("· vk · GPU"));
}

/// PROF-1: «открыть в IDE» и «к исходнику» — место в буфер обмена и итог в
/// карточке источника панели (ADOPT-1: там же, где итоги её сохранения);
/// IDE-переход (столбец) главнее.
#[test]
fn source_jumps_go_to_the_clipboard_and_the_source_card() {
    let ctx = egui::Context::default();
    let mut p = local();
    p.toggle();
    let jump = |file: &str, line, column| {
        let mut ev = ProfEvents::default();
        ev.source_jump = Some(SourceJump { file: file.into(), line, column });
        ev
    };
    let notice = |p: &Profiling| p.panel.as_ref().and_then(|x| x.workspace.notice()).cloned();
    p.handle(&ctx, jump("D:/src/a.rs", 12, Some(3)), Locale::En);
    let n = notice(&p).expect("notice");
    assert!(!n.error && n.text.ends_with("D:/src/a.rs:12:3"), "{n:?}");
    p.handle(&ctx, jump("b.rs", 7, None), Locale::En);
    assert!(notice(&p).is_some_and(|n| n.text.ends_with("b.rs:7")));
}

/// ADOPT-1: источник — живой процесс этой программы (`in_process` от
/// `with_live` не теряется подписью) и умеет учёт памяти; кнопка панели
/// «Включить учёт памяти» включает `prof-alloc`.
#[test]
fn the_panel_asks_and_the_program_turns_memory_accounting_on() {
    let ctx = egui::Context::default();
    let mut p = local();
    p.toggle();
    let caps = p.panel.as_ref().expect("panel").workspace.source().capabilities;
    assert!(caps.in_process && caps.memory_accounting, "{caps:?}");
    let was = prof_core::mem::is_enabled();
    prof_alloc::set_enabled(false);
    let mut ev = ProfEvents::default();
    ev.memory_accounting_requested = true;
    p.handle(&ctx, ev, Locale::En);
    let on = prof_core::mem::is_enabled();
    prof_alloc::set_enabled(was);
    assert!(on, "the request turned the accounting on");
}

/// PROF-1: события журнала целей программы — сообщения таймлайна; чужие
/// цели (wgpu, egui) и записи без открытого окна — нет.
#[test]
fn program_log_events_become_timeline_messages() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let mut p = local();
    let messages = |p: &Profiling| {
        let live = p.panel.as_ref().and_then(ProfPanel::live).expect("live history");
        live.flush();
        let capture = live.read();
        capture.lanes().map(|l| l.messages().len()).sum::<usize>()
    };
    let layer = p.tracing_layer().expect("a profiler");
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(target: "vect_ui::test", "before the window opens");
        p.toggle();
        tracing::warn!(target: "vect_ui::test", "pool slot waits");
        tracing::info!(target: "vect_mcp::journal", wall_ms = 3.5, "list_functions");
        tracing::warn!(target: "wgpu_core", "not ours");
        let span = tracing::info_span!(target: "vect_db", "spans are not zones");
        let _e = span.enter();
    });
    assert_eq!(messages(&p), 2, "two program events while recording");
    let live = p.panel.as_ref().and_then(ProfPanel::live).expect("live history");
    assert_eq!(live.read().zone_count(), 0, "spans are not taken");
}

/// EXT-1: без переменных запуск ставит профайлер процесса выключенным —
/// окно закрыто, запись не идёт, истории (и её потоков) до первого F11
/// нет; `prof_core::installed()` — он.
#[test]
fn start_up_installs_the_profiler_off_and_no_history() {
    let p = Profiling::install(Options::default());
    let profiler = p.profiler.as_ref().expect("installed at start-up");
    assert!(prof_core::installed().is_some_and(|g| g.id() == profiler.id()));
    assert!(p.panel.is_none() && !p.is_open() && !p.is_recording());
    assert!(!prof_core::is_armed(), "zones cost one flag load");
}

#[test]
fn record_at_start_opens_the_window() {
    let p = Profiling::with_profiler(
        Profiler::new(),
        Options { record_at_start: true, ..Options::default() },
    );
    assert!(p.is_open() && p.is_recording());
}

fn frame(ctx: &egui::Context, p: &mut Profiling, time: f64) -> (Vec<String>, std::time::Duration) {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1600.0, 1000.0))),
        time: Some(time),
        ..Default::default()
    };
    let mut out = ctx.run_ui(input, |ui| p.show(ui.ctx(), Locale::En));
    let texts = out
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
            _ => None,
        })
        .collect();
    let delay = out
        .viewport_output
        .get(&egui::ViewportId::ROOT)
        .map_or(std::time::Duration::MAX, |v| v.repaint_delay);
    std::mem::take(&mut out.shapes);
    out.drop_without_applying_deltas();
    (texts, delay)
}

/// Окно рисует заголовок, строку программы и исследование C (организация
/// демо egui-prof: источник, вопросы); без новых данных кадров не
/// заказывает — ни открытое, ни закрытое (событийная перерисовка).
#[test]
fn the_window_paints_the_guided_workspace_and_idles_without_frames() {
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_material_icons::initialize(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    let mut p = local();
    // Первые кадры свежего контекста (шрифты, раскладка) egui
    // перерисовывает сам — смотрим установившийся.
    for i in 0..3 {
        let _ = frame(&ctx, &mut p, f64::from(i) * 0.01);
    }
    let (texts, delay) = frame(&ctx, &mut p, 0.05);
    assert!(texts.is_empty(), "closed window paints nothing: {texts:?}");
    assert_eq!(delay, std::time::Duration::MAX);

    p.toggle();
    let mut last = (Vec::new(), std::time::Duration::ZERO);
    for i in 1..=8 {
        last = frame(&ctx, &mut p, f64::from(i));
    }
    let (texts, delay) = last;
    let en = ProfStrings::en();
    assert!(texts.iter().any(|t| t == "Profiler"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "Memory accounting"), "{texts:?}");
    assert!(texts.iter().any(|t| t == en.workspace_title.as_ref()), "{texts:?}");
    assert!(texts.iter().any(|t| t == en.workspace_question.as_ref()), "{texts:?}");
    assert!(texts.iter().any(|t| t.contains("VectRE ")), "source label: {texts:?}");
    assert_eq!(delay, std::time::Duration::MAX, "an idle profiler window must not keep painting");
}

/// Цена кадра UI (CPU, без GPU): пустой главный экран, профайлер
/// установлен и не пишет — против окна профайлера открытого и пишущего
/// (зоны кадра `ui` и панель). Ставит глобальный профайлер — только
/// отдельным прогоном:
/// `cargo test -p vect-ui --release --lib idle_frame_cost -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, installs the process profiler"]
#[allow(clippy::print_stderr)]
fn idle_frame_cost_report() {
    use std::time::{Duration, Instant};
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_material_icons::initialize(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    let mut app = crate::app::App::new(|| {});
    let mut p = Profiling::install(Options::default());
    let t0 = Instant::now();
    let frame = |app: &mut crate::app::App, p: &mut Profiling| {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_max(
                egui::Pos2::ZERO,
                egui::pos2(1600.0, 1000.0),
            )),
            time: Some(t0.elapsed().as_secs_f64()),
            ..Default::default()
        };
        let start = Instant::now();
        Profiling::frame_mark();
        let mut out = ctx.run_ui(input, |ui| {
            {
                let _ui = prof_core::profile_scope!("ui", category = "ui");
                app.ui(ui, &mut egui_host::Frame::detached(true, false));
            }
            p.show(ui.ctx(), Locale::En);
        });
        let spent = start.elapsed();
        std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        spent
    };
    app.end_splash_hold();
    let _ = frame(&mut app, &mut p);
    assert!(app.take_entered_main(), "the splash ended after its hold");
    let measure = |label: &str, app: &mut crate::app::App, p: &mut Profiling| {
        for _ in 0..30 {
            let _ = frame(app, p);
        }
        let mut v: Vec<Duration> = (0..300).map(|_| frame(app, p)).collect();
        v.sort();
        let mean = v.iter().sum::<Duration>() / 300;
        eprintln!("{label}: median {:?}, mean {mean:?}, p95 {:?}", v[150], v[285]);
    };
    measure("profiler off, window closed", &mut app, &mut p);
    p.toggle();
    measure("recording, window open     ", &mut app, &mut p);
    p.toggle();
    measure("off again, window closed   ", &mut app, &mut p);
    eprintln!("{}", p.record_counts());
}
