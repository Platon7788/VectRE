//! Базовое: создание `App`, язык, drop, выход, консоль, ошибки открытия.

use super::*;

#[test]
fn new_does_not_open_on_the_ui_thread() {
    let mut app = App::new(|| {});
    app.queue_open(PathBuf::from("no-such-vect-ui-app-open.exe"));
    assert!(app.error.is_none());
    assert!(app.view.images().is_empty());
}

#[test]
fn default_nav_is_workspace_icon_rail() {
    let app = App::new(|| {});
    assert_eq!(app.nav.selected, NavItem::Workspace);
    assert_eq!(app.nav.mode(), egui_nav::NavMode::Mini, "the icon rail");
    assert!(!app.console_open);
    assert!(!app.confirm.open);
    assert!(!app.c_open);
    assert!(crate::nav::NavVisibility::all().contains(&app.settings.application.nav_visibility));
    assert!(Locale::all().contains(&app.locale()));
    assert!(!app.settings_open);
}

#[test]
fn switching_language_updates_lookups_without_restart() {
    let mut app = App::new(|| {});
    app.settings.application.language = Locale::En;
    assert_eq!(app.locale().t(Key::SymbolsHeader), "Functions");
    assert_eq!(app.locale().t(Key::LibraryProject), "PROJECT");
    app.settings.application.language = Locale::Ru;
    assert_eq!(app.locale().t(Key::SymbolsHeader), "Функции");
    assert_eq!(app.locale().t(Key::LibraryProject), "ПРОЕКТ");
}

#[test]
fn classify_drop_vectre_always_opens() {
    assert_eq!(classify_drop(Path::new("foo.vectre"), true), DropAction::Open);
    assert_eq!(classify_drop(Path::new("foo.vectre"), false), DropAction::Open);
}

#[test]
fn loading_line_keeps_only_the_file_name_of_a_path() {
    // Владелец: состояние загрузки печатало полный путь в две строки.
    assert_eq!(loading_line(r"D:\GitHub\corpus\build\lua-x64-O2.exe"), "lua-x64-O2.exe");
    assert_eq!(loading_line("/home/u/bin/lua.exe"), "lua.exe");
    assert_eq!(loading_line("corpus/build/lua.exe"), "lua.exe");
    assert_eq!(loading_line("12 functions"), "12 functions");
    assert_eq!(loading_line("autoanalyze 0 / 3"), "autoanalyze 0 / 3");
    assert_eq!(loading_line(""), "");
}

#[test]
fn classify_drop_image_adds_only_with_project() {
    assert_eq!(classify_drop(Path::new("a.exe"), true), DropAction::AddToProject);
    assert_eq!(classify_drop(Path::new("a.exe"), false), DropAction::Open);
}

#[test]
fn request_exit_on_splash_is_immediate() {
    let mut app = App::new(|| {});
    assert_eq!(app.request_exit(), ExitDecision::Immediate);
    assert!(!app.confirm.open);
}

#[test]
fn request_exit_on_main_opens_confirm() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    assert_eq!(app.request_exit(), ExitDecision::PendingConfirmation);
    assert!(app.confirm.open);
    assert_eq!(app.confirm.kind, Some(ConfirmKind::ExitApp));
    assert!(!app.take_confirmed_exit());
}

#[test]
fn backtick_toggles_console_without_a_window() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_icons::install(&ctx);
    let input = egui::RawInput {
        events: vec![egui::Event::Key {
            key: egui::Key::Backtick,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::default(),
        }],
        ..Default::default()
    };
    ctx.run_ui(input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    })
    .drop_without_applying_deltas();
    assert!(app.console_open);
}

/// MG-6 (спек §9): вызов агента будит кадр, только пока канал «MCP»
/// консоли на экране. Закрытая консоль и канал «Журнал» — ни одного
/// пробуждения на запись (стоимость журнала при закрытой консоли — запись
/// в кольцо под замком, без кадра).
#[test]
fn mcp_records_wake_the_frame_only_while_the_channel_is_shown() {
    use vect_mcp::journal::{CallSink, Outcome};

    use crate::mcp_host::journal::{JournalSink, tests::record};

    let wakes = Arc::new(AtomicUsize::new(0));
    let count = wakes.clone();
    let mut app = App::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    app.phase = Phase::Main;
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_icons::install(&ctx);
    let sink = JournalSink(Arc::clone(&app.agent.journal));
    let frame = |app: &mut App| {
        ctx.run_ui(egui::RawInput::default(), |ui| {
            app.ui(ui, &mut egui_host::Frame::detached(true, false));
        })
        .drop_without_applying_deltas();
    };
    // Пробуждения от одной записи (не от кадра: кадр сам может звать wake).
    let wakes_of_a_record = |name: &str| {
        let before = wakes.load(Ordering::Relaxed);
        sink.record(record(name, Outcome::Ok, 1));
        wakes.load(Ordering::Relaxed) - before
    };

    assert!(!app.console_open);
    frame(&mut app);
    assert_eq!(wakes_of_a_record("images"), 0, "the console is closed");

    // Журнал не пуст — канал виден и без хоста.
    app.console_open = true;
    app.console_state.mcp_channel = true;
    frame(&mut app);
    assert!(app.console_state.mcp_channel, "the MCP channel is shown");
    assert_eq!(wakes_of_a_record("functions"), 1, "the shown channel wakes per record");

    app.console_state.mcp_channel = false;
    frame(&mut app);
    assert_eq!(wakes_of_a_record("entry"), 0, "the Log channel is shown, not MCP");

    app.console_state.mcp_channel = true;
    frame(&mut app);
    app.console_open = false;
    frame(&mut app);
    assert_eq!(wakes_of_a_record("cfg"), 0, "closed again");
    assert_eq!(app.agent.journal.snapshot().1.len(), 4, "every record is kept");
}

#[test]
fn queue_open_error_arrives_via_worker() {
    let wakes = Arc::new(AtomicUsize::new(0));
    let count = wakes.clone();
    let mut app = App::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    app.queue_open(PathBuf::from("no-such-vect-ui-app-open.exe"));
    // Предел — страховка от зависания, не мера скорости (под нагрузкой
    // 2 с не хватало). `wake` пул зовёт *после* отправки ответа, так что
    // ждём и его, а не проверяем счётчик сразу после тоста.
    let deadline = Instant::now() + Duration::from_secs(120);
    while app.toasts.is_empty() || wakes.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < deadline, "no OpenFailed toast / wake from the worker");
        app.poll_worker();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(app.error.is_none(), "no sticky error banner");
}

/// F12/F14: образ, чей `ImageBase + SizeOfImage` уходит за потолок адресного
/// пространства (rdex 12 отказывает, `PeLoadError::HeaderGeometry`), —
/// тост с текстом загрузчика, не паника воркера и не пустое «не открылся».
#[test]
fn an_image_ending_past_the_address_space_is_an_error_toast_naming_it() {
    let Ok(mut pe) = std::fs::read(r"C:\Windows\System32\notepad.exe") else { return };
    let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
    let oh = e_lfanew + 24;
    pe[oh + 0x18..oh + 0x20].copy_from_slice(&0xFFFF_FFFF_FFFF_0000u64.to_le_bytes());
    // Свой файл процесса: параллельный прогон тех же тестов не пишет и
    // не удаляет его посреди чтения (F27).
    let path = std::env::temp_dir().join(format!("vect-ui-geometry-{}.exe", std::process::id()));
    std::fs::write(&path, &pe).unwrap();
    // Открытие файла — проба образца (`Job::Open` → `OpenedScratch` →
    // `ProbeSample`): её отказ и есть тост при открытии.
    let probe = crate::sample_probe::SampleProbe::probe(&path);
    // Тот же файл через загрузчик rdex (путь «Анализировать») — тот же
    // отказ, тем же текстом.
    let db = vect_db::open_path_with(&path, None, &vect_db::job_cancel()).err();
    let _ = std::fs::remove_file(&path);
    let err = probe.expect_err("the probe refuses the geometry");
    let loader = db.expect("the loader refuses it too").to_string();
    // F14: одно правило (`load_refusal`) — одно предложение, целиком.
    assert_eq!(err, loader);
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("vect-ui-geometry.exe"));
    app.handle_msg(Msg::SampleProbed { image_id: crate::SCRATCH_IMAGE_ID, probe: Err(err) });
    let texts = app.toasts.texts().join("\n");
    assert!(texts.contains("not a usable PE image"), "{texts}");
    assert!(texts.contains("runs past the end of the address space"), "{texts}");
    assert!(app.error.is_none(), "no sticky error banner");
}
