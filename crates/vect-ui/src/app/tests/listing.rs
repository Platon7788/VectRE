//! Листинг: куски, повторы после отказа, сброс, клик по секции.

use super::*;

/// RV-H H4 (7): нулевой регион — строка `db 1000h dup(0)` на чанк. Экран
/// листинга с запасом — больше 64 таких чанков; прежде пришедшие
/// вытесняли видимые, и заданий было 1 687 за 100 кадров без конца.
/// Теперь запросы кончаются.
#[test]
fn a_zero_filled_region_stops_asking_for_chunks() {
    let mut app = app_with_project_image();
    let id = 1;
    app.view.mark_slot_open(id);
    app.sample_sections.insert(
        id,
        vec![crate::sample_probe::SectionInfo {
            name: ".bss".into(),
            start: 0x1400_1000,
            end: 0x1400_1000 + (64 << 20),
            executable: false,
        }],
    );
    app.ensure_doc(id);
    let zero = |key: u64| {
        let mut l = egui_listing::Line::default();
        egui_listing::LineBuilder::new(&mut l)
            .kind(egui_listing::LineKind::Data)
            .address(key)
            .mnemonic("db");
        vec![l]
    };
    let mut per_frame = Vec::new();
    for _ in 0..600 {
        let before = app.chunk_jobs;
        app.request_visible_chunks(id, 1000..1060);
        answer_chunks(&mut app, id, &zero);
        per_frame.push(app.chunk_jobs - before);
    }
    assert_eq!(per_frame[500..].iter().sum::<u64>(), 0, "{per_frame:?}");
    assert!((1..2_000).contains(&app.chunk_jobs), "{} jobs", app.chunk_jobs);
}

/// RV-H H4 (16): упавший чанк не просится каждый кадр (было 2 задания
/// на кадр, 200 за 100 кадров): ждёт паузы, нарастающей с каждым
/// отказом, а новое поколение документа или новый слот — повтор сразу.
/// Заглушка говорит, что чанк не построен.
#[test]
fn a_failed_chunk_waits_for_its_backoff_or_a_change() {
    let mut app = app_with_project_image();
    let id = 1;
    app.view.mark_slot_open(id);
    app.sample_sections.insert(id, vec![section(".text", 0x1400_1000, 0x1400_2000)]);
    app.ensure_doc(id);
    let key = 0x1400_1000;
    let fail = |app: &mut App| {
        let keys: Vec<u64> =
            app.doc_requested.iter().filter(|(img, _)| *img == id).map(|&(_, k)| k).collect();
        for k in keys {
            let generation = app.docs[&id].generation();
            app.handle_msg(Msg::ListingChunkFailed {
                image_id: id,
                key: k,
                generation,
                err: "boom".into(),
            });
        }
    };
    for _ in 0..100 {
        app.request_visible_chunks(id, 0..60);
        fail(&mut app);
    }
    assert_eq!(app.chunk_jobs, 1, "asked once, then waits");
    assert!(app.chunk_retry_wake.is_some(), "the frame asks for a repaint at the retry");
    let stub = app.docs[&id].line(0).expect("stub");
    assert!(format!("{stub:?}").contains("boom"), "the stub says why: {stub:?}");
    // The pause passes: one more try, and the next pause is longer.
    app.chunk_failures.get_mut(&(id, key)).unwrap().retry_at = Instant::now();
    app.request_visible_chunks(id, 0..60);
    fail(&mut app);
    assert_eq!(app.chunk_jobs, 2);
    assert_eq!(app.chunk_failures[&(id, key)].attempts, 2);
    // A new generation (names changed) asks at once.
    app.docs.get_mut(&id).unwrap().clear_chunks();
    app.request_visible_chunks(id, 0..60);
    assert_eq!(app.chunk_jobs, 3);
    fail(&mut app);
    assert_eq!(app.chunk_failures[&(id, key)].attempts, 1, "a new generation starts over");
    // An explicit refresh asks at once too.
    app.refresh_chunk(id, key);
    assert_eq!(app.chunk_jobs, 4);
    let pause: Vec<u64> = (1..=8).map(|a| chunk_retry_after(a).as_secs()).collect();
    assert_eq!(pause, [1, 2, 4, 8, 16, 30, 30, 30]);
}

/// UI-V-3: чанк, запрошенный до сброса документа, приходит после — и
/// не вставляется.
#[test]
fn a_listing_chunk_requested_before_a_reset_is_dropped() {
    let mut app = app_with_project_image();
    app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_3000)]);
    app.ensure_doc(1);
    let old = app.docs[&1].generation();
    app.docs.get_mut(&1).unwrap().clear_chunks();
    app.doc_requested.insert((1, 0x1400_1000));
    let line = |text: &str| {
        let mut l = egui_listing::Line::default();
        egui_listing::LineBuilder::new(&mut l).kind(egui_listing::LineKind::Comment).comment(text);
        l.address = Some(0x1400_1000);
        l
    };
    app.on_listing_chunk(1, 0x1400_1000, old, vec![line("old name")], Vec::new());
    assert!(!app.docs[&1].has_chunk(0x1400_1000), "the stale chunk is not inserted");
    assert!(app.doc_requested.contains(&(1, 0x1400_1000)), "the fresh request still waits");
    let fresh = app.docs[&1].generation();
    app.on_listing_chunk(1, 0x1400_1000, fresh, vec![line("new name")], Vec::new());
    assert!(app.docs[&1].has_chunk(0x1400_1000));
}

#[test]
fn a_section_click_goes_to_its_first_function_or_to_its_start_and_never_opens_hex() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = [0x1000u64, 0x2000, 0x2800]
        .iter()
        .map(|rva| crate::view::FunctionRow::folded(base + rva, base, None, None))
        .collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);
    assert_eq!(app.view.current_rva(), Some(0x1000));

    // Секция начинается между функциями: идём к первой функции внутри неё.
    app.jump_to_section(base + 0x1800, base + 0x3000);
    assert_eq!(app.view.current_rva(), Some(0x2000));
    assert_eq!(pending_goto(&app), Some(base + 0x2000));
    assert!(!app.hex_open, "a section jump never opens Hex");

    // Секция без функций (`.rdata`, `.pdata`): листинг всё равно
    // переходит к её началу — данные там есть; выбор функции не
    // меняется, статуса нет, Hex закрыт.
    app.jump_to_section(base + 0x5000, base + 0x6000);
    assert_eq!(app.view.current_rva(), Some(0x2000));
    assert_eq!(app.view.highlighted_listing_addrs(), &[base + 0x5000]);
    assert_eq!(pending_goto(&app), Some(base + 0x5000));
    assert_eq!(app.view.status(), None);
    assert!(!app.hex_open);
}

/// MEM-1b: факты образа пришли — чанки первого показа (собранные до них)
/// и чанки в пути забыты новым поколением документа; факты не посчитаны
/// (`ready: false`) — документ не трогается.
#[test]
fn image_facts_ready_rebuilds_the_first_show_chunks() {
    let mut app = app_with_project_image();
    app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_3000)]);
    app.ensure_doc(1);
    let line = || {
        let mut l = egui_listing::Line::default();
        egui_listing::LineBuilder::new(&mut l)
            .kind(egui_listing::LineKind::Comment)
            .comment("first show");
        l.address = Some(0x1400_1000);
        l
    };
    let generation = app.docs[&1].generation();
    app.on_listing_chunk(1, 0x1400_1000, generation, vec![line()], Vec::new());
    app.doc_requested.insert((1, 0x1400_2000));
    app.handle_msg(Msg::ImageFacts { image_id: 1, ready: false });
    assert!(app.docs[&1].has_chunk(0x1400_1000), "no facts — the first show stays");
    app.handle_msg(Msg::ImageFacts { image_id: 1, ready: true });
    assert!(!app.docs[&1].has_chunk(0x1400_1000), "rebuilt with the facts");
    assert!(app.docs[&1].generation() > generation, "a chunk in flight is dropped on arrival");
    assert!(!app.doc_requested.contains(&(1, 0x1400_2000)), "and asked again");
}

/// MEM-1b: области кода — первое автоматическое исключение образа тостом
/// (с доказательством) один раз; решение, которое не записалось, — тост с
/// причиной; записанное — листинг пересобирается.
#[test]
fn an_automatic_region_exclusion_is_announced_once() {
    let mut app = app_with_project_image();
    let excluded = vect_db::RegionVerdict {
        name: ".smrt0".into(),
        start: 0x1400_1000,
        end: 0x1400_9000,
        evidence: vect_db::RegionEvidence {
            functions: 40,
            code_bytes: 570_000,
            covered_bytes: 100_000,
            ..vect_db::RegionEvidence::default()
        },
        auto_excluded: true,
        policy: vect_db::RegionPolicy::Auto,
        excluded: true,
    };
    let toasts = app.toasts.len();
    let all: std::sync::Arc<[vect_db::RegionVerdict]> = vec![excluded].into();
    app.handle_msg(Msg::Regions { image_id: 1, regions: Ok(std::sync::Arc::clone(&all)) });
    assert_eq!(app.toasts.len(), toasts + 1);
    assert!(app.toasts.texts().iter().any(|t| t.contains(".smrt0") && t.contains("overlap 5.7×")));
    app.handle_msg(Msg::Regions { image_id: 1, regions: Ok(all) });
    assert_eq!(app.toasts.len(), toasts + 1, "announced once");
    app.handle_msg(Msg::RegionPolicySet { image_id: 1, result: Err("locked".into()) });
    assert!(app.toasts.texts().iter().any(|t| t.contains("locked")));
    app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_3000)]);
    app.ensure_doc(1);
    let generation = app.docs[&1].generation();
    app.handle_msg(Msg::RegionPolicySet { image_id: 1, result: Ok(()) });
    assert!(app.docs[&1].generation() > generation, "the listing is rebuilt");
}

/// Старый отказ не снимает новый pending того же ключа и не пишет backoff.
#[test]
fn old_chunk_failure_after_reset_does_not_poison_new_same_key_request() {
    let mut app = app_with_project_image();
    let id = 1;
    let key = 0x1400_1000;
    app.sample_sections.insert(id, vec![section(".text", key, key + 0x2000)]);
    app.ensure_doc(id);
    let old = app.docs[&id].generation();
    app.docs.get_mut(&id).unwrap().clear_chunks();
    let current = app.docs[&id].generation();
    assert_ne!(old, current);
    app.doc_requested.insert((id, key));
    app.handle_msg(Msg::ListingChunkFailed {
        image_id: id,
        key,
        generation: old,
        err: "old error".into(),
    });
    assert!(app.doc_requested.contains(&(id, key)));
    assert!(!app.chunk_failures.contains_key(&(id, key)));
    assert!(!app.docs[&id].has_chunk(key));
    app.handle_msg(Msg::ListingChunkFailed {
        image_id: id,
        key,
        generation: current,
        err: "current error".into(),
    });
    assert!(!app.doc_requested.contains(&(id, key)));
    assert_eq!(app.chunk_failures[&(id, key)].generation, current);
    assert_eq!(app.chunk_failures[&(id, key)].attempts, 1);
    let retry = app.chunk_failures[&(id, key)].retry_at;
    let line = format!("{:?}", app.docs[&id].line(0).unwrap());
    assert!(line.contains("current error"));
    app.handle_msg(Msg::ListingChunkFailed {
        image_id: id,
        key,
        generation: old,
        err: "late old error".into(),
    });
    assert_eq!(app.chunk_failures[&(id, key)].attempts, 1);
    assert_eq!(app.chunk_failures[&(id, key)].retry_at, retry);
    assert_eq!(format!("{:?}", app.docs[&id].line(0).unwrap()), line);
}

/// Два документа одного image/key не делят поколение после close/reopen.
#[test]
fn old_chunk_success_and_failure_after_document_recreation_leave_new_request_intact() {
    let mut app = app_with_project_image();
    let id = 1;
    let key = 0x1400_1000;
    app.sample_sections.insert(id, vec![section(".text", key, key + 0x2000)]);
    app.ensure_doc(id);
    let old = app.docs[&id].generation();
    app.docs.remove(&id);
    app.ensure_doc(id);
    let current = app.docs[&id].generation();
    assert_ne!(current, old);
    app.doc_requested.insert((id, key));
    let line = |text: &str| {
        let mut line = egui_listing::Line::default();
        egui_listing::LineBuilder::new(&mut line).address(key).mnemonic(text);
        line
    };
    app.on_listing_chunk(id, key, old, vec![line("old-success")], Vec::new());
    app.handle_msg(Msg::ListingChunkFailed {
        image_id: id,
        key,
        generation: old,
        err: "old-failure".into(),
    });
    assert!(app.doc_requested.contains(&(id, key)), "new same-key request still waits");
    assert!(!app.chunk_failures.contains_key(&(id, key)));
    assert!(!app.docs[&id].has_chunk(key));
    app.on_listing_chunk(id, key, current, vec![line("fresh-success")], Vec::new());
    assert!(!app.doc_requested.contains(&(id, key)));
    assert!(format!("{:?}", app.docs[&id].line(0).unwrap()).contains("fresh-success"));
}
