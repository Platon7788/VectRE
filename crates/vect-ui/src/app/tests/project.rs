//! Проект: смена проекта, наблюдатель, индекс функций, «несохранённое», сохранение.

use super::*;

/// UI-V-1 (аудит 2026-09-23): номера записей проекта — маленькие целые с
/// 1, у двух проектов совпадают. MP-1: образ 1 второго открытого проекта —
/// другая вкладка (id со слотом проекта) и не показывает ничего от образа 1
/// первого — ни строк, ни снимков, ни имён / комментариев; первый при этом
/// остаётся как был. Закрытие первого проекта забывает всё его — строки,
/// строки-литералы, документ листинга, таблицы; ответ воркера его вкладки
/// отбрасывается.
#[test]
fn switching_projects_forgets_everything_of_the_old_image_with_the_same_id() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let dir = std::env::temp_dir();
    let p1 = dir.join(format!("vect-ui-uiv1-p1-{}.vectre", std::process::id()));
    let p2 = dir.join(format!("vect-ui-uiv1-p2-{}.vectre", std::process::id()));
    let mut overlay = BTreeMap::new();
    overlay.insert((1u64, 0x1000u64), "old_project_name".to_string());
    app.handle_msg(opened_project(&p1, overlay));
    app.view.push_image_ex(project_tab(1, "old.exe"), true);
    app.analysis_unlocked.insert(1);
    let old_epoch = app.epoch_of(1);
    app.handle_msg(Msg::Opened {
        image_id: 1,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        dump_meta: None,
        facts: String::new(),
        source: None,
        image: None,
        key: None,
    });
    app.handle_msg(Msg::Functions {
        image_id: 1,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        rows: six_rows(),
    });
    app.handle_msg(Msg::Snapshot { image_id: 1, rva: 0x1000, snap: light_snapshot(), open_gen: 1 });
    app.handle_msg(Msg::Strings { image_id: 1, rows: Vec::new() });
    app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_8000)]);
    app.ensure_doc(1);
    app.tables.entry(1).or_default();
    let _ = app.names_arc(1);
    assert!(matches!(app.view.functions_of(1), Some(LoadState::Ready(_))));
    assert_eq!(app.view.overlay_name(1, 0x1000), Some("old_project_name"));
    assert_eq!(app.view.comment(1, 0x1400_1010), Some("old project comment"));
    assert!(app.docs.contains_key(&1));

    app.handle_msg(opened_project(&p2, BTreeMap::new()));
    let b1 = crate::view::project_tab_id(1, 1).expect("slot 1, record 1");
    app.view.push_image_ex(project_tab(b1, "new.exe"), true);

    // The second project's image 1 is a tab of its own.
    assert!(app.view.functions_of(b1).is_none(), "no rows of the other image 1");
    assert!(app.view.snapshot_of(b1, 0x1000).is_none(), "no snapshot of the other image 1");
    assert_eq!(app.view.overlay_name(b1, 0x1000), None, "no names of the other project");
    assert_eq!(app.view.comment(b1, 0x1400_1010), None, "no comments of the other project");
    assert!(app.view.needs_functions_load(b1), "the new image 1 is loaded afresh");
    assert!(!app.analysis_unlocked.contains(&b1), "the new image 1 is locked until offered");
    assert_ne!(app.epoch_of(b1), old_epoch);
    // ...and the first project's image 1 is untouched.
    assert!(matches!(app.view.functions_of(1), Some(LoadState::Ready(_))));
    assert_eq!(app.view.overlay_name(1, 0x1000), Some("old_project_name"));
    assert!(app.docs.contains_key(&1));

    app.close_project(&p1);
    assert!(app.view.functions_of(1).is_none(), "no rows of the closed image 1");
    assert!(app.view.snapshot_of(1, 0x1000).is_none(), "no snapshot of the closed image 1");
    assert!(app.view.nav_status_of(1, 0x1000).is_none(), "no navigator colour either");
    assert!(app.view.strings_of(1).is_none(), "no strings of the closed image 1");
    assert!(!app.view.is_slot_open(1), "the old worker slot is not ours");
    assert_eq!(app.view.overlay_name(1, 0x1000), None, "no names of the closed project");
    assert_eq!(app.view.comment(1, 0x1400_1010), None, "no comments of the closed project");
    assert_eq!(app.view.pending_comments_len(), 0);
    assert!(!app.docs.contains_key(&1), "no listing document of the closed image");
    assert!(!app.tables.contains_key(&1));
    assert!(!app.sample_sections.contains_key(&1));
    assert!(!app.names_arc_cache.contains_key(&1));
    assert!(!app.analysis_unlocked.contains(&1));
    assert!(app.view.images().iter().any(|i| i.image_id == b1), "the other project's tab stays");

    // A reply of the closed tab still in flight is not ours; the same
    // record opened again later is a new epoch.
    let late = Msg::Functions { image_id: 1, bits: 64, base: 0, entry: None, rows: six_rows() };
    assert!(app.is_stale_reply(old_epoch, &late));
    app.handle_msg(opened_project(&p1, BTreeMap::new()));
    app.view.push_image_ex(project_tab(1, "old.exe"), true);
    let new_epoch = app.epoch_of(1);
    assert_ne!(new_epoch, old_epoch);
    assert!(app.is_stale_reply(old_epoch, &late));
    assert!(!app.is_stale_reply(new_epoch, &late));
}

/// UI-C-1: watcher `.vectre` жив после открытия проекта — раньше
/// `forget_project_state` обнулял его сразу после запуска. MP-1: у каждого
/// открытого проекта свой; закрытие одного снимает только его.
#[test]
fn the_project_watcher_survives_opening_a_project() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let path = std::env::temp_dir().join(format!("vect-ui-uic1-{}.vectre", std::process::id()));
    let other = std::env::temp_dir().join(format!("vect-ui-uic1b-{}.vectre", std::process::id()));
    app.handle_msg(opened_project(&path, BTreeMap::new()));
    assert!(app.project_watchers.contains_key(&path), "MCP writes must keep reloading the UI");
    app.handle_msg(opened_project(&other, BTreeMap::new()));
    assert!(app.project_watchers.contains_key(&path), "opening another project keeps it");
    assert!(app.project_watchers.contains_key(&other));
    app.close_project(&other);
    assert!(app.project_watchers.contains_key(&path), "closing another project keeps it");
    assert!(!app.project_watchers.contains_key(&other), "the closed project's watcher is gone");
}

/// Закрытая вкладка образа проекта не теряет его аннотации: overlay
/// остаётся, комментарии ждут повторного открытия.
#[test]
fn closing_a_project_tab_keeps_its_names_and_comments_for_the_next_open() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let path = std::env::temp_dir().join(format!("vect-ui-keep-{}.vectre", std::process::id()));
    let mut overlay = BTreeMap::new();
    overlay.insert((1u64, 0x1000u64), "kept".to_string());
    app.handle_msg(opened_project(&path, overlay));
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.view.set_image_meta(1, 64, 0x1400_0000);
    assert_eq!(app.view.comment(1, 0x1400_1010), Some("old project comment"));
    app.close_sample_tab(1);
    assert_eq!(app.view.overlay_name(1, 0x1000), Some("kept"));
    assert_eq!(app.view.pending_comments_len(), 1, "the comment waits for the tab again");
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.view.set_image_meta(1, 64, 0x1400_0000);
    assert_eq!(app.view.comment(1, 0x1400_1010), Some("old project comment"));
}

/// P7.4: список функций без штампа фактов rdex (слот этой сессии не
/// присылал `Msg::Opened`) не сохраняется — его нечем было бы сверить.
#[test]
fn a_function_index_without_rdex_facts_is_not_persisted() {
    let mut app = app_with_project_image();
    app.index_facts.remove(&1);
    assert!(!app.persist_function_index(1));
}

/// RV-D 16: без отпечатка момента анализа индекс не сохраняется —
/// отпечаток «сейчас» мог бы описывать уже пересобранный файл.
#[test]
fn a_function_index_without_the_analysis_stamp_is_not_persisted() {
    let mut app = app_with_project_image();
    app.index_sources.remove(&1);
    assert!(!app.persist_function_index(1));
}

/// UI-C-10: «грязная» вкладка чистится только по `Ok` писателя; ошибка
/// оставляет её грязной и тостится — даже когда вкладку уже закрыли.
#[test]
fn has_unsaved_is_exactly_what_save_would_write() {
    // Проект, свежий список функций — индекс не записан: зелёная.
    let mut app = app_with_project_image();
    assert!(app.has_unsaved(1), "a fresh function list of a project image");
    // Запрос ушёл, писатель не ответил — всё ещё не на диске.
    app.save_now();
    assert!(app.has_unsaved(1));
    // Писатель подтвердил — нечего сохранять.
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
    assert!(!app.has_unsaved(1));
    // Ошибка записи — снова несохранённое.
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Err("disk full".into()) });
    assert!(app.has_unsaved(1));
    // Неподтверждённые переименования — не «несохранённое»: «Сохранить»
    // их не пишет (они уже у писателя).
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
    app.apply_rename(1, 0x1000, "renamed".into());
    assert!(!app.has_unsaved(1), "an unacked rename is not something Save writes");
    // Пользовательские функции не прочитаны — индекс не сохраняется:
    // не зелёная, а явное «Сохранить» говорит почему.
    app.dirty_tabs.insert(1);
    app.handle_msg(Msg::SeedsUnreadable { image_id: 1, err: "locked".into() });
    assert!(!app.has_unsaved(1));
    app.toasts = ToastState::default();
    app.save_now();
    let why = app.locale().t(Key::SaveBlockedSeeds);
    assert!(app.toasts.texts().iter().any(|t| t.contains(why)), "{:?}", app.toasts.texts());
    // Вкладка без проекта (scratch) — сохранять некуда.
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.dirty_tabs.insert(crate::SCRATCH_IMAGE_ID);
    assert!(!app.has_unsaved(crate::SCRATCH_IMAGE_ID));
}

/// STR-UI: «Пауза» идущего автоанализа — через подтверждение: «Да»
/// ставит паузу, «Отмена» (диалог просто закрыт) — нет; «Продолжить» —
/// сразу; кончившийся за время диалога автоанализ «Да» не трогает.
#[test]
fn pausing_a_running_autoanalyze_asks_first() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = (1..=6u64)
        .map(|i| crate::view::FunctionRow::folded(base + i * 0x1000, base, None, None))
        .collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);
    let id = crate::SCRATCH_IMAGE_ID;
    app.enqueue_autoanalyze(id);
    assert!(app.aa_running(id), "the chip is yellow while it runs");

    app.on_pause_chip(id);
    assert_eq!(app.confirm.kind, Some(ConfirmKind::PauseAutoanalyze { image_id: id }));
    assert!(app.aa_running(id), "a click alone does not pause");
    // «Отмена» / Esc: диалог закрыт, выбора нет.
    app.confirm.close();
    assert!(app.aa_running(id));

    app.on_pause_chip(id);
    app.confirm.close();
    app.confirm_pause(id);
    assert!(!app.aa_running(id) && app.autoanalyze[&id].paused, "«Да» pauses");

    // На паузе чип продолжает сразу, без вопроса.
    app.on_pause_chip(id);
    assert!(app.confirm.kind.is_none());
    assert!(app.aa_running(id));

    // Работа кончилась, пока диалог был открыт, — ставить нечего.
    app.autoanalyze.get_mut(&id).unwrap().queue.clear();
    app.autoanalyze_inflight.clear();
    app.confirm_pause(id);
    assert!(!app.autoanalyze[&id].paused);
}

/// STR-UI: окно строк — своё у вкладки; чип без вкладки — ничего;
/// закрытие вкладки его отпускает; счёт ссылок старой версии функций
/// не ложится.
#[test]
fn the_strings_window_belongs_to_its_tab() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    assert!(!app.open_strings_window());
    let mut app = app_with_project_image();
    assert!(app.open_strings_window());
    assert!(app.strings_window_open(1));
    app.view.push_image_ex(project_tab(2, "b.exe"), true);
    assert!(app.view.select_tab(2));
    assert!(!app.strings_window_open(2), "tab 2 has its own (closed) window");
    assert!(app.strings_window_open(1));
    // Строки и счёт ссылок: чужая версия функций — мимо.
    let row = |addr| crate::view::StrRow {
        addr,
        segment: ".rdata".into(),
        len: 4,
        kind: vect_db::StringKind::Ascii,
        text: "abcd".into(),
        by_ref: false,
    };
    app.handle_msg(Msg::Strings { image_id: 1, rows: vec![row(0x10), row(0x20)] });
    let fver = app.view.functions_version(1);
    app.handle_msg(Msg::StringXrefs {
        image_id: 1,
        functions_version: fver.wrapping_add(1),
        counts: Some(vec![1, 2]),
        rows: None,
    });
    assert!(app.view.string_xrefs_of(1).is_none(), "a stale count is dropped");
    app.handle_msg(Msg::StringXrefs {
        image_id: 1,
        functions_version: fver,
        counts: Some(vec![1, 2]),
        rows: None,
    });
    assert_eq!(app.view.string_xrefs_of(1).map(|(_, c)| c.to_vec()), Some(vec![1, 2]));
    // STR-2: после анализа строки окна — и найденные ссылкой; счёт — в их
    // порядке.
    let by_ref =
        crate::view::StrRow { addr: 0x18, len: 1, text: "r".into(), by_ref: true, ..row(0) };
    app.handle_msg(Msg::StringXrefs {
        image_id: 1,
        functions_version: fver,
        counts: Some(vec![1, 3, 2]),
        rows: Some(vec![row(0x10), by_ref.clone(), row(0x20)]),
    });
    assert_eq!(app.view.string_xrefs_of(1).map(|(_, c)| c.to_vec()), Some(vec![1, 3, 2]));
    match app.view.strings_of(1) {
        Some(crate::view::LoadState::Ready(rows)) => assert_eq!(rows[1], by_ref),
        other => panic!("{other:?}"),
    }
    app.close_sample_tab(1);
    assert!(!app.strings_window_open(1));
    assert!(app.view.strings_of(1).is_none());
}

#[test]
fn the_dirty_mark_follows_the_writers_answer_not_the_click() {
    let mut app = app_with_project_image();
    assert!(app.dirty_tabs.contains(&1), "a fresh function list is unsaved");
    assert!(app.persist_function_index(1));
    assert!(app.dirty_tabs.contains(&1), "still dirty until the writer answers");
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Err("disk full".into()) });
    assert!(app.dirty_tabs.contains(&1), "a failed save keeps the tab dirty");
    assert!(app.toasts.texts().iter().any(|t| t.contains("disk full")));
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
    assert!(!app.dirty_tabs.contains(&1));

    // The tab is gone, the failure of its last save is still shown.
    app.close_sample_tab(1);
    let before = app.toasts.len();
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Err("locked".into()) });
    assert_eq!(app.toasts.len(), before + 1, "a closed tab's failed save is not silent");
}

/// UI-C-10: «Сохранить» — тост успеха по ответу, отказ до готовности.
#[test]
fn save_now_reports_done_only_after_the_writer_acks() {
    let mut app = app_with_project_image();
    let t = app.locale().t(Key::SaveDoneIndex);
    let done = t.split('{').next().unwrap_or(t).to_owned();
    let saved = |app: &mut App| app.toasts.texts().iter().any(|t| t.starts_with(&done));
    app.save_now();
    assert!(!saved(&mut app), "no «saved» before the writer answers");
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
    assert!(saved(&mut app));

    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let path = std::env::temp_dir().join(format!("vect-ui-b6n-{}.vectre", std::process::id()));
    app.handle_msg(opened_project(&path, BTreeMap::new()));
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.view.set_functions_loading(1);
    app.save_now();
    let want = app.locale().t(Key::SaveNotReady);
    assert!(app.toasts.texts().iter().any(|t| t == want));
    assert!(app.save_now_pending.is_empty());
}

/// UI-C-12: seed'ы не прочитались — индекс без них не сохраняется.
#[test]
fn unreadable_user_seeds_block_the_index_save() {
    let mut app = app_with_project_image();
    app.handle_msg(Msg::SeedsUnreadable { image_id: 1, err: "locked".into() });
    assert!(!app.toasts.is_empty());
    assert!(!app.persist_function_index(1), "an index without the user's seeds is not saved");
}
