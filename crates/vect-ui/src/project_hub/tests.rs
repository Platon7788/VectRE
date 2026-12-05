use egui::{Rect, Vec2};

use super::actions::remove_selected;
use super::confirm_dialog::{deleted_knowledge_line, deleted_samples_line};
use super::model::{Src, path_key};
use super::panes::tree_columns;
use super::*;

fn frame(ctx: &egui::Context, state: &mut ProjectModalState, env: &HubEnv<'_>) -> HubRequest {
    let mut req = HubRequest::None;
    ctx.run_ui(egui::RawInput::default(), |ui| {
        req = show(ui, &vect_theme::NXT_DARK, Locale::Ru, env, state);
    })
    .drop_without_applying_deltas();
    req
}

#[test]
fn paints_without_a_window_and_shows_staged_free_samples() {
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let settings = Settings::default();
    let view = ViewState::new();
    let unlocked = HashSet::new();
    let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked, samples_dir: None };
    let mut state = ProjectModalState::default();
    assert_eq!(frame(&ctx, &mut state, &env), HubRequest::None);
    assert!(state.free_rows.is_empty());

    state.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
    let _ = frame(&ctx, &mut state, &env);
    assert_eq!(state.pending(), 1);
    assert_eq!(state.free_rows.len(), 1, "the staged sample is listed at once");
    assert_eq!(state.free_rows[0].pending, Some(0));

    // Cancel with a plan asks first; the confirmation discards it.
    assert!(!state.request_cancel());
    assert!(matches!(state.confirm, Some(Confirm::Discard)));
    state.on_closed();
    assert_eq!(state.pending(), 0);
}

#[test]
fn a_filter_reads_every_project_a_few_at_a_time_and_finds_collapsed_matches() {
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let mut settings = Settings::default();
    settings.application.projects_dir =
        std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
    let path = |i: usize| PathBuf::from(format!("C:/p/P{i}.vectre"));
    settings.application.recent_projects = (0..10).map(|i| path(i).display().to_string()).collect();
    let view = ViewState::new();
    let unlocked = HashSet::new();
    let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked, samples_dir: None };
    let mut state = ProjectModalState::default();
    let _ = frame(&ctx, &mut state, &env);
    assert!(state.peek_wanted.is_empty(), "collapsed projects are not read without a filter");

    state.filter = "needle".into();
    state.tree.set_filter("needle");
    let _ = frame(&ctx, &mut state, &env);
    assert_eq!(state.peek_wanted.len(), FILTER_PEEKS, "a few at a time");
    let first = state.take_peek_wanted();
    let _ = frame(&ctx, &mut state, &env);
    assert!(state.peek_wanted.is_empty(), "no more while the first batch is in flight");

    let tab = |id, name: &str| {
        ImageTab::from_path_with_hash(
            id,
            &PathBuf::from(format!("C:/bin/{name}")),
            vect_project::ImageKind::Pe,
            [1; 32],
        )
    };
    state.set_peek(first[0].clone(), SamplesPeek::Ready(vec![tab(1, "needle.dll")]));
    state.set_peek(first[1].clone(), SamplesPeek::Ready(vec![tab(1, "other.dll")]));
    let _ = frame(&ctx, &mut state, &env);
    assert_eq!(state.peek_wanted.len(), 2, "answered reads make room for the next");
    assert_eq!(state.filter_progress(), Some((2, 10)));
    // The match sits in a collapsed project; the filtered tree shows it
    // with its project.
    let cols = tree_columns(Locale::Ru);
    assert_eq!(state.tree.filtered_len(&state.arena, &cols), 2);
}

#[test]
fn accept_of_a_destructive_plan_needs_confirmation() {
    let mut state = ProjectModalState::default();
    state.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
    assert_eq!(
        state.request_accept(Open::default(), None),
        Some(None),
        "adding a free sample is safe"
    );
    state.plan.clear();
    let a = PathBuf::from("C:/p/A.vectre");
    state.projects = vec![a.clone()];
    state.stage(Open::default(), Locale::En, vec![Op::DeleteProject(a.clone())]);
    assert_eq!(state.pending(), 0, "RV-H 11: the samples of A are not read yet");
    let tab = |id, name: &str| {
        ImageTab::from_path_with_hash(
            id,
            &PathBuf::from(format!("C:/bin/{name}")),
            vect_project::ImageKind::Pe,
            [id as u8; 32],
        )
    };
    state.set_peek(a.clone(), SamplesPeek::Ready(vec![tab(1, "one.dll"), tab(2, "two.dll")]));
    state.stage(Open::default(), Locale::En, vec![Op::DeleteProject(a.clone())]);
    assert_eq!(state.pending(), 1);
    assert_eq!(state.request_accept(Open::default(), None), None);
    let Some(Confirm::Apply { focus: None, deletes }) = &state.confirm else {
        panic!("{:?}", state.confirm);
    };
    assert_eq!(deletes.len(), 1);
    let line = deleted_samples_line(Locale::En, deletes[0].samples.as_deref());
    assert_eq!(line, "Its samples become free (2 samples): one.dll, two.dll.");
    assert_eq!(
        deleted_samples_line(Locale::En, None),
        Locale::En.t(Key::HubConfirmDeleteUnreadable)
    );
    // SCR-2b: знания семплов — в их сохранённый анализ, если каталог задан.
    let samples = deletes[0].samples.as_deref();
    assert_eq!(
        deleted_knowledge_line(Locale::En, samples, true).as_deref(),
        Some(Locale::En.t(Key::HubConfirmDeleteKept))
    );
    assert_eq!(
        deleted_knowledge_line(Locale::En, samples, false).as_deref(),
        Some(Locale::En.t(Key::HubConfirmDeleteNotCopied))
    );
    assert_eq!(deleted_knowledge_line(Locale::En, Some(&[]), true), None);
    assert_eq!(deleted_knowledge_line(Locale::En, None, true), None);
}

/// RV-H 11: Del на проекте с непрочитанным списком семплов сначала
/// читает список, а удаление ставит в план, когда тот пришёл; семплы
/// удалённого проекта (как их прочитал писатель) становятся свободными.
#[test]
fn deleting_an_unread_project_reads_its_samples_first() {
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let mut settings = Settings::default();
    settings.application.projects_dir =
        std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
    let a = PathBuf::from("C:/p/Unread.vectre");
    settings.application.recent_projects = vec![a.display().to_string()];
    let view = ViewState::new();
    let unlocked = HashSet::new();
    let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked, samples_dir: None };
    let mut state = ProjectModalState::default();
    let _ = frame(&ctx, &mut state, &env);
    let id = rows::keys_of(&state.arena)[&rows::project_key(&a)];
    state.tree.select(id);
    remove_selected(&mut state, Open::default(), Locale::En, Pane::Tree);
    assert_eq!(state.pending(), 0, "not staged before the list is read");
    assert_eq!(state.peek_wanted, std::slice::from_ref(&a), "the list is requested");
    assert!(state.status.as_ref().is_some_and(|s| s.text.contains("Unread")));
    let _ = state.take_peek_wanted();
    let _ = frame(&ctx, &mut state, &env);
    assert_eq!(state.pending(), 0, "still reading");

    let tab = ImageTab::from_path_with_hash(
        3,
        Path::new("C:/bin/kept.dll"),
        vect_project::ImageKind::Pe,
        [3; 32],
    );
    state.set_peek(a.clone(), SamplesPeek::Ready(vec![tab.clone()]));
    let _ = frame(&ctx, &mut state, &env);
    assert!(
        matches!(state.plan.ops(), [(_, Op::DeleteProject(p))] if same_path(p, &a)),
        "{:?}",
        state.plan.ops()
    );
    assert!(state.delete_after_read.is_empty());
    assert!(state.view.is_free(Path::new("C:/bin/kept.dll")), "shown as freed at once");

    // Executed: the writer's list (read right before the delete) lands
    // in the free registry, a sample it saw that the plan did not too.
    let late = ImageTab::from_path_with_hash(
        4,
        Path::new("C:/bin/late.dll"),
        vect_project::ImageKind::Pe,
        [4; 32],
    );
    state.release_samples(&[tab, late]);
    let free: Vec<&Path> = state.registry.entries().iter().map(|e| e.meta.path.as_path()).collect();
    assert_eq!(free, [Path::new("C:/bin/kept.dll"), Path::new("C:/bin/late.dll")]);
}

/// RV-H 28: функции образа готовы — бейдж семпла текущего проекта
/// сменился на «Проанализирован» без других изменений хаба.
#[test]
fn the_analyzed_badge_follows_the_functions_of_the_image() {
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let mut settings = Settings::default();
    settings.application.projects_dir =
        std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
    let cur = PathBuf::from("C:/p/Cur.vectre");
    let tab = ImageTab::from_path_with_hash(
        1,
        Path::new("C:/bin/one.dll"),
        vect_project::ImageKind::Pe,
        [1; 32],
    );
    let mut view = ViewState::new();
    view.set_project(cur.clone(), vec![tab.clone()]);
    let unlocked = HashSet::new();
    let mut state = ProjectModalState::default();
    let state_of = |state: &ProjectModalState| {
        let id = rows::keys_of(&state.arena)[&rows::sample_key(&cur, Some(1), None)];
        let mut s = String::new();
        egui_vtree::TreeNode::cell(state.arena.get(id).expect("row").data(), 4, &mut s);
        s
    };
    {
        let env =
            HubEnv { settings: &settings, view: &view, unlocked: &unlocked, samples_dir: None };
        let _ = frame(&ctx, &mut state, &env);
        // The first frame forgets old lists and asks for the current one.
        assert_eq!(state.take_peek_wanted(), std::slice::from_ref(&cur));
        state.set_peek(cur.clone(), SamplesPeek::Ready(vec![tab]));
        // The file is known to exist: no probe reply rebuilds the rows.
        let here = probe::FileStat {
            exists: Some(true),
            size: Some(1),
            kind: Some(vect_project::ImageKind::Pe),
            sha256: None,
        };
        state.prober.insert_for_test(Path::new("C:/bin/one.dll"), here);
        let _ = frame(&ctx, &mut state, &env);
    }
    assert_eq!(state_of(&state), Locale::Ru.t(Key::HubStOpen));
    view.set_functions(1, Vec::new(), None);
    {
        let env =
            HubEnv { settings: &settings, view: &view, unlocked: &unlocked, samples_dir: None };
        let _ = frame(&ctx, &mut state, &env);
    }
    assert_eq!(state_of(&state), Locale::Ru.t(Key::HubSampleAnalyzed));
}

/// Хаб показывает образцы проекта и свободные; их пути выбрал автор файла. Проба
/// (есть ли файл, хеш) не начинается, если путь — не обычный путь диска.
#[test]
fn listing_samples_probes_only_plain_local_paths() {
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let mut settings = Settings::default();
    settings.application.projects_dir =
        std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
    let cur = std::env::temp_dir().join("Cur.vectre");
    let mut view = ViewState::new();
    view.set_project(cur.clone(), Vec::new());
    let unlocked = HashSet::new();
    let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked, samples_dir: None };
    // Сами пробы — подделки: диск не трогается и без правила.
    let prober = Prober::with_probes(probe::Probes {
        stat: std::sync::Arc::new(|_| probe::FileStat {
            exists: Some(true),
            size: None,
            kind: None,
            sha256: None,
        }),
        hash: std::sync::Arc::new(|_| None),
        scan: std::sync::Arc::new(|_| Vec::new()),
    });
    let mut state = ProjectModalState { prober, ..Default::default() };
    let _ = frame(&ctx, &mut state, &env);
    let plain = std::env::temp_dir().join("plain.exe");
    let odd = [r"\\host\share\a.exe", r"\??\UNC\host\share\a.exe", "//?/C:/a.exe"];
    let tab = |id: u64, path: &Path| {
        ImageTab::from_path_with_hash(id, path, vect_project::ImageKind::Pe, [1; 32])
    };
    let free = std::env::temp_dir().join("free.exe");
    // Один и тот же список — у проекта и среди свободных.
    for (path, listed_free) in [(&plain, false), (&free, true)] {
        let mut samples: Vec<ImageTab> =
            odd.iter().zip(1..).map(|(path, id)| tab(id, Path::new(path))).collect();
        samples.push(tab(9, path));
        if listed_free {
            state.release_samples(&samples);
        } else {
            state.set_peek(cur.clone(), SamplesPeek::Ready(samples));
        }
        let _ = frame(&ctx, &mut state, &env);
        assert!(state.prober.asked_for_test(path), "{}", path.display());
        assert!(odd.iter().all(|odd| !state.prober.asked_for_test(Path::new(odd))));
    }
}

#[test]
fn scratch_samples_join_the_free_registry_once() {
    let mut state = ProjectModalState::default();
    let tab = ImageTab::from_path_with_hash(
        crate::SCRATCH_IMAGE_ID,
        Path::new("C:/samples/solo.exe"),
        vect_project::ImageKind::Pe,
        [7; 32],
    );
    state.note_scratch(&tab);
    state.note_scratch(&tab);
    assert_eq!(state.registry.entries().len(), 1);
    assert_eq!(state.registry.entries()[0].meta.sha256, Some([7; 32]));
}

/// Перетаскивание мышью по кадрам (`egui-test-rig`): родной drag & drop
/// дерева и таблицы, правила хаба, подсветка цели, файлы из проводника.
mod dnd_ui {
    use super::*;
    use egui::{CursorIcon, Event, Modifiers};
    use egui_test_rig::{FrameOutput, Rig, ev};

    fn alpha() -> PathBuf {
        PathBuf::from("C:/p/Alpha.vectre")
    }
    fn bravo() -> PathBuf {
        PathBuf::from("C:/p/Bravo.vectre")
    }
    fn charlie() -> PathBuf {
        PathBuf::from("C:/p/Charlie.vectre")
    }

    /// Хаб: Alpha { one.dll } и Bravo { two.dll } прочитаны и раскрыты,
    /// Charlie свёрнут и не прочитан; в свободных — loose.exe.
    struct Hub {
        rig: Rig,
        settings: Settings,
        view: ViewState,
        unlocked: HashSet<u64>,
        state: ProjectModalState,
    }

    impl Hub {
        fn new() -> Self {
            let ctx = egui::Context::default();
            egui_icons::install(&ctx);
            let mut settings = Settings::default();
            settings.application.projects_dir =
                std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
            settings.application.recent_projects =
                [alpha(), bravo(), charlie()].iter().map(|p| p.display().to_string()).collect();
            let mut hub = Self {
                rig: Rig::with_context(ctx, [1100.0, 560.0]).warmed_up(),
                settings,
                view: ViewState::new(),
                unlocked: HashSet::new(),
                state: ProjectModalState::default(),
            };
            hub.frame(vec![]);
            let tab = |id, name: &str| {
                ImageTab::from_path_with_hash(
                    id,
                    &PathBuf::from(format!("C:/bin/{name}")),
                    vect_project::ImageKind::Pe,
                    [id as u8; 32],
                )
            };
            hub.state.set_peek(alpha(), SamplesPeek::Ready(vec![tab(1, "one.dll")]));
            hub.state.set_peek(bravo(), SamplesPeek::Ready(vec![tab(2, "two.dll")]));
            hub.state.expanded.insert(path_key(&alpha()));
            hub.state.expanded.insert(path_key(&bravo()));
            hub.state.expanded_gen += 1;
            hub.state.registry.add(FreeEntry {
                meta: SampleMeta::of_path(PathBuf::from("C:/free/loose.exe")),
                added: 1,
            });
            hub.frame(vec![]);
            hub
        }

        fn frame(&mut self, events: Vec<Event>) -> FrameOutput {
            let input = self.rig.input_at(Some(self.rig.time() + 1.0 / 60.0), events);
            self.run(input)
        }

        fn run(&mut self, input: egui::RawInput) -> FrameOutput {
            let env = HubEnv {
                settings: &self.settings,
                view: &self.view,
                unlocked: &self.unlocked,
                samples_dir: None,
            };
            let state = &mut self.state;
            self.rig.run(input, |ui| {
                let _ = show(ui, &vect_theme::NXT_DARK, Locale::En, &env, state);
            })
        }

        /// Середина строки с текстом `text` (первая ячейка).
        fn at(&mut self, text: &str) -> Pos2 {
            let out = self.frame(vec![]);
            let hit = out.find_text(text).unwrap_or_else(|| panic!("no row {text:?}"));
            hit.pos + Vec2::new(8.0, hit.galley.size().y / 2.0)
        }

        /// Нажать в `from` и увести указатель к `to` (за порог egui).
        fn drag_to(&mut self, from: Pos2, to: Pos2) -> FrameOutput {
            self.frame(ev::press(from, Modifiers::NONE));
            self.frame(vec![Event::PointerMoved(from + (to - from) * 0.5)]);
            self.frame(vec![Event::PointerMoved(to)]);
            self.frame(vec![Event::PointerMoved(to)])
        }

        fn release(&mut self, at: Pos2) -> FrameOutput {
            let out = self.frame(ev::release(at, Modifiers::NONE));
            self.frame(vec![]);
            out
        }

        fn ops(&self) -> Vec<Op> {
            self.state.plan.ops().iter().map(|(_, op)| op.clone()).collect()
        }
    }

    /// Отметки цели сброса в кадре: рамки цвета `color` толщины
    /// подсветки `egui-vtable`.
    fn drop_marks(out: &FrameOutput, color: egui::Color32) -> Vec<Rect> {
        out.rects()
            .into_iter()
            .filter(|r| r.stroke.color == color && r.stroke.width == 1.5)
            .map(|r| r.rect)
            .collect()
    }

    fn target_color() -> egui::Color32 {
        crate::theme::table_theme().drop_target
    }

    fn denied_color() -> egui::Color32 {
        crate::theme::table_theme().drop_denied
    }

    #[test]
    fn free_sample_dropped_on_a_project_row_is_attached_to_it() {
        let mut hub = Hub::new();
        let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
        let out = hub.drag_to(from, to);
        let drag = hub.state.drag.as_ref().expect("the widget started a drag");
        assert_eq!(drag.source, dnd::free_id());
        assert!(matches!(drag.items.as_slice(), [Item::Free { .. }]));
        assert_eq!(out.cursor_icon(), CursorIcon::Grabbing);
        let _ = hub.release(to);
        assert!(hub.state.drag.is_none());
        let ops = hub.ops();
        assert!(
            ops.iter().any(|op| matches!(op,
                Op::Attach { src: Src::Free, meta, to }
                    if same_path(to, &bravo()) && meta.path.ends_with("loose.exe"))),
            "{ops:?}"
        );
        assert!(
            hub.state.free_rows.iter().all(|r| !r.meta.path.ends_with("loose.exe")),
            "the attached sample leaves the free list"
        );
    }

    #[test]
    fn a_project_sample_dropped_on_another_project_or_on_its_sample_moves_there() {
        let mut hub = Hub::new();
        let (from, to) = (hub.at("one.dll"), hub.at("two.dll"));
        let _ = hub.drag_to(from, to);
        assert!(matches!(
            hub.state.drag.as_ref().map(|d| d.items.as_slice()),
            Some([Item::Stored { image_id: 1, .. }])
        ));
        let _ = hub.release(to);
        let ops = hub.ops();
        assert!(
            matches!(ops.as_slice(), [Op::Attach { src: Src::Stored { image_id: 1, project }, to, .. }]
                if same_path(project, &alpha()) && same_path(to, &bravo())),
            "a sample row stands for its project: {ops:?}"
        );
    }

    #[test]
    fn only_the_hovered_target_row_is_highlighted_not_the_panel() {
        let mut hub = Hub::new();
        let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
        let out = hub.drag_to(from, to);
        let found = drop_marks(&out, target_color());
        assert_eq!(found.len(), 1, "one target frame: {found:?}");
        let m = found[0];
        assert!(m.y_range().contains(to.y), "the frame sits on the hovered row: {m:?}");
        assert!(m.height() <= 24.0, "a row, not the whole panel: {m:?}");
        // Над другой строкой — рамка уходит за указателем.
        let alpha_row = hub.at("Alpha");
        let out = hub.frame(vec![Event::PointerMoved(alpha_row)]);
        let found = drop_marks(&out, target_color());
        assert_eq!(found.len(), 1);
        assert!(found[0].y_range().contains(alpha_row.y) && !found[0].y_range().contains(to.y));
        let _ = hub.release(alpha_row);
    }

    #[test]
    fn invalid_targets_are_rejected_with_no_drop() {
        let mut hub = Hub::new();
        // Свой проект: семпл уже там.
        let (from, own) = (hub.at("one.dll"), hub.at("Alpha"));
        let out = hub.drag_to(from, own);
        assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
        assert!(drop_marks(&out, target_color()).is_empty());
        let denied = drop_marks(&out, denied_color());
        assert!(denied.len() == 1 && denied[0].y_range().contains(own.y), "{denied:?}");
        // Непрочитанный (свёрнутый) проект — как и в меню «Перенести в».
        let unread = hub.at("Charlie");
        let out = hub.frame(vec![Event::PointerMoved(unread)]);
        assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
        let _ = hub.release(unread);
        assert!(hub.ops().is_empty(), "nothing staged: {:?}", hub.ops());

        // Свободный семпл на свободные — не цель.
        let (from, row) = (hub.at("loose.exe"), hub.at("loose.exe"));
        let other = row + Vec2::new(0.0, 60.0);
        let out = hub.drag_to(from, other);
        assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
        let _ = hub.release(other);
        assert!(hub.ops().is_empty(), "{:?}", hub.ops());
        // И в пустое место под ними — не цель: ни рамки цели (ни
        // виджета, ни своей), только отметка «нельзя».
        let (from, row) = (hub.at("loose.exe"), hub.at("loose.exe"));
        let empty = row + Vec2::new(0.0, 120.0);
        let out = hub.drag_to(from, empty);
        assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
        assert!(drop_marks(&out, target_color()).is_empty());
        assert_eq!(drop_marks(&out, denied_color()).len(), 1);
        let _ = hub.release(empty);
        assert!(hub.ops().is_empty(), "{:?}", hub.ops());
    }

    #[test]
    fn a_project_sample_dropped_on_the_free_list_is_detached() {
        let mut hub = Hub::new();
        let (from, row) = (hub.at("two.dll"), hub.at("loose.exe"));
        // Пустое место под строками — цель тоже (рамка списка).
        let empty = row + Vec2::new(0.0, 120.0);
        let out = hub.drag_to(from, empty);
        assert_eq!(out.cursor_icon(), CursorIcon::Grabbing);
        let found = drop_marks(&out, target_color());
        assert!(found.len() == 1 && found[0].contains(empty), "{found:?}");
        let _ = hub.release(empty);
        let ops = hub.ops();
        assert!(
            matches!(ops.as_slice(), [Op::Detach { image_id: 2, project, .. }]
                if same_path(project, &bravo())),
            "{ops:?}"
        );
    }

    /// RV-H 27: подпись у указателя рисует виджет-цель (`drag_label`,
    /// шрифт и цвета его темы), не хаб; вне обоих виджетов — короткая
    /// подсказка хаба тем же видом.
    #[test]
    fn the_drag_label_is_the_widgets_own() {
        let theme = crate::theme::table_theme();
        let mut hub = Hub::new();
        let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
        let out = hub.drag_to(from, to);
        let label = |out: &FrameOutput, text: &str| {
            let hits: Vec<_> = out.text_hits().into_iter().filter(|h| h.text == text).collect();
            assert_eq!(hits.len(), 1, "one label {text:?}: {:?}", out.texts());
            let hit = &hits[0];
            assert_eq!(hit.color, theme.fg, "the widget theme's text colour");
            assert_eq!(hit.galley.job.sections[0].format.font_id, theme.font_ui);
        };
        label(&out, "1 → “Bravo”");
        // Над списком свободных для свободного семпла — «нельзя» от
        // таблицы.
        let free_row = hub.at("loose.exe") + Vec2::new(0.0, 60.0);
        let out = hub.frame(vec![Event::PointerMoved(free_row)]);
        label(&out, "1 — cannot drop here");
        // Вне виджетов — подсказка хаба, `NoDrop`.
        let outside = Pos2::new(5.0, 555.0);
        let out = hub.frame(vec![Event::PointerMoved(outside)]);
        assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
        label(&out, "1 — cannot drop here");
        let _ = hub.release(outside);
        assert!(hub.ops().is_empty(), "{:?}", hub.ops());
    }

    /// RV-H 27: строки пересобираются и посреди перетаскивания (пришёл
    /// список семплов проекта): новая строка — уже цель, а сброс кладёт
    /// то, что взяли в начале, а не то, что теперь под старыми `NodeId`.
    #[test]
    fn rows_rebuilt_mid_drag_keep_the_dragged_samples() {
        let mut hub = Hub::new();
        let (from, to) = (hub.at("one.dll"), hub.at("Bravo"));
        let _ = hub.drag_to(from, to);
        let built = hub.state.built;
        let arena = hub.state.arena.instance_id();
        // Charlie read and expanded while the drag goes on; its rows
        // land above Bravo's, the node ids of the new arena differ.
        let three = ImageTab::from_path_with_hash(
            9,
            &PathBuf::from("C:/bin/three.dll"),
            vect_project::ImageKind::Pe,
            [9; 32],
        );
        hub.state.set_peek(charlie(), SamplesPeek::Ready(vec![three]));
        hub.state.expanded.insert(path_key(&charlie()));
        hub.state.expanded_gen += 1;
        let target = hub.at("three.dll");
        assert_ne!(hub.state.built, built, "rebuilt during the drag");
        assert_ne!(hub.state.arena.instance_id(), arena);
        assert!(
            matches!(
                hub.state.drag.as_ref().map(|d| d.items.as_slice()),
                Some([Item::Stored { image_id: 1, .. }])
            ),
            "the drag survives the rebuild"
        );
        // Its own row is still its own: no target there.
        let own = hub.at("one.dll");
        let out = hub.frame(vec![Event::PointerMoved(own)]);
        assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
        let out = hub.frame(vec![Event::PointerMoved(target)]);
        assert!(out.has_text("1 → “Charlie”"), "{:?}", out.texts());
        let _ = hub.release(target);
        let ops = hub.ops();
        assert!(
            matches!(ops.as_slice(), [Op::Attach { src: Src::Stored { image_id: 1, project }, to, .. }]
                if same_path(project, &alpha()) && same_path(to, &charlie())),
            "{ops:?}"
        );
    }

    #[test]
    fn escape_cancels_a_drag() {
        let mut hub = Hub::new();
        let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
        let _ = hub.drag_to(from, to);
        assert!(hub.state.drag.is_some());
        hub.frame(ev::key(egui::Key::Escape, Modifiers::NONE));
        hub.frame(vec![]);
        assert!(hub.state.drag.is_none());
        let _ = hub.release(to);
        assert!(hub.ops().is_empty(), "{:?}", hub.ops());
    }

    #[test]
    fn os_files_go_to_the_selected_project_or_to_the_free_list() {
        let mut hub = Hub::new();
        let bravo_row = hub.at("Bravo");
        hub.frame(ev::click(bravo_row, Modifiers::NONE));
        // Пока файлы несут над окном — строка состояния говорит куда.
        let mut input = hub.rig.input_at(Some(hub.rig.time() + 1.0 / 60.0), vec![]);
        input.hovered_files = vec![
            egui::HoveredFile { path: Some("C:/in/new.dll".into()), ..Default::default() },
            egui::HoveredFile { path: Some("C:/in/other.vectre".into()), ..Default::default() },
        ];
        let out = hub.run(input);
        assert!(out.has_text("1 → “Bravo”"), "{:?}", out.texts());

        hub.state.drop_files(vec!["C:/in/new.dll".into(), "C:/in/other.vectre".into()]);
        hub.frame(vec![]);
        let ops = hub.ops();
        assert!(
            matches!(ops.as_slice(), [Op::Attach { src: Src::File, meta, to }]
                if same_path(to, &bravo()) && meta.path.ends_with("new.dll")),
            "{ops:?}"
        );

        let free_row = hub.at("loose.exe");
        hub.frame(ev::click(free_row, Modifiers::NONE));
        hub.state.drop_files(vec!["C:/in/solo.exe".into()]);
        hub.frame(vec![]);
        assert!(
            matches!(hub.ops().last(), Some(Op::AddFree(m)) if m.path.ends_with("solo.exe")),
            "{:?}",
            hub.ops()
        );
    }
}
