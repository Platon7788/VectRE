use egui_tabs::TabItem;
use egui_test_rig::{ModifierSync, Rig, ev};

use super::*;

fn item(kind: ImageKind, active: bool) -> SampleTabItem {
    SampleTabItem {
        image_id: 1,
        name: "L2.bin".into(),
        title: "L2.bin".into(),
        kind,
        tooltip: "/tmp/L2.bin".into(),
        unlocked: true,
        busy: None,
        dirty: false,
        agents: 0,
        agents_tip: String::new(),
        active,
    }
}

fn images(ids: &[u64]) -> Vec<ImageTab> {
    ids.iter()
        .map(|&image_id| {
            let name = format!("s{image_id}.bin");
            ImageTab::from_path(image_id, std::path::Path::new(&name), ImageKind::Pe)
        })
        .collect()
}

/// Полоса из вкладок `ids`, текущая — `current`, несохранённые — `dirty`.
fn strip(ids: &[u64], current: u64, dirty: &[u64]) -> SampleTabs {
    let mut tabs = SampleTabs::default();
    tabs.sync(
        &images(ids),
        Some(current),
        |_| None,
        &HashSet::new(),
        |_| None,
        |id| dirty.contains(&id),
    );
    tabs
}

fn rig() -> Rig {
    let rig = Rig::new([1000.0, 200.0]).sync_modifiers(ModifierSync::FromKeys);
    vect_theme::install_fonts(rig.ctx());
    vect_theme::apply(rig.ctx(), &vect_theme::NXT_DARK);
    rig
}

/// Кадр полосы с `events`; события полосы — в `out`.
fn show(rig: &Rig, tabs: &mut SampleTabs, events: Vec<egui::Event>) -> Vec<SampleTabEvent> {
    let mut got = Vec::new();
    rig.frame(events, |ui| got = tabs.render(ui, Locale::Ru));
    got
}

fn chord(key: egui::Key, modifiers: egui::Modifiers) -> Vec<egui::Event> {
    ev::key(key, modifiers)
}

/// T5: заголовок — чистое имя, тип — мягкий тег-бейдж: тёмная
/// полупрозрачная пилюля, текст — зелёный у активной, muted у прочих.
#[test]
fn the_kind_is_a_soft_badge_next_to_the_plain_name() {
    let it = item(ImageKind::Pe, true);
    assert_eq!(it.title(), "L2.bin");
    let b = it.badge().expect("kind badge");
    assert_eq!(b.text, "PE");
    assert_eq!(b.fill, crate::theme::tab_theme().tag_fill, "the tag fill of the tabs bridge");
    // UI-6: зелёный `ok`, поднятый до AA на теге поверх акцента — тон
    // зелёный (G — старший канал), контраст ≥ 4.5:1.
    let under = egui_mods_core::color::blend_opaque(crate::theme::accent(), b.fill);
    let c = egui_mods_core::color::contrast_ratio(b.text_color, under);
    assert!(c >= 4.5, "tag text {c:.2}:1");
    let [r, g, bl, _] = b.text_color.to_array();
    assert!(g > r && g > bl, "still green: {:?}", b.text_color);
    let b = item(ImageKind::Minidump, false).badge().expect("kind badge");
    assert_eq!(b.text, "DMP");
    let under = egui_mods_core::color::blend_opaque(crate::theme::accent(), b.fill);
    assert!(egui_mods_core::color::contrast_ratio(b.text_color, under) >= 4.5);
    // Без автоанализа точки нет; идёт — тёплая Warning.
    assert_eq!(it.status(), TabStatus::None);
    let busy = SampleTabItem { busy: Some((1, 2)), ..item(ImageKind::Pe, false) };
    assert_eq!(busy.status(), TabStatus::Warning);
}

/// UIA-3: несохранённое — точка `Dirty` (в слоте крестика); идущий
/// автоанализ важнее, его точка остаётся.
#[test]
fn unsaved_tabs_show_the_dirty_dot_unless_autoanalysis_runs() {
    let dirty = SampleTabItem { dirty: true, ..item(ImageKind::Pe, false) };
    assert_eq!(dirty.status(), TabStatus::Dirty);
    let both = SampleTabItem { busy: Some((1, 2)), ..dirty.clone() };
    assert_eq!(both.status(), TabStatus::Warning);
    let tabs = strip(&[7, 9], 7, &[9]);
    assert!(tabs.item(9).is_some_and(|t| t.dirty), "sync carries the App's unsaved state");
    assert!(tabs.item(7).is_some_and(|t| !t.dirty));
}

/// Все действия кадра доходят до App по порядку — не одно «главное».
#[test]
fn every_action_of_a_frame_becomes_an_event_in_order() {
    let tabs = strip(&[7, 9], 7, &[]);
    let t7 = tabs.by_iid[&7];
    let t9 = tabs.by_iid[&9];
    let got = tabs.events_of(&[
        TabAction::CloseRequested(t9),
        TabAction::Activated(t7),
        TabAction::Reordered(t9),
    ]);
    assert_eq!(
        got,
        [
            SampleTabEvent::CloseRequested(9),
            SampleTabEvent::Activate(7),
            SampleTabEvent::Reordered(vec![7, 9]),
        ]
    );
}

/// Вид — пресет `compact()` крейта целиком; поверх — только поведение.
#[test]
fn strip_config_is_compact_with_the_vectre_behaviour() {
    let c = &SampleTabs::default().ctl.config;
    let compact = TabControlConfig::compact();
    assert_eq!(c.fill, compact.fill);
    assert_eq!(c.accent_line, compact.accent_line);
    assert_eq!(c.tab_height, compact.tab_height);
    assert_eq!(c.skew_px, compact.skew_px);
    assert_eq!(c.overlap_px, compact.overlap_px);
    assert_eq!(c.title_font, compact.title_font);
    assert!(c.defer_close);
    assert!(c.drag_reorder, "tabs are reorderable (the crate default is off since ADOPT-3)");
    assert!(!c.close_on_hover_only, "cross on every tab");
    assert!(c.middle_click_close, "middle click → CloseRequested → our confirm");
    assert!(!c.pulse_status, "no 30 Hz repaint for the autoanalysis dot");
    assert!(c.keyboard_shortcuts, "Ctrl+Tab / Ctrl+W / Ctrl+1…9 without strip focus");
}

/// AccessKit-подписи полосы — на языке интерфейса.
#[test]
fn strip_labels_follow_the_interface_language() {
    let mut tabs = SampleTabs::default();
    tabs.set_locale(Locale::En);
    assert_eq!(tabs.ctl.config.close_label, "Close tab");
    assert_eq!(tabs.ctl.config.overflow_label, "All tabs");
    tabs.set_locale(Locale::Ru);
    assert_eq!(tabs.ctl.config.close_label, "Закрыть вкладку");
}

/// UIA-3: Ctrl+W, Ctrl+цифра, Ctrl+Tab — события полосы без её фокуса;
/// Ctrl+W идёт через `CloseRequested` (наш confirm), вкладка остаётся.
#[test]
fn tab_keys_activate_and_request_close_without_strip_focus() {
    let rig = rig();
    let mut tabs = strip(&[7, 9, 11], 7, &[]);
    let _ = show(&rig, &mut tabs, vec![]);
    let ctrl = egui::Modifiers::COMMAND;
    assert_eq!(show(&rig, &mut tabs, chord(egui::Key::Num2, ctrl)), [SampleTabEvent::Activate(9)]);
    assert_eq!(
        show(&rig, &mut tabs, chord(egui::Key::Num9, ctrl)),
        [SampleTabEvent::Activate(11)],
        "Ctrl+9 — the last tab"
    );
    assert_eq!(
        show(&rig, &mut tabs, chord(egui::Key::W, ctrl)),
        [SampleTabEvent::CloseRequested(11)]
    );
    assert!(tabs.item(11).is_some(), "the strip waits for our confirm");
    let got = show(&rig, &mut tabs, chord(egui::Key::Tab, egui::Modifiers::CTRL));
    assert_eq!(got.len(), 1, "Ctrl+Tab switches to the previous tab: {got:?}");
    assert!(matches!(got[0], SampleTabEvent::Activate(id) if id != 11), "{got:?}");
}

/// Ctrl+Alt+цифра — слот закладки листинга и hex: полоса её не берёт
/// (крейт сравнивает модификаторы без учёта лишнего Alt).
#[test]
fn ctrl_alt_digit_is_left_to_the_listing_bookmark_slots() {
    let rig = rig();
    let mut tabs = strip(&[7, 9], 7, &[]);
    let _ = show(&rig, &mut tabs, vec![]);
    let ctrl_alt = egui::Modifiers::COMMAND | egui::Modifiers::ALT;
    let mut left = false;
    rig.frame(chord(egui::Key::Num2, ctrl_alt), |ui| {
        assert!(tabs.render(ui, Locale::Ru).is_empty());
        left = ui.input_mut(|i| i.consume_key(ctrl_alt, egui::Key::Num2));
    });
    assert!(left, "the key is still there for the listing");
}

/// «Закрыть остальные» и «справа» — вкладки по порядку ленты, без
/// удаления (удаляет App после своего confirm).
#[test]
fn close_others_and_to_the_right_list_tabs_in_strip_order() {
    let tabs = strip(&[7, 9, 11, 13], 9, &[]);
    let t9 = tabs.by_iid[&9];
    assert_eq!(tabs.others(t9), [7, 11, 13]);
    assert_eq!(tabs.to_the_right(t9), [11, 13]);
    assert_eq!(tabs.to_the_right(tabs.by_iid[&13]), Vec::<u64>::new());
    assert_eq!(tabs.ctl.len(), 4, "nothing removed");
}

/// Правый клик по вкладке — меню; «Закрыть остальные» — одно событие со
/// списком, «Копировать путь» — путь этой вкладки, «Закрыть» — запрос
/// закрытия через наш confirm. Меню само не закрывает и не двигает вкладки.
#[test]
fn the_tab_menu_turns_items_into_events() {
    let rig = rig();
    let mut tabs = strip(&[7, 9, 11], 7, &[]);
    let out = rig.frame(vec![], |ui| {
        let _ = tabs.render(ui, Locale::Ru);
    });
    let tab = out.text_hits().into_iter().find(|h| h.text == "s9.bin").expect("tab s9 painted");
    let order =
        |tabs: &SampleTabs| tabs.ctl.order().filter_map(|t| tabs.iid(t)).collect::<Vec<_>>();
    let pick = |label: &str, tabs: &mut SampleTabs| {
        let mut got = show(&rig, tabs, ev::right_click(tab.pos, egui::Modifiers::NONE));
        let mut out = rig.frame(vec![], |ui| got.extend(tabs.render(ui, Locale::Ru)));
        for _ in 0..2 {
            out = rig.frame(vec![], |ui| got.extend(tabs.render(ui, Locale::Ru)));
        }
        let hits = out.text_hits();
        let Some(item) = hits.iter().find(|h| h.text == label).cloned() else {
            panic!("{label}: {:?}", hits.iter().map(|h| &h.text).collect::<Vec<_>>())
        };
        for e in ev::click(item.pos + egui::vec2(4.0, 4.0), egui::Modifiers::NONE) {
            got.extend(show(&rig, tabs, vec![e]));
        }
        // Указатель уходит с меню (иначе следующий правый клик «телепортом»
        // в другую точку крейт не узнаёт: наведение он берёт с прошлого кадра).
        got.extend(show(&rig, tabs, vec![egui::Event::PointerGone]));
        assert_eq!(order(tabs), [7, 9, 11], "{label}: the strip is unchanged");
        got
    };
    assert_eq!(
        pick(Locale::Ru.t(Key::TabMenuCloseOthers), &mut tabs),
        [SampleTabEvent::CloseMany(vec![7, 11])]
    );
    assert_eq!(pick(Locale::Ru.t(Key::TabMenuCopyPath), &mut tabs), [SampleTabEvent::CopyPath(9)]);
    assert_eq!(
        pick(Locale::Ru.t(Key::CloseTabConfirm), &mut tabs),
        [SampleTabEvent::CloseRequested(9)]
    );
}

/// ADOPT-2: the crate's menu gets `TabMenuInfo` — «Закрыть остальные» and
/// «справа» are off when there is nothing to close: a click on them is no
/// event (a single tab; the last tab for «справа»).
#[test]
fn the_tab_menu_disables_closing_when_there_is_nothing_to_close() {
    let rig = rig();
    let pick = |tabs: &mut SampleTabs, tab_text: &str, label: &str| {
        let out = rig.frame(vec![], |ui| {
            let _ = tabs.render(ui, Locale::Ru);
        });
        let tab = out.text_hits().into_iter().find(|h| h.text == tab_text).expect("tab painted");
        let mut got = show(&rig, tabs, ev::right_click(tab.pos, egui::Modifiers::NONE));
        let mut out = rig.frame(vec![], |ui| got.extend(tabs.render(ui, Locale::Ru)));
        for _ in 0..2 {
            out = rig.frame(vec![], |ui| got.extend(tabs.render(ui, Locale::Ru)));
        }
        let hits = out.text_hits();
        let item = hits.iter().find(|h| h.text == label).cloned().expect("the item is painted");
        for e in ev::click(item.pos + egui::vec2(4.0, 4.0), egui::Modifiers::NONE) {
            got.extend(show(&rig, tabs, vec![e]));
        }
        got.extend(show(
            &rig,
            tabs,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        ));
        got.extend(show(&rig, tabs, vec![egui::Event::PointerGone]));
        got
    };
    let mut one = strip(&[7], 7, &[]);
    assert_eq!(pick(&mut one, "s7.bin", Locale::Ru.t(Key::TabMenuCloseOthers)), []);
    let mut two = strip(&[7, 9], 7, &[]);
    assert_eq!(pick(&mut two, "s9.bin", Locale::Ru.t(Key::TabMenuCloseRight)), []);
    assert_eq!(
        pick(&mut two, "s9.bin", Locale::Ru.t(Key::TabMenuCloseOthers)),
        [SampleTabEvent::CloseMany(vec![7])],
        "with a tab to close the item works"
    );
}
