//! UI-5: окно «Кучи» у App — только у дампа, ответы пула, «где этот
//! адрес» о кучах и кнопка тоста.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::heaps_window::{HeapObject, HeapsData, HeapsReply, ObjectAnswer};
use crate::notice::{Notice, NoticeAction, Surface};

const BASE: u64 = 0x7FF6_1000_0000;

fn dump_app() -> (App, u64) {
    let mut app = shell_app();
    let id = crate::SCRATCH_IMAGE_ID;
    app.dump_meta.insert(id, vect_image::DumpMeta::default());
    (app, id)
}

fn walked(app: &mut App, id: u64) -> Arc<rdex::facts::DumpHeaps> {
    let heaps = Arc::new(crate::heaps_window::synthetic::heaps(BASE, 30));
    app.handle_msg(Msg::Heaps {
        image_id: id,
        walk: HeapsReply::Walked(Arc::clone(&heaps), Duration::from_millis(1)),
    });
    heaps
}

#[test]
fn the_heaps_window_opens_only_on_a_dump_tab() {
    let mut app = shell_app();
    assert!(!app.open_heaps_window(), "a PE tab has no heaps window");
    assert!(!app.heaps_window_open(crate::SCRATCH_IMAGE_ID));
    let (mut app, id) = dump_app();
    assert!(app.open_heaps_window());
    assert!(app.heaps_window_open(id));
}

#[test]
fn replies_land_in_the_tab_window_and_objects_only_when_asked() {
    let (mut app, id) = dump_app();
    let _ = walked(&mut app, id);
    assert!(app.tables[&id].heaps.data.heaps().is_some());
    let object = HeapObject { word: None, answer: ObjectAnswer::NoWord };
    app.handle_msg(Msg::HeapObject { image_id: id, addr: 0x10, object: object.clone() });
    assert!(app.tables[&id].heaps.objects.is_empty(), "an unasked answer is dropped");
    app.tables.get_mut(&id).unwrap().heaps.pending_objects.insert(0x10);
    app.handle_msg(Msg::HeapObject { image_id: id, addr: 0x10, object });
    assert!(app.tables[&id].heaps.objects.contains_key(&0x10));
    app.handle_msg(Msg::Heaps { image_id: id, walk: HeapsReply::Cancelled });
    assert!(matches!(app.tables[&id].heaps.data, HeapsData::Done(HeapsReply::Cancelled)));
}

#[test]
fn where_is_in_a_heap_block_offers_the_heaps_window_on_it() {
    let (mut app, id) = dump_app();
    // Не обойдено: ответ «обходятся», обход начат.
    let (text, block) = app.where_in_heaps(id, BASE + 0x1018).expect("a dump");
    assert!(text.contains("кучи ещё обходятся"), "{text}");
    assert_eq!(block, None);
    assert!(matches!(app.tables[&id].heaps.data, HeapsData::Walking { .. }));
    let heaps = walked(&mut app, id);
    let b = &heaps.heaps[0].blocks[0];
    let at = b.user_address.unwrap() + 4;
    let (text, block) = app.where_in_heaps(id, at).expect("a dump");
    assert!(text.contains("(занят), +0x4"), "{text}");
    assert_eq!(block, Some(at));
    let (text, _) = app.where_in_heaps(id, 0x10).unwrap();
    assert_eq!(text, "вне куч");
    let (text, _) = app.where_in_heaps(id, BASE + 0x40_0000).unwrap();
    assert!(text.contains("PE0145"), "a refused heap names its code: {text}");
    // Тост с кнопкой; кнопка открывает окно на блоке.
    let ctx = shell_ctx();
    app.post_where_is(&ctx, id, at, Surface::Hex);
    let notices = crate::notice::drain(&ctx);
    assert!(
        matches!(notices.as_slice(), [Notice::Offer { action: NoticeAction::OpenHeapBlock { addr, .. }, .. }] if *addr == at),
        "{notices:?}"
    );
    app.notice_action(NoticeAction::OpenHeapBlock { image_id: id, addr: at });
    assert!(app.heaps_window_open(id));
    assert_eq!(app.tables[&id].heaps.focus, Some(at));
    // У PE ответа о кучах нет.
    let mut pe = shell_app();
    assert!(pe.where_in_heaps(crate::SCRATCH_IMAGE_ID, at).is_none());
}
