//! LST-2: двойной клик по комментарию `CODE XREF` у метки ведёт к месту
//! ссылки — виджет листинга идёт по ссылке токена комментария, как по
//! ссылке операнда.

use std::collections::BTreeMap;

use egui::epaint::text::cursor::CCursor;
use egui_listing::{Line, LineBuilder, LineKind, ListingState};
use egui_test_rig::{Rig, ev};

use crate::data_items::ItemComment;
use crate::line_build;
use crate::listing_doc::{DocSection, ListingDoc};
use crate::listing_source::{DocSource, NameTips};

const TEXT: u64 = 0x1000_1000;
const JMP: u64 = TEXT + 4;
const LABEL: u64 = TEXT + 0x40;

fn insn(addr: u64, bytes: &[u8], mnemonic: &str) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::Instruction)
        .address(addr)
        .segment(".text")
        .bytes(bytes)
        .mnemonic(mnemonic);
    l
}

/// Чанк: инструкции до перехода, сам `jmp` и метка с `CODE XREF`, ведущим
/// к нему, — далеко ниже, чтобы переход был заметен прокруткой.
fn doc() -> ListingDoc {
    let mut d = ListingDoc::new(
        vec![DocSection {
            name: ".text".into(),
            start: TEXT,
            end: TEXT + 0x1000,
            executable: true,
        }],
        "computing".into(),
    );
    let mut lines = vec![insn(TEXT, &[0x90; 4], "nop"), insn(JMP, &[0xEB, 0x3A], "jmp")];
    let mut at = JMP + 2;
    while at < LABEL {
        lines.push(insn(at, &[0x90], "nop"));
        at += 1;
    }
    let mut label = line_build::named_block_label(LABEL, "loc_10001040", ".text");
    let xref = ItemComment { text: "CODE XREF: sub_10001000+4\u{2191}j".into(), link: Some(JMP) };
    line_build::set_label_comment(&mut label, &xref);
    lines.push(label);
    lines.push(insn(LABEL, &[0xC3], "ret"));
    d.insert_chunk(TEXT, lines, Vec::new());
    d
}

#[test]
fn double_clicking_a_code_xref_comment_goes_to_the_jump() {
    let d = doc();
    let cache = BTreeMap::new();
    let src = DocSource {
        doc: &d,
        functions: &[],
        names_version: 0,
        names: NameTips::default(),
        progress: None,
        xrefs: &cache,
        data_names: None,
        agent_marks: None,
        lane: None,
    };
    let rig = Rig::new(egui::vec2(1000.0, 1600.0));
    let mut state = ListingState::default();
    let frame = |state: &mut ListingState, events| {
        let mut out = None;
        let shot = rig.frame(events, |ui| out = Some(super::show(ui, 1, 32, &src, state)));
        (shot, out.expect("the listing ran"))
    };
    let _ = frame(&mut state, Vec::new());
    let (shot, _) = frame(&mut state, Vec::new());
    let hit = shot
        .text_hits()
        .into_iter()
        .find(|h| h.text.contains("CODE XREF"))
        .expect("the xref comment is painted");
    let chars = hit.text[..hit.text.find("CODE XREF").unwrap()].chars().count();
    let r = hit.galley.pos_from_cursor(CCursor::new(chars + 3));
    let pos = hit.pos + r.center().to_vec2();
    let (_, out) = frame(&mut state, ev::double_click(pos, egui::Modifiers::NONE));
    assert_eq!(out.events.navigated, Some(JMP), "the comment's link is followed");
    assert_eq!(state.cursor_address(), Some(JMP));
}
