//! MCP-1 (дизайн 2026-10-05 §4.4, «записи на месте»): запись агента выше
//! видимой области — новый заголовок функции (`make_function`), строки
//! комментария — вставляет строки над экраном; верхняя строка вида
//! остаётся той же (якорь адреса виджета переживает смену версии
//! документа), курсор — на своём адресе.

use std::collections::BTreeMap;

use egui_listing::{Line, LineBuilder, LineKind, ListingState};
use egui_test_rig::Rig;

use crate::listing_doc::{DocSection, ListingDoc};
use crate::listing_source::{DocSource, NameTips};

const TEXT: u64 = 0x1000_1000;

fn insn(addr: u64) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::Instruction)
        .address(addr)
        .segment(".text")
        .bytes(&[0x90])
        .mnemonic("nop");
    l
}

fn header(addr: u64, name: &str) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::FunctionHeader)
        .address(addr)
        .segment(".text")
        .comment(name);
    l
}

/// 400 инструкций по байту.
fn lines(extra_headers_above: usize) -> Vec<Line> {
    let mut out = Vec::new();
    for i in 0..400u64 {
        if (i as usize) < extra_headers_above * 10 && i % 10 == 0 {
            // Агент сделал функцией каждый десятый адрес в начале.
            out.push(header(TEXT + i, &format!("sub_{:X}", TEXT + i)));
            let mut c = Line::default();
            LineBuilder::new(&mut c).kind(LineKind::Comment).address(TEXT + i).comment("agent");
            out.push(c);
        }
        out.push(insn(TEXT + i));
    }
    out
}

fn doc() -> ListingDoc {
    let mut d = ListingDoc::new(
        vec![DocSection { name: ".text".into(), start: TEXT, end: TEXT + 400, executable: true }],
        "computing".into(),
    );
    d.insert_chunk(TEXT, lines(0), Vec::new());
    d
}

fn src<'a>(d: &'a ListingDoc, xrefs: &'a crate::listing_source::XrefCache) -> DocSource<'a> {
    DocSource {
        doc: d,
        functions: &[],
        names_version: 0,
        names: NameTips::default(),
        progress: None,
        xrefs,
        data_names: None,
        agent_marks: None,
        lane: None,
    }
}

#[test]
fn lines_inserted_above_the_view_do_not_move_it() {
    let mut d = doc();
    let rig = Rig::new(egui::vec2(1000.0, 600.0));
    let mut state = ListingState::default();
    let xrefs = BTreeMap::new();
    let frame = |d: &ListingDoc, state: &mut ListingState| {
        let s = src(d, &xrefs);
        let _ = rig.frame(Vec::new(), |ui| {
            let _ = super::show(ui, 1, 32, &s, state);
        });
    };
    frame(&d, &mut state);
    // Человек прокрутил к инструкции 250 и стоит на ней курсором.
    state.goto_address(TEXT + 250);
    frame(&d, &mut state);
    frame(&d, &mut state);
    let top = state.top_address.expect("a top line");
    let cursor = state.cursor_address();
    assert!(top > TEXT + 100, "scrolled down: {top:#x}");
    let first_line = state.visible_range().start;

    // Агент сделал функциями 20 адресов выше: 40 новых строк над экраном.
    d.insert_chunk(TEXT, lines(20), Vec::new());
    frame(&d, &mut state);
    frame(&d, &mut state);
    assert_eq!(state.top_address, Some(top), "the top line stays the same address");
    assert_eq!(state.cursor_address(), cursor, "the cursor stays on its address");
    assert_eq!(state.visible_range().start, first_line + 40, "the view moved with the content");
}
