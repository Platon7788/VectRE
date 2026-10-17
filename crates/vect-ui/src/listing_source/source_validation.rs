//! Контракты адаптера: готовность, права правки, ревизии и завершение xref-панели.

use super::*;
use egui_listing::{Hint, Line, LineContext, ListingState, XrefAvailability, XrefStatus};

fn document() -> ListingDoc {
    ListingDoc::new(
        vec![crate::listing_doc::DocSection {
            name: ".text".into(),
            start: 0x1000,
            end: 0x2000,
            executable: true,
        }],
        "loading".into(),
    )
}

fn source<'a>(doc: &'a ListingDoc, xrefs: &'a XrefCache) -> DocSource<'a> {
    DocSource {
        doc,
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
fn only_ready_element_rows_own_editable_comments() {
    let mut doc = document();
    let cache = XrefCache::new();
    assert!(!source(&doc, &cache).can_edit_comment(0), "estimated loading VA is not an element");
    doc.mark_failed(0x1000, "failed");
    assert!(!source(&doc, &cache).can_edit_comment(0));
    let kinds = [
        LineKind::Instruction,
        LineKind::Data,
        LineKind::FunctionHeader,
        LineKind::BlockLabel,
        LineKind::Comment,
        LineKind::Blank,
        LineKind::Separator,
    ];
    let lines = kinds
        .into_iter()
        .map(|kind| {
            let mut line = Line::default();
            LineBuilder::new(&mut line).kind(kind).address(0x1000).comment("text");
            line
        })
        .collect();
    doc.insert_chunk(0x1000, lines, Vec::new());
    let src = source(&doc, &cache);
    for (index, kind) in kinds.into_iter().enumerate() {
        assert_eq!(
            src.can_edit_comment(index),
            matches!(kind, LineKind::Instruction | LineKind::Data),
            "{kind:?}"
        );
        assert_eq!(
            src.line_id(index),
            None,
            "same-VA metadata needs real identities, not VA aliases"
        );
        assert_eq!(src.row_revision(index), None);
    }
    assert!(!src.can_edit_comment(src.line_count()));
}

#[test]
fn ready_empty_is_distinct_from_pending_and_does_not_change_source_revision() {
    let doc = document();
    let mut cache = XrefCache::new();
    let before = source(&doc, &cache).version();
    assert_eq!(source(&doc, &cache).xrefs_availability(0x1000), XrefAvailability::Pending);
    cache.insert(0x1000, Xrefs::default());
    let src = source(&doc, &cache);
    assert_eq!(src.xrefs_availability(0x1000), XrefAvailability::Ready);
    assert_eq!(src.xrefs_availability(0x1001), XrefAvailability::Pending);
    assert_eq!(src.version(), before, "reply must not invalidate its own request");
    let mut to = Vec::new();
    let mut from = Vec::new();
    src.xrefs_to(0x1000, &mut to);
    src.xrefs_from(0x1000, &mut from);
    assert!(to.is_empty() && from.is_empty());
}

#[test]
fn hints_have_a_revision_independent_of_live_flashing() {
    let doc = document();
    let cache = XrefCache::new();
    let mut lane = LaneMarks { hints_version: 1, ..Default::default() };
    lane.hints.insert(0x1000, "first".into());
    let mut line = Line::default();
    LineBuilder::new(&mut line).address(0x1000);
    let ctx = LineContext { index: 0, prev: None, line: &line, next: None, token: None };
    let first = {
        let mut src = source(&doc, &cache);
        src.lane = Some(&lane);
        let mut hint = Hint::default();
        assert!(src.hint(&ctx, &mut hint));
        assert_eq!(hint.lines[0].text, "first");
        src.version()
    };
    lane.flashing.insert(0x1000, egui::Color32::RED);
    let mut src = source(&doc, &cache);
    src.lane = Some(&lane);
    assert_eq!(src.version(), first, "fresh gutter decoration is uncached");
    lane.hints.insert(0x1000, "second".into());
    lane.hints_version += 1;
    let mut src = source(&doc, &cache);
    src.lane = Some(&lane);
    let mut hint = Hint::default();
    assert!(src.hint(&ctx, &mut hint));
    assert_eq!(hint.lines[0].text, "second");
    assert_ne!(src.version(), first);
    let v = src.version();
    src.names.loc = crate::i18n::Locale::En;
    assert_ne!(src.version(), v);
    let v = src.version();
    src.names_version += 1;
    assert_ne!(src.version(), v, "partial discovery changes hint metadata");
}

#[test]
fn pending_refresh_keeps_old_results_and_ready_reply_is_one_shot() {
    let mut doc = document();
    let mut cache = XrefCache::new();
    let mut state = ListingState::new();
    let src = source(&doc, &cache);
    state.set_xrefs_ready(
        egui_listing::XrefPopup {
            addr: 0x1000,
            title: "title".into(),
            to: vec![egui_listing::Xref {
                addr: 0x1100,
                kind: egui_listing::XrefKind::Call,
                label: "old".into(),
            }],
            from: Vec::new(),
        },
        src.version(),
    );
    doc.mark_failed(0x1000, "new version");
    sync_xrefs(&mut state, &source(&doc, &cache));
    let token = state.xrefs_request().unwrap().clone();
    assert_eq!(state.xrefs_status(), Some(&XrefStatus::Loading));
    assert_eq!(state.xrefs_popup().unwrap().title, "title");
    assert_eq!(state.xrefs_popup().unwrap().to[0].label.as_str(), "old");
    sync_xrefs(&mut state, &source(&doc, &cache));
    assert_eq!(state.xrefs_request(), Some(&token), "idle Pending never replaces its token");
    cache.insert(0x1000, Xrefs::default());
    sync_xrefs(&mut state, &source(&doc, &cache));
    assert_eq!(state.xrefs_status(), Some(&XrefStatus::Ready));
    assert!(state.xrefs_request().is_none());
    assert!(state.xrefs_popup().unwrap().to.is_empty());
    sync_xrefs(&mut state, &source(&doc, &cache));
    assert_eq!(state.xrefs_status(), Some(&XrefStatus::Ready));
    assert!(state.xrefs_request().is_none());
}

struct ReplySource {
    version: std::cell::Cell<u64>,
    calls: std::cell::Cell<usize>,
    drift: bool,
}

impl ListingSource for ReplySource {
    fn line_count(&self) -> usize {
        0
    }
    fn build_line(&self, _: usize, _: &mut LineBuilder<'_>) {}
    fn find_by_address(&self, _: u64) -> Option<usize> {
        None
    }
    fn version(&self) -> u64 {
        self.version.get()
    }
    fn xrefs_availability(&self, _: u64) -> XrefAvailability {
        XrefAvailability::Ready
    }
    fn xrefs_to(&self, _: u64, out: &mut Vec<Xref>) {
        self.calls.set(self.calls.get() + 1);
        out.push(Xref {
            addr: self.version.get(),
            kind: egui_listing::XrefKind::Call,
            label: "reply".into(),
        });
        if self.drift {
            self.version.set(self.version.get() + 1);
        }
    }
    fn xrefs_from(&self, _: u64, _: &mut Vec<Xref>) {
        self.calls.set(self.calls.get() + 1);
    }
}

#[test]
fn ready_idle_never_clones_again_and_version_drift_cannot_publish_mixed_reply() {
    let mut state = ListingState::new();
    state.begin_xrefs_request(0x1000, "panel".into(), 0).unwrap();
    let src = ReplySource {
        version: std::cell::Cell::new(0),
        calls: std::cell::Cell::new(0),
        drift: false,
    };
    sync_xrefs(&mut state, &src);
    assert_eq!(src.calls.get(), 2);
    for _ in 0..20 {
        sync_xrefs(&mut state, &src);
    }
    assert_eq!(src.calls.get(), 2, "idle Ready is O(1), without section callbacks");
    src.version.set(7);
    sync_xrefs(&mut state, &src);
    assert_eq!(src.calls.get(), 4);
    assert_eq!(state.xrefs_popup().unwrap().to[0].addr, 7);
    let drifting = ReplySource {
        version: std::cell::Cell::new(9),
        calls: std::cell::Cell::new(0),
        drift: true,
    };
    sync_xrefs(&mut state, &drifting);
    assert_eq!(drifting.calls.get(), 1, "do not call second hook after a drift");
    assert_eq!(state.xrefs_status(), Some(&XrefStatus::Stale));
    assert_eq!(state.xrefs_popup().unwrap().to[0].addr, 7, "old complete result survives");
    assert!(state.xrefs_request().is_none());
}

#[test]
fn different_document_generations_cannot_alias_the_same_public_version() {
    let first = document();
    let second = document();
    let cache = XrefCache::new();
    assert_eq!(first.version(), second.version());
    assert_ne!(first.generation(), second.generation());
    assert_ne!(source(&first, &cache).version(), source(&second, &cache).version());
}

#[test]
fn adapter_restricts_unsupported_labels_but_preserves_function_refs_and_navigation() {
    use egui_listing::{EditableRole, LinkTarget, SymbolId, Token, TokenClass};
    let mut doc = document();
    let functions = [FunctionRow::folded(0x1000, 0x1000, Some("f"), None)];
    let mut reference = Line::default();
    LineBuilder::new(&mut reference)
        .address(0x1018)
        .symbol_ref("f", SymbolId(0x1000), Some(0x1000))
        .space()
        .label_ref("loc_1020", SymbolId(0x1020), 0x1020);
    // Неподдержанный Label в каждом поле обязан стать read-only через адаптер.
    let unsupported = || {
        Token::new("unsupported", TokenClass::Label)
            .with_symbol(SymbolId(0x1050))
            .with_editable(EditableRole::Label)
    };
    let all_positions = Line {
        kind: LineKind::Instruction,
        address: Some(0x1050),
        prefix: Some(unsupported()),
        mnemonic: Some(unsupported()),
        comment: Some(unsupported()),
        ..Default::default()
    };
    let lines = vec![
        crate::line_build::function_header(0x1000, "f", ".text", false),
        crate::line_build::named_block_label(0x1020, "loc_1020", ".text"),
        crate::line_build::labelled_bytes_row(0x1030, "aData", &[1], ".text", None),
        crate::line_build::struct_header(0x1040, "aStruct", "TYPE", ".text", None),
        reference,
        all_positions,
    ];
    assert!(
        lines[1..4]
            .iter()
            .all(|line| line.operands.iter().any(|token| token.editable == EditableRole::Label)),
        "raw builders remain generic"
    );
    doc.insert_chunk(0x1000, lines, Vec::new());
    let cache = XrefCache::new();
    let mut src = source(&doc, &cache);
    src.functions = &functions;
    for index in 0..6 {
        let mut line = Line::default();
        src.build_line(index, &mut LineBuilder::new(&mut line));
        for token in line
            .prefix
            .iter()
            .chain(line.mnemonic.iter())
            .chain(line.operands.iter())
            .chain(line.comment.iter())
            .filter(|token| token.symbol.is_some())
        {
            let expected = if token.symbol == Some(SymbolId(0x1000)) {
                EditableRole::Label
            } else {
                EditableRole::None
            };
            assert_eq!(token.editable, expected);
        }
        if index == 4 {
            let block =
                line.operands.iter().find(|token| token.symbol == Some(SymbolId(0x1020))).unwrap();
            assert_eq!(block.link, Some(LinkTarget::Address(0x1020)));
            assert_eq!(block.text.as_str(), "loc_1020");
        }
    }
    // Реальный N не открывает неподдержанный editor, а функция остаётся editable.
    let rig = egui_test_rig::Rig::new([800.0, 600.0]);
    let id = egui::Id::unique("rename-policy");
    let mut state = ListingState::new();
    // ADOPT-3: правка у крейта — opt-in, как в нашем конфиге листинга.
    let cfg = egui_listing::ListingConfig { editable: true, ..Default::default() };
    rig.frame(vec![], |ui| {
        egui_listing::listing(
            ui,
            id,
            &src,
            &cfg,
            &egui_listing::ListingTheme::default(),
            &egui_listing::KeyMap::default(),
            &mut state,
        );
    });
    state.scroll_to_line(1);
    rig.ctx().memory_mut(|memory| memory.request_focus(id));
    rig.frame(egui_test_rig::ev::key(egui::Key::N, egui::Modifiers::NONE), |ui| {
        egui_listing::listing(
            ui,
            id,
            &src,
            &cfg,
            &egui_listing::ListingTheme::default(),
            &egui_listing::KeyMap::default(),
            &mut state,
        );
    });
    assert!(state.edit_context().is_none());
    state.scroll_to_line(0);
    rig.ctx().memory_mut(|memory| memory.request_focus(id));
    rig.frame(egui_test_rig::ev::key(egui::Key::N, egui::Modifiers::NONE), |ui| {
        egui_listing::listing(
            ui,
            id,
            &src,
            &cfg,
            &egui_listing::ListingTheme::default(),
            &egui_listing::KeyMap::default(),
            &mut state,
        );
    });
    assert_eq!(state.edit_context().unwrap().symbol, Some(SymbolId(0x1000)));
}
