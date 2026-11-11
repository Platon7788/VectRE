//! Блок под таблицей (UI-5): состояние, размер, польз. диапазон,
//! доказательство, CRT debug, объект по RTTI и действия; копирование
//! выделенных строк таблицы с пределом UI-4.

use std::fmt::Write as _;

use egui::{RichText, Ui};
use egui_vtable::TableRowCtx;
use rdex::facts::{BlockState, Heap};
use vect_image::heap_words::{crt_use_word, proof_word};
use vect_image::width_bits;

use super::blocks::{BlockCtx, BlockIx, COLS, columns, state_text, where_text};
use super::{HeapObject, HeapsAction, HeapsFrame, HeapsWindow, ObjectAnswer, ObjectTier};
use crate::i18n::{Key, Locale};
use crate::notice::Surface;
use crate::overlay::Tip as _;
use crate::shell::format_va;
use crate::theme::{ink, muted, ok};
use crate::vtable::copy::bounded;

pub(super) fn detail(
    ui: &mut Ui,
    fr: &HeapsFrame<'_>,
    win: &mut HeapsWindow,
    heap: &Heap,
    actions: &mut Vec<HeapsAction>,
    cx: &BlockCtx<'_>,
    order: &[BlockIx],
) {
    let loc = fr.loc;
    let Some(b) = win.block.and_then(|i| heap.blocks.get(i as usize)) else {
        ui.label(RichText::new(loc.t(Key::HeapsPickBlock)).color(muted()));
        return;
    };
    let width = width_bits(heap.width) / 8;
    let title = loc.t(Key::HeapsBlockTitle).replace("{addr}", &format_va(b.address, fr.bits));
    let mut state = String::new();
    state_text(b.state, loc, &mut state);
    let mut where_ = String::new();
    where_text(b.origin, &mut where_);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(title).strong().color(ink()));
        ui.label(RichText::new(format!(
            "· {state} · {:#X} · {where_} · {} {}",
            b.block_size,
            loc.t(Key::HeapsDetailProof),
            proof_word(b.proof)
        )));
    });
    let user = match (b.user_address, b.user_size) {
        (Some(a), Some(s)) => loc.t(Key::HeapsDetailUser).replace(
            "{range}",
            &format!("{}..{} ({s:#X})", format_va(a, fr.bits), format_va(a + s, fr.bits)),
        ),
        (Some(a), None) => loc.t(Key::HeapsDetailUser).replace("{range}", &format_va(a, fr.bits)),
        _ => loc.t(Key::HeapsDetailNoUser).to_owned(),
    };
    ui.label(RichText::new(user).monospace());
    if let Some(c) = heap.crt_debug_block(b) {
        let text = loc
            .t(Key::HeapsDetailCrt)
            .replace("{use}", &crt_use_word(c.block_use))
            .replace("{req}", &c.request.to_string())
            .replace("{line}", &c.line.to_string());
        ui.label(RichText::new(text).color(muted()));
    }
    // Объект — только у занятого блока с доказанным польз. адресом.
    match (b.state, b.user_address) {
        (BlockState::Busy, Some(addr)) => match win.objects.get(&addr) {
            Some(o) => object_line(ui, loc, fr.bits, o),
            None => {
                if win.pending_objects.insert(addr) {
                    actions.push(HeapsAction::Object { addr, width });
                }
                ui.label(RichText::new(loc.t(Key::HeapsObjectPending)).color(muted()));
            }
        },
        _ => {
            ui.label(RichText::new(loc.t(Key::HeapsObjectNotBusy)).color(muted()));
        }
    }
    let start = b.user_address.unwrap_or(b.address);
    let len = b.user_size.unwrap_or(b.block_size).max(1);
    ui.horizontal(|ui| {
        if ui.button(loc.t(Key::HeapsActHex)).clicked() {
            actions.push(HeapsAction::Hex(start, len));
        }
        if ui.button(loc.t(Key::HeapsActListing)).clicked() {
            actions.push(HeapsAction::Listing(start));
        }
        if ui.button(loc.t(Key::HeapsActRefs)).tip(loc.t(Key::HeapsActRefsTip)).clicked() {
            actions.push(HeapsAction::Refs { addr: start, width });
        }
        if ui.button(loc.t(Key::HeapsActCopy)).clicked() {
            copy_rows(ui.ctx(), cx, order, win);
        }
    });
}

/// Строка объекта блока.
fn object_line(ui: &mut Ui, loc: Locale, bits: u32, o: &HeapObject) {
    let word = o.word.map_or_else(|| "—".to_owned(), |w| format_va(w, bits));
    let (text, color) = match &o.answer {
        ObjectAnswer::NoWord => (loc.t(Key::HeapsObjectNoWord).to_owned(), muted()),
        ObjectAnswer::NotInModule => {
            (loc.t(Key::HeapsObjectNotInModule).replace("{word}", &word), muted())
        }
        ObjectAnswer::NoTypes { module } => (
            loc.t(Key::HeapsObjectNoTypes).replace("{word}", &word).replace("{module}", module),
            muted(),
        ),
        ObjectAnswer::NotAVtable { module } => (
            loc.t(Key::HeapsObjectNotVtable).replace("{word}", &word).replace("{module}", module),
            muted(),
        ),
        ObjectAnswer::CensusNone => (loc.t(Key::HeapsObjectCensusNone).to_owned(), muted()),
        ObjectAnswer::Class { module, class, vtable, tier } => {
            let name = format!("{module}!{class}  (vftable {})", format_va(*vtable, bits));
            ui.label(
                RichText::new(loc.t(Key::HeapsObject).replace("{name}", &name))
                    .strong()
                    .color(ok()),
            );
            let proof = tier_text(loc, bits, tier);
            ui.label(RichText::new(proof).color(muted()));
            return;
        }
    };
    ui.label(RichText::new(text).color(color));
}

/// На чём стоит ответ о классе — словами интерфейса и rdex.
pub(crate) fn tier_text(loc: Locale, bits: u32, tier: &ObjectTier) -> String {
    match tier {
        ObjectTier::Vptr { complete: true } => loc.t(Key::HeapsTierVptr).to_owned(),
        ObjectTier::Vptr { complete: false } => loc.t(Key::HeapsTierVptrSub).to_owned(),
        ObjectTier::Census { start, tier, exactness, state, proofs, lifecycle } => {
            let mut life = String::new();
            if let Some(l) = lifecycle {
                let _ = write!(life, ", {}", loc.t(Key::HeapsLifecycle).replace("{l}", l));
            }
            let mut text = loc
                .t(Key::HeapsTierCensus)
                .replace("{tier}", tier)
                .replace("{exact}", exactness)
                .replace("{state}", state)
                .replace("{life}", &life)
                .replace("{proofs}", &proofs.join(", "));
            let _ = write!(text, " · @{}", format_va(*start, bits));
            text
        }
    }
}

/// Ctrl+C и «Копировать»: выделенные строки (без выделения — все показанные)
/// видимыми колонками TSV с заголовком; предел — UI-4 (вошло не всё —
/// начало и уведомление).
pub(super) fn copy_rows(
    ctx: &egui::Context,
    cx: &BlockCtx<'_>,
    order: &[BlockIx],
    win: &HeapsWindow,
) {
    let mut positions: Vec<usize> = win.table.selected().collect();
    positions.sort_unstable();
    if positions.is_empty() {
        positions = (0..order.len()).collect();
    }
    let cols = columns(cx.loc, cx.bits);
    let visible: Vec<usize> = (0..COLS).filter(|&c| !win.table.is_column_hidden(c)).collect();
    let header: Vec<&str> = visible.iter().map(|&c| cols[c].name.as_str()).collect();
    let rows = positions.iter().filter_map(|&p| order.get(p).copied());
    bounded(win.copy_limits, positions.len(), visible.len(), Some(&header), rows, |ix, c, out| {
        ix.cell(cx, visible[c], out);
    })
    .publish(ctx, Surface::Heaps);
}
