//! Only the local human dialog can start a proposed MCP call.

use super::{App, Convention, Dialog, Emulation, RequestedLimits, Target, abi_default};
use crate::i18n::{Key, Locale};
use std::fmt::Write as _;
use std::sync::Arc;
use vect_image::emulate::Argument;
use vect_mcp::{EmulationProposal, TabRef};

pub(super) struct Pending {
    pub(super) target: Target,
    pub(super) epoch: u64,
    pub(super) proposal: Arc<EmulationProposal>,
}

impl App {
    /// Queue a review only. Never invoke Remu on the MCP delivery path.
    pub(in crate::app) fn offer_emulation(
        &mut self,
        tab: TabRef,
        proposal: Arc<EmulationProposal>,
    ) -> bool {
        let entry = proposal.request().entry;
        if self.image_epoch.get(&tab.gui_id).copied() != Some(tab.epoch)
            || !matches!(self.view.functions_of(tab.gui_id), Some(crate::view::LoadState::Ready(rows))
                if rows.binary_search_by_key(&entry, |row| row.addr).is_ok())
        {
            return false;
        }
        let Some(target) = self.emulation_target(tab.gui_id, entry) else { return false };
        self.emulation.offer(target, tab.epoch, proposal)
    }

    pub(in crate::app) fn show_emulation_banner(&mut self, ui: &mut egui::Ui) {
        let Some(pending) = &self.emulation.pending else { return };
        let t = &pending.target;
        let current = self.image_epoch.get(&t.id).copied() == Some(pending.epoch)
            && self.emulation_image(t.id, t.entry).is_some_and(|img| Arc::ptr_eq(img, &t.image));
        if !current || !pending.proposal.is_pending() {
            self.emulation.expire_pending();
            return;
        }
        let loc = self.locale();
        let text = loc
            .t(Key::EmulateAgentOffer)
            .replace("{agent}", pending.proposal.origin())
            .replace("{address}", &format!("{:#x}", t.entry));
        let can_review = self.emulation.dialog.is_none() && self.emulation.inflight.is_none();
        let mut review = false;
        let mut decline = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(text);
            ui.label(t.scope_label(loc));
            review =
                ui.add_enabled(can_review, egui::Button::new(loc.t(Key::EmulateReview))).clicked();
            decline = ui.button(loc.t(Key::EmulateDecline)).clicked();
        });
        if review {
            self.emulation.review_pending();
        } else if decline && let Some(pending) = self.emulation.pending.take() {
            pending.proposal.decline();
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
        }
    }
}

impl Emulation {
    pub(super) fn offer(
        &mut self,
        target: Target,
        epoch: u64,
        proposal: Arc<EmulationProposal>,
    ) -> bool {
        if self.pending.is_some() || !proposal.is_pending() {
            return false;
        }
        self.pending = Some(Pending { target, epoch, proposal });
        true
    }

    pub(super) fn review_pending(&mut self) {
        if self.dialog.is_some() || self.inflight.is_some() {
            return;
        }
        let Some(pending) = self.pending.take() else { return };
        if !pending.proposal.is_pending() {
            return;
        }
        let abi = pending.proposal.request().abi.unwrap_or_else(|| abi_default(&pending.target));
        self.dialog = Some(Dialog {
            target: pending.target,
            abi,
            steps: pending.proposal.limits().instructions(),
            arguments: String::new(),
            invalid: None,
            result: None,
            proposal: Some((pending.epoch, pending.proposal)),
            budget: RequestedLimits::default(),
        });
    }

    pub(super) fn expire_pending(&mut self) {
        if let Some(pending) = self.pending.take() {
            pending.proposal.expire();
        }
    }
}

pub(super) fn show_proposal(
    ui: &mut egui::Ui,
    loc: Locale,
    proposal: &EmulationProposal,
    abi: Convention,
) {
    let b = proposal.limits();
    ui.label(
        loc.t(Key::EmulateAgentOffer)
            .replace("{agent}", proposal.origin())
            .replace("{address}", &format!("{:#x}", proposal.request().entry)),
    );
    ui.monospace(
        loc.t(Key::EmulateBudgetSummary)
            .replace("{steps}", &b.instructions().to_string())
            .replace("{wall}", &b.wall_ms().to_string())
            .replace("{calls}", &b.api_calls().to_string())
            .replace("{bytes}", &b.host_payload_bytes().to_string()),
    );
    ui.label(format!("{}: {abi:?}", loc.t(Key::EmulateAbi)));
    egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
        for (i, argument) in proposal.request().args.iter().enumerate() {
            let mut shown = format!("{}: ", i + 1);
            match argument {
                Argument::Word(word) => {
                    let _ = write!(shown, "{word:#x}");
                }
                Argument::Out(bytes) => {
                    let _ = write!(shown, "out:{bytes}");
                }
                Argument::Buffer(bytes) => {
                    let _ = write!(shown, "hex[{}]", bytes.len());
                    ui.collapsing(shown, |ui| show_argument_bytes(ui, i, bytes));
                    continue;
                }
            }
            ui.monospace(shown);
        }
    });
}

/// Show the entire proposed input without laying out a large buffer at once.
fn show_argument_bytes(ui: &mut egui::Ui, i: usize, bytes: &[u8]) {
    let rows = bytes.chunks(16);
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    egui::ScrollArea::vertical().id_salt(("emulate-input", i)).max_height(130.0).show_rows(
        ui,
        row_height,
        rows.len(),
        |ui, range| {
            for (row, chunk) in rows.enumerate().skip(range.start).take(range.len()) {
                let mut line = format!("{:04x}: ", row * 16);
                for byte in chunk {
                    let _ = write!(line, "{byte:02x} ");
                }
                ui.monospace(line);
            }
        },
    );
}
