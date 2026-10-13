//! Актуализация открытых панелей без повторного нажатия X или движения мыши.

use super::App;

impl App {
    /// Только постановка задания: вычисления остаются на worker-потоке.
    /// Один вызов на кадр: в конце кадра окна (`shell`) либо в тике
    /// скрытого окна (`tick_background`).
    /// Одна пара (образ, адрес) обслуживает обе панели и дедуплицируется.
    pub(super) fn request_open_xrefs(&mut self) {
        let mut addresses = Vec::new();
        for (&image_id, tables) in &self.tables {
            for state in [&tables.listing, &tables.c_pane.state] {
                if matches!(state.xrefs_status(), Some(egui_listing::XrefStatus::Error(_))) {
                    continue;
                }
                if let Some(popup) = state.xrefs_popup() {
                    addresses.push((image_id, popup.addr));
                }
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        let mut waiting = false;
        for (image_id, addr) in addresses {
            waiting |= self.queue_xrefs(image_id, addr);
        }
        // Зовётся на каждый кадр: статус ожидания — только при переходе в
        // него, иначе он затирал бы каждый кадр любое другое сообщение.
        if waiting && !self.open_xrefs_waiting {
            self.view.set_status(Some(crate::view::ViewStatus::XrefsWaitDiscovery));
        }
        self.open_xrefs_waiting = waiting;
    }

    /// Ошибка остаётся видимой до Retry; никакого Ready-empty и горячего
    /// цикла повторных заданий на каждом кадре.
    pub(super) fn on_xrefs_failed(
        &mut self,
        image_id: u64,
        addr: u64,
        names_version: u64,
        request_id: u64,
        err: String,
    ) {
        if names_version != self.view.names_version(image_id)
            || self.xrefs_requested.get(&(image_id, addr)) != Some(&request_id)
        {
            return;
        }
        self.xrefs_requested.remove(&(image_id, addr));
        if let Some(tables) = self.tables.get_mut(&image_id) {
            for state in [&mut tables.listing, &mut tables.c_pane.state] {
                if let Some(token) = state.xrefs_request().filter(|t| t.address() == addr).cloned()
                {
                    let _ =
                        state.apply_xrefs_reply(&token, token.source_version(), Err(err.clone()));
                }
            }
        }
    }
}
