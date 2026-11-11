//! Актуализация открытых списков перекрёстков (листинг, панель C) без
//! повторного нажатия X или движения мыши.

use super::App;

impl App {
    /// Только постановка задания: вычисления остаются на worker-потоке.
    /// Один вызов на кадр: в конце кадра окна (`shell`) либо в тике
    /// скрытого окна (`tick_background`).
    /// Одна пара (образ, адрес) обслуживает обе панели и дедуплицируется.
    pub(super) fn request_open_xrefs(&mut self) {
        let mut addresses = Vec::new();
        for (&image_id, tables) in &self.tables {
            let state = &tables.listing;
            if !matches!(state.xrefs_status(), Some(egui_listing::XrefStatus::Error(_)))
                && let Some(popup) = state.xrefs_popup()
            {
                addresses.push((image_id, popup.addr));
            }
            // Список перекрёстков панели C: отказ остаётся до нового `X`.
            if let Some(popup) = tables.c_pane.xrefs.as_ref().filter(|p| p.error.is_none()) {
                addresses.push((image_id, popup.addr));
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
            let state = &mut tables.listing;
            if let Some(token) = state.xrefs_request().filter(|t| t.address() == addr).cloned() {
                let _ = state.apply_xrefs_reply(&token, token.source_version(), Err(err.clone()));
            }
            if let Some(popup) = tables.c_pane.xrefs.as_mut().filter(|p| p.addr == addr) {
                popup.error = Some(err);
            }
        }
    }
}
