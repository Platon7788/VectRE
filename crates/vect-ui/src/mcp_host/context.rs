//! Опубликованный контекст GUI для агента (спек MG §7): что видит
//! пользователь — вкладки, проект, текущая вкладка, функция, курсор — и
//! overlay имён по вкладке.
//!
//! Пишет только UI-поток (`App`, раз на кадр и только при изменении ключа),
//! читают потоки tokio GUI-хоста — без ожидания UI: чтение — клон `Arc`.
//! Ожидание новой версии (`gui_context` с `since`, MG-5) — `watch`.
//! Overlay публикуется отдельно от контекста: он большой, а меняется только
//! со сменой версии имён образа.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use tokio::sync::watch;
use vect_mcp::GuiContext;

/// Overlay имён вкладки (ключ — annotation key проекта).
pub(crate) type Overlay = Arc<BTreeMap<u64, String>>;

/// Ячейка контекста (см. модуль).
pub(crate) struct ContextCell {
    ctx: watch::Sender<Arc<GuiContext>>,
    /// Overlay по `gui_id` вкладки проекта и версия имён, из которой он
    /// собран.
    overlays: RwLock<HashMap<u64, (u64, Overlay)>>,
    /// MCP-2: знания вкладки проекта с происхождением (`comments`, `names`).
    knowledge: RwLock<HashMap<u64, Arc<vect_mcp::Knowledge>>>,
}

impl Default for ContextCell {
    fn default() -> Self {
        Self {
            ctx: watch::Sender::new(Arc::default()),
            overlays: RwLock::default(),
            knowledge: RwLock::default(),
        }
    }
}

impl ContextCell {
    /// Опубликовать `ctx` со следующей версией (и следующей версией вида,
    /// если пользователь перешёл — [`GuiContext::stamp`]).
    pub(crate) fn publish(&self, mut ctx: GuiContext) {
        ctx.stamp(&self.ctx.borrow());
        self.ctx.send_replace(Arc::new(ctx));
    }

    pub(crate) fn current(&self) -> Arc<GuiContext> {
        Arc::clone(&self.ctx.borrow())
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<GuiContext>> {
        self.ctx.subscribe()
    }

    /// Версия имён, из которой собран опубликованный overlay вкладки.
    pub(crate) fn overlay_version(&self, gui_id: u64) -> Option<u64> {
        self.overlays.read().unwrap_or_else(PoisonError::into_inner).get(&gui_id).map(|(v, _)| *v)
    }

    pub(crate) fn set_overlay(&self, gui_id: u64, version: u64, overlay: Overlay) {
        self.overlays
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(gui_id, (version, overlay));
    }

    /// Оставить overlay только вкладкам, для которых `keep` — `true`.
    pub(crate) fn retain_overlays(&self, mut keep: impl FnMut(u64) -> bool) {
        self.overlays.write().unwrap_or_else(PoisonError::into_inner).retain(|id, _| keep(*id));
    }

    pub(crate) fn set_knowledge(&self, gui_id: u64, k: Arc<vect_mcp::Knowledge>) {
        self.knowledge.write().unwrap_or_else(PoisonError::into_inner).insert(gui_id, k);
    }

    pub(crate) fn retain_knowledge(&self, mut keep: impl FnMut(u64) -> bool) {
        self.knowledge.write().unwrap_or_else(PoisonError::into_inner).retain(|id, _| keep(*id));
    }

    pub(crate) fn knowledge(&self, gui_id: u64) -> Option<Arc<vect_mcp::Knowledge>> {
        self.knowledge.read().unwrap_or_else(PoisonError::into_inner).get(&gui_id).cloned()
    }

    pub(crate) fn overlay(&self, gui_id: u64) -> Option<Overlay> {
        self.overlays
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&gui_id)
            .map(|(_, o)| Arc::clone(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_publication_bumps_the_version_and_wakes_a_waiter() {
        let cell = ContextCell::default();
        let mut rx = cell.subscribe();
        assert_eq!(cell.current().version, 0);
        cell.publish(GuiContext::default());
        assert_eq!(cell.current().version, 1);
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        cell.publish(GuiContext { version: 99, ..GuiContext::default() });
        assert_eq!(cell.current().version, 2, "the cell owns the version");
        assert_eq!(cell.current().view_version, 0, "nobody moved");
        let view = vect_mcp::CurrentView {
            gui_id: 1,
            function: None,
            cursor: Some(0x10),
            highlighted: Vec::new(),
        };
        cell.publish(GuiContext { current: Some(view), ..GuiContext::default() });
        assert_eq!((cell.current().version, cell.current().view_version), (3, 1));
    }

    #[test]
    fn overlays_are_per_tab_and_retained_by_the_caller() {
        let cell = ContextCell::default();
        cell.set_overlay(1, 3, Arc::new(BTreeMap::from([(0x10, "a".to_owned())])));
        cell.set_overlay(2, 1, Arc::default());
        assert_eq!(cell.overlay_version(1), Some(3));
        assert_eq!(cell.overlay(1).unwrap().get(&0x10).map(String::as_str), Some("a"));
        cell.retain_overlays(|id| id == 2);
        assert!(cell.overlay(1).is_none());
        assert!(cell.overlay(2).is_some());
    }
}
