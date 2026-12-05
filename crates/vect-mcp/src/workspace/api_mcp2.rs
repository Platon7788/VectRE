//! Асинхронный API инструментов MCP-2: знания образа с происхождением,
//! просьба закрыть образ и пауза автоанализа (только GUI-хост).

use super::*;

/// Почему действие GUI-хоста не исполнено (MCP-2).
#[derive(Debug, thiserror::Error)]
pub enum GuiActionFailure {
    /// Инструмент только GUI-хоста вызван у отдельного сервера.
    #[error("{0} exists only in the GUI host (MCP inside the VectRE GUI)")]
    NotGui(&'static str),
    /// Отказ GUI, видимый агенту как ответ с `is_error` (записи на паузе).
    #[error("{0}")]
    Refused(String),
    /// Ошибка аргумента.
    #[error("{0}")]
    Failed(String),
    /// Вкладки уже нет.
    #[error("{0}")]
    Gone(NoSuchImage),
    /// GUI не отвечает или закрывается.
    #[error("{0}")]
    Internal(String),
}

impl Workspace {
    /// Имена и комментарии образа в открытом проекте с происхождением:
    /// отдельный сервер — таблицы `.vectre` (`owners`), GUI-хост — то, что
    /// GUI опубликовал о вкладке. `Ok(None)` — проекта нет (или вкладка не в
    /// проекте GUI).
    pub async fn knowledge(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
    ) -> Result<Option<Arc<Knowledge>>, ProjectFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                let slot = Arc::clone(slot);
                tokio::task::spawn_blocking(move || {
                    let known = ws.headless().expect("headless backend").knowledge(&slot)?;
                    Ok(known.map(|mut k| {
                        // Wrapping RVA conversion can change the order of
                        // stored keys, even when the project rows were sorted.
                        k.names.sort_unstable_by_key(|item| item.addr);
                        k.comments.sort_unstable_by_key(|item| item.addr);
                        Arc::new(k)
                    }))
                })
                .await
                .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => Ok(slot.gui_tab().and_then(|t| g.knowledge(t.gui_id))),
        }
    }

    /// Опубликованный контекст GUI (`None` — отдельный сервер).
    #[must_use]
    pub fn gui_context(&self) -> Option<Arc<GuiContext>> {
        self.gui_backend().map(gui::Gui::context)
    }

    /// Команда GUI про вкладку слота (`close_request`, `analysis_control`):
    /// ответ GUI как есть, ошибки — [`GuiActionFailure`].
    pub async fn tab_command(
        &self,
        tool: &'static str,
        slot: &Arc<ImageSlot>,
        cmd: impl FnOnce(TabRef) -> AgentCmd,
    ) -> Result<AgentReply, GuiActionFailure> {
        let (Some(g), Some(tab)) = (self.gui_backend(), slot.gui_tab()) else {
            return Err(GuiActionFailure::NotGui(tool));
        };
        let reply = g
            .view_command(cmd(tab))
            .await
            .map_err(|e| GuiActionFailure::Internal(e.to_string()))?;
        match reply {
            AgentReply::Refused(text) => Err(GuiActionFailure::Refused(text)),
            AgentReply::Failed(text) => Err(GuiActionFailure::Failed(text)),
            AgentReply::Gone(TabGone::ProjectChanged) => {
                Err(GuiActionFailure::Gone(NoSuchImage::ProjectChanged(slot.id().to_owned())))
            }
            AgentReply::Gone(_) => {
                Err(GuiActionFailure::Gone(NoSuchImage::Closed(slot.id().to_owned())))
            }
            other => Ok(other),
        }
    }
}
