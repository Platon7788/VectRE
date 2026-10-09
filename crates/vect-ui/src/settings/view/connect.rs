//! MCP-1: «Подключить агента» (Настройки → MCP) — одна готовая команда и
//! проверка, вместо поисков конфига агентом.
//!
//! - **stdio** (рекомендуется): `claude mcp add … vectre -- <vectre-mcp> --stdio
//!   --name <агент>` — один сервер на оба случая: при включённом «MCP в
//!   GUI» мост присоединяется к этому окну, без GUI работает сам;
//! - **HTTP с ключом**: именованный ключ в `credentials.json` (секрет
//!   показывается один раз), команда — в буфер обмена; ключ — имя агента в
//!   журнале и происхождении правок, удалить — отозвать;
//! - **«Проверить подключение»** — то же, что `vectre-mcp --check`, из
//!   процесса GUI (на своём потоке, окно не ждёт).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use egui::{FontId, RichText, TextEdit, Ui};
use vect_theme::Tokens;

use super::McpPanel;
use crate::i18n::Key;
use crate::settings::model::Settings;

/// Состояние раздела между кадрами (живёт в `App`).
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectState {
    /// Имя агента для команды и ключа.
    pub(crate) agent_name: String,
    /// Только что созданный ключ: имя и команда с секретом (показ один раз).
    pub(crate) created: Option<(String, String)>,
    /// Текст отказа создания/удаления ключа.
    pub(crate) error: Option<String>,
    /// Итог проверки (пишет поток проверки); `None` — не проверяли.
    pub(crate) check: Arc<Mutex<Option<String>>>,
}

/// `vectre-mcp[.exe]` рядом с `vect-ui` — его и запускает клиент.
fn bridge_exe() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let exe = dir.join(if cfg!(windows) { "vectre-mcp.exe" } else { "vectre-mcp" });
    exe.is_file().then_some(exe)
}

/// Имя агента для команды: введённое или `vectre-agent`.
fn agent_or_default(name: &str) -> String {
    let n = name.trim();
    if vect_mcp::credentials::valid_name(n) { n.to_owned() } else { "vectre-agent".to_owned() }
}

/// Команда Claude Code для моста stdio.
#[must_use]
pub(crate) fn stdio_command(exe: &Path, agent: &str) -> String {
    format!("claude mcp add --scope user vectre -- \"{}\" --stdio --name {agent}", exe.display())
}

/// Команда Claude Code для GUI-хоста по HTTP с ключом.
#[must_use]
pub(crate) fn http_command(port: u16, secret: &str) -> String {
    format!(
        "claude mcp add --transport http --scope user vectre-gui http://127.0.0.1:{port}/mcp \
         --header \"Authorization: Bearer {secret}\""
    )
}

/// Раздел (см. модуль).
pub(crate) fn show_connect(ui: &mut Ui, tokens: &Tokens, settings: &Settings, mcp: &mut McpPanel) {
    let loc = settings.application.language;
    let st = &mut mcp.connect;
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpConnectTitle))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpConnectHint))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(loc.t(Key::SettingsMcpAgentName));
        ui.add(
            TextEdit::singleline(&mut st.agent_name).desired_width(180.0).hint_text("claude-revr"),
        );
    });
    let agent = agent_or_default(&st.agent_name);
    ui.add_space(4.0);
    match bridge_exe() {
        Some(exe) => {
            let cmd = stdio_command(&exe, &agent);
            ui.label(
                RichText::new(&cmd).font(FontId::monospace(11.0)).color(tokens.ink.to_color32()),
            );
            if ui.button(loc.t(Key::SettingsMcpCopyStdio)).clicked() {
                ui.ctx().copy_text(cmd);
            }
        }
        None => {
            ui.label(
                RichText::new(loc.t(Key::SettingsMcpNoBridge))
                    .font(FontId::proportional(11.0))
                    .color(tokens.warn.to_color32()),
            );
        }
    }
    ui.add_space(6.0);
    if let Some(path) = &mcp.credentials {
        let keys = vect_mcp::credentials::Credentials::load(path);
        if ui.button(loc.t(Key::SettingsMcpCreateKeyButton)).clicked() {
            match keys.add(&agent) {
                Ok(secret) => {
                    let cmd = http_command(settings.mcp.gui_port, &secret);
                    ui.ctx().copy_text(cmd.clone());
                    st.created = Some((agent.clone(), cmd));
                    st.error = None;
                    // Хост перечитает ключи при перезапуске — сейчас же.
                    mcp.restart = true;
                }
                Err(e) => st.error = Some(e.to_string()),
            }
        }
        if let Some((name, cmd)) = &st.created {
            ui.label(
                RichText::new(loc.t(Key::SettingsMcpKeyShown).replace("{name}", name))
                    .color(tokens.ok.to_color32()),
            );
            ui.add(
                egui::Label::new(RichText::new(cmd).font(FontId::monospace(11.0))).selectable(true),
            );
        }
        if let Some(err) = &st.error {
            ui.label(RichText::new(err).color(tokens.danger.to_color32()));
        }
        ui.add_space(4.0);
        ui.label(RichText::new(loc.t(Key::SettingsMcpKeys)).color(tokens.ink_dim.to_color32()));
        let list = keys.list();
        if list.is_empty() {
            ui.label(RichText::new(loc.t(Key::SettingsMcpNoKeys)).color(tokens.muted.to_color32()));
        }
        for k in list {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&k.name).monospace());
                let used = k.last_used.map_or_else(|| "—".to_owned(), |t| t.to_string());
                ui.label(
                    RichText::new(format!("last used {used}"))
                        .size(11.0)
                        .color(tokens.muted.to_color32()),
                );
                if ui.small_button(loc.t(Key::SettingsMcpKeyRemove)).clicked() {
                    match keys.remove(&k.name) {
                        Ok(_) => mcp.restart = true,
                        Err(e) => st.error = Some(e.to_string()),
                    }
                }
            });
        }
    }
    ui.add_space(6.0);
    if ui.button(loc.t(Key::SettingsMcpCheck)).clicked() {
        let slot = Arc::clone(&st.check);
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some("…".to_owned());
        let discovery = mcp.discovery.clone();
        let ctx = ui.ctx().clone();
        let spawned =
            std::thread::Builder::new().name("vect-mcp-check".to_owned()).spawn(move || {
                let text = match tokio::runtime::Builder::new_current_thread().enable_all().build()
                {
                    Ok(rt) => rt.block_on(vect_mcp::check::run(discovery.as_deref())).text,
                    Err(e) => format!("the check runtime: {e}"),
                };
                *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(text);
                ctx.request_repaint();
            });
        if let Err(e) = spawned {
            st.error = Some(format!("the check thread: {e}"));
        }
    }
    if let Some(text) = st.check.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
        ui.add(
            egui::Label::new(RichText::new(text).font(FontId::monospace(11.0))).selectable(true),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commands_name_the_agent_and_the_port() {
        let exe = Path::new(r"C:\VectRE\vectre-mcp.exe");
        assert_eq!(
            stdio_command(exe, "claude-revr"),
            r#"claude mcp add --scope user vectre -- "C:\VectRE\vectre-mcp.exe" --stdio --name claude-revr"#
        );
        assert!(
            http_command(7392, "s3").ends_with(r#"7392/mcp --header "Authorization: Bearer s3""#)
        );
        assert_eq!(agent_or_default(" bad name "), "vectre-agent");
        assert_eq!(agent_or_default("revr"), "revr");
    }
}
