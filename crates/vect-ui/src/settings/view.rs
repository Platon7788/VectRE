//! Settings window body: tabbed Program / Projects / MCP. The frame — title
//! bar with the gear, close cross, resize handles — is the `egui-window`
//! tool window the caller wraps it in (`app/tool_windows.rs::show_settings`).

mod connect;
mod listing;
mod memory;
pub(crate) mod places;

pub(crate) use connect::ConnectState;

pub(crate) use memory::ceiling_of;

use std::path::Path;

use egui::{FontId, Frame, Margin, RichText, TextEdit, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::mcp_host::HostStatus;
use crate::nav::NavVisibility;
use crate::settings::model::{Settings, WritePolicy};

/// Window size on first open — one tab of content at a time; the user may
/// resize it within `MIN_SIZE..=MAX_SIZE`, and the window remembers that.
pub(crate) const SIZE: [f32; 2] = [600.0, 480.0];
pub(crate) const MIN_SIZE: [f32; 2] = [420.0, 320.0];
pub(crate) const MAX_SIZE: [f32; 2] = [1000.0, 900.0];
const _: () = assert!(MIN_SIZE[0] <= SIZE[0] && SIZE[0] <= MAX_SIZE[0]);
const _: () = assert!(MIN_SIZE[1] <= SIZE[1] && SIZE[1] <= MAX_SIZE[1]);

/// Which settings page is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    Program,
    Projects,
    Mcp,
}

/// GUI-хост MCP на вкладке «MCP»: состояние — вход, «показать токен» —
/// состояние окна, «Перезапустить» — выход.
#[derive(Debug, Clone)]
pub(crate) struct McpPanel {
    pub(crate) status: HostStatus,
    pub(crate) show_token: bool,
    /// Нажато «Перезапустить».
    pub(crate) restart: bool,
    /// MCP-1: «Подключить агента» — состояние между кадрами.
    pub(crate) connect: ConnectState,
    /// MCP-1: файл ключей агентов и файл обнаружения GUI (`None` — нет).
    pub(crate) credentials: Option<std::path::PathBuf>,
    pub(crate) discovery: Option<std::path::PathBuf>,
}

/// Draw the settings form. Returns `true` if any value changed this frame.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    settings: &mut Settings,
    tab: &mut SettingsTab,
    mcp: &mut McpPanel,
) -> bool {
    let mut changed = false;
    Frame::NONE.inner_margin(Margin::symmetric(24, 16)).show(ui, |ui| {
        let loc = settings.application.language;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for (which, key) in [
                (SettingsTab::Program, Key::SettingsTabProgram),
                (SettingsTab::Projects, Key::SettingsTabProjects),
                (SettingsTab::Mcp, Key::SettingsMcp),
            ] {
                let on = *tab == which;
                let text = RichText::new(loc.t(key)).size(13.0);
                let resp = ui.selectable_label(on, text);
                if resp.clicked() {
                    *tab = which;
                }
            }
        });
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(12.0);

        match *tab {
            SettingsTab::Program => {
                if show_program_tab(ui, tokens, settings) {
                    changed = true;
                }
            }
            SettingsTab::Projects => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    places::show_places(ui, tokens, settings);
                    ui.add_space(16.0);
                    if show_projects_tab(ui, tokens, settings) {
                        changed = true;
                    }
                });
            }
            SettingsTab::Mcp => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    if show_mcp_gui_section(ui, tokens, settings, mcp) {
                        changed = true;
                    }
                    ui.add_space(16.0);
                    ui.separator();
                    ui.add_space(12.0);
                    connect::show_connect(ui, tokens, settings, mcp);
                    ui.add_space(16.0);
                    ui.separator();
                    ui.add_space(12.0);
                    if show_mcp_tab(ui, tokens, settings) {
                        changed = true;
                    }
                });
            }
        }
    });
    changed
}

fn show_program_tab(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    let loc = settings.application.language;

    ui.label(
        RichText::new(loc.t(Key::SettingsLanguage))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(6.0);
    let mut language = settings.application.language;
    egui::ComboBox::from_id_salt("vect_language")
        .selected_text(language.native_name())
        .width(220.0)
        .show_ui(ui, |ui| {
            for &mode in Locale::all() {
                ui.selectable_value(&mut language, mode, mode.native_name());
            }
        });
    if language != settings.application.language {
        settings.application.language = language;
        changed = true;
    }

    let loc = settings.application.language;
    ui.add_space(16.0);
    ui.label(
        RichText::new(loc.t(Key::SettingsNavRail))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(6.0);
    let mut vis = settings.application.nav_visibility;
    egui::ComboBox::from_id_salt("vect_nav_visibility")
        .selected_text(vis.label(loc))
        .width(220.0)
        .show_ui(ui, |ui| {
            for &mode in NavVisibility::all() {
                ui.selectable_value(&mut vis, mode, mode.label(loc));
            }
        });
    if vis != settings.application.nav_visibility {
        settings.application.nav_visibility = vis;
        changed = true;
    }
    ui.add_space(8.0);
    ui.label(
        RichText::new(visibility_hint(loc, settings.application.nav_visibility))
            .font(FontId::proportional(12.0))
            .color(tokens.muted.to_color32()),
    );
    if show_names_setting(ui, tokens, settings) {
        changed = true;
    }
    if listing::show_listing_setting(ui, tokens, settings) {
        changed = true;
    }
    if memory::show_memory_setting(ui, tokens, settings) {
        changed = true;
    }

    ui.add_space(20.0);
    ui.separator();
    ui.add_space(12.0);
    ui.label(
        RichText::new(loc.t(Key::SettingsAutosave))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(8.0);
    if ui
        .checkbox(
            &mut settings.application.autosave_functions_after_discover,
            loc.t(Key::SettingsAutosaveDiscover),
        )
        .changed()
    {
        changed = true;
    }
    ui.label(
        RichText::new(loc.t(Key::SettingsAutosaveDiscoverHint))
            .font(FontId::proportional(12.0))
            .color(tokens.muted.to_color32()),
    );
    ui.add_space(8.0);
    if ui
        .checkbox(
            &mut settings.application.autosave_functions_after_autoanalyze,
            loc.t(Key::SettingsAutosaveAutoanalyze),
        )
        .changed()
    {
        changed = true;
    }
    ui.label(
        RichText::new(loc.t(Key::SettingsAutosaveAutoanalyzeHint))
            .font(FontId::proportional(12.0))
            .color(tokens.muted.to_color32()),
    );
    ui.add_space(12.0);
    if ui
        .checkbox(&mut settings.application.autosave_logs, loc.t(Key::SettingsAutosaveLogs))
        .changed()
    {
        changed = true;
    }
    ui.label(
        RichText::new(loc.t(Key::SettingsAutosaveLogsHint))
            .font(FontId::proportional(12.0))
            .color(tokens.muted.to_color32()),
    );
    changed
}

/// LST-1: режим показа имён C++ — выбор и подсказка.
fn show_names_setting(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    use vect_db::NameDisplay;
    let loc = settings.application.language;
    let label = |mode: NameDisplay| {
        loc.t(match mode {
            NameDisplay::Short => Key::SettingsNamesShort,
            NameDisplay::Full => Key::SettingsNamesFull,
            NameDisplay::Mangled => Key::SettingsNamesMangled,
        })
    };
    ui.add_space(16.0);
    ui.label(
        RichText::new(loc.t(Key::SettingsNames))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(6.0);
    let mut mode = settings.application.name_display;
    egui::ComboBox::from_id_salt("vect_name_display")
        .selected_text(label(mode))
        .width(220.0)
        .show_ui(ui, |ui| {
            for m in NameDisplay::ALL {
                ui.selectable_value(&mut mode, m, label(m));
            }
        });
    ui.add_space(8.0);
    ui.label(
        RichText::new(loc.t(Key::SettingsNamesHint))
            .font(FontId::proportional(12.0))
            .color(tokens.muted.to_color32()),
    );
    let changed = mode != settings.application.name_display;
    settings.application.name_display = mode;
    changed
}

fn show_projects_tab(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    let loc = settings.application.language;
    let projects_resolved = settings.resolved_projects_dir();
    if path_row(
        ui,
        tokens,
        loc,
        Key::SettingsProjectsDir,
        Key::SettingsProjectsDirHint,
        &mut settings.application.projects_dir,
        &projects_resolved,
    ) {
        changed = true;
    }
    ui.add_space(12.0);
    let artifacts_resolved = settings.resolved_artifacts_dir();
    if path_row(
        ui,
        tokens,
        loc,
        Key::SettingsArtifactsDir,
        Key::SettingsArtifactsDirHint,
        &mut settings.application.artifacts_dir,
        &artifacts_resolved,
    ) {
        changed = true;
    }
    changed
}

/// Строка состояния GUI-хоста.
fn status_text(loc: Locale, status: &HostStatus) -> String {
    match status {
        HostStatus::Off => loc.t(Key::McpStatusOff).to_owned(),
        HostStatus::Starting => loc.t(Key::McpStatusStarting).to_owned(),
        HostStatus::Running { addr } => {
            loc.t(Key::McpStatusRunning).replace("{addr}", &format!("http://{addr}/mcp"))
        }
        HostStatus::Failed(err) => loc.t(Key::McpStatusFailed).replace("{err}", err),
        HostStatus::Stopping => loc.t(Key::McpStatusStopping).to_owned(),
    }
}

/// Порт: поле ввода; `0` и не-число не принимаются.
fn port_row(ui: &mut Ui, tokens: &Tokens, loc: Locale, port: &mut u16) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(loc.t(Key::SettingsMcpPort))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );
        let mut port_str = port.to_string();
        let resp = ui.add(TextEdit::singleline(&mut port_str).desired_width(72.0));
        if resp.changed()
            && let Ok(p) = port_str.parse::<u16>()
            && p > 0
        {
            *port = p;
            changed = true;
        }
    });
    changed
}

/// «MCP в GUI» (спек MG §13, §14): включатель, порт, токен (скрыт /
/// показать / копировать / сгенерировать заново), без токена — с
/// предупреждением, сниппеты Claude Code, состояние и «Перезапустить».
/// Адрес не настраивается — только `127.0.0.1`.
fn show_mcp_gui_section(
    ui: &mut Ui,
    tokens: &Tokens,
    settings: &mut Settings,
    mcp: &mut McpPanel,
) -> bool {
    let mut changed = false;
    let loc = settings.application.language;
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpGuiTitle))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(6.0);
    if ui.checkbox(&mut settings.mcp.gui, loc.t(Key::SettingsMcpGuiEnabled)).changed() {
        changed = true;
    }
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpGuiHint))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    ui.add_space(6.0);
    if port_row(ui, tokens, loc, &mut settings.mcp.gui_port) {
        changed = true;
    }
    ui.add_space(4.0);
    if ui.checkbox(&mut settings.mcp.gui_no_token, loc.t(Key::SettingsMcpGuiNoToken)).changed() {
        changed = true;
    }
    if settings.mcp.gui_no_token {
        ui.label(
            RichText::new(loc.t(Key::SettingsMcpGuiNoTokenWarn))
                .font(FontId::proportional(11.5))
                .color(tokens.warn.to_color32()),
        );
    } else {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(
                RichText::new(loc.t(Key::SettingsMcpGuiToken))
                    .font(FontId::proportional(12.0))
                    .color(tokens.muted.to_color32()),
            );
            let shown = if settings.mcp.gui_token.is_empty() {
                "—".to_owned()
            } else if mcp.show_token {
                settings.mcp.gui_token.clone()
            } else {
                "•".repeat(12)
            };
            ui.label(
                RichText::new(shown).font(FontId::monospace(12.0)).color(tokens.ink.to_color32()),
            );
        });
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let toggle = if mcp.show_token { Key::SettingsMcpHide } else { Key::SettingsMcpShow };
            if ui.button(loc.t(toggle)).clicked() {
                mcp.show_token = !mcp.show_token;
            }
            if ui
                .add_enabled(
                    !settings.mcp.gui_token.is_empty(),
                    egui::Button::new(loc.t(Key::SettingsMcpCopyToken)),
                )
                .clicked()
            {
                ui.ctx().copy_text(settings.mcp.gui_token.clone());
            }
            // Новый токен — старый перестаёт действовать сразу: App
            // перезапускает слушатель по смене настройки.
            if ui.button(loc.t(Key::SettingsMcpRegenerate)).clicked() {
                settings.mcp.gui_token = vect_mcp::http::fresh_token();
                changed = true;
            }
        });
    }
    ui.add_space(8.0);
    ui.label(
        RichText::new(settings.mcp.gui_endpoint())
            .font(FontId::monospace(12.0))
            .color(tokens.ink.to_color32()),
    );
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if ui.button(loc.t(Key::SettingsMcpCopyClaude)).clicked() {
            ui.ctx().copy_text(settings.mcp.claude_add_command());
        }
        if ui.button(loc.t(Key::SettingsMcpCopyGuiJson)).clicked() {
            ui.ctx().copy_text(settings.mcp.gui_mcp_json());
        }
    });
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpJsonHint))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    ui.add_space(8.0);
    // MG-4: шлюз записей агента (`App::agent_write`) читает настройку на
    // каждой записи — перезапуск хоста не нужен.
    // MCP-1: имена и комментарии человека — его, если он не разрешил иное.
    if ui
        .checkbox(&mut settings.mcp.agents_may_overwrite_human, loc.t(Key::SettingsMcpOverHuman))
        .on_hover_text(loc.t(Key::SettingsMcpOverHumanHint))
        .changed()
    {
        changed = true;
    }
    let mut paused = settings.mcp.agent_writes == WritePolicy::Paused;
    if ui.checkbox(&mut paused, loc.t(Key::SettingsMcpAgentWritesPaused)).changed() {
        settings.mcp.agent_writes = if paused { WritePolicy::Paused } else { WritePolicy::Direct };
        changed = true;
    }
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpAgentWritesHint))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let color = match &mcp.status {
            HostStatus::Running { .. } => tokens.ok.to_color32(),
            HostStatus::Failed(_) => tokens.danger.to_color32(),
            _ => tokens.muted.to_color32(),
        };
        ui.label(
            RichText::new(status_text(loc, &mcp.status))
                .font(FontId::proportional(12.0))
                .color(color),
        );
        if settings.mcp.gui && ui.button(loc.t(Key::SettingsMcpRestart)).clicked() {
            mcp.restart = true;
        }
    });
    changed
}

/// Отдельный `vectre-mcp`: сниппеты запуска и подключения.
fn show_mcp_tab(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    let loc = settings.application.language;
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpServerTitle))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(6.0);
    if port_row(ui, tokens, loc, &mut settings.mcp.port) {
        changed = true;
    }
    ui.add_space(4.0);
    let mut no_token = settings.mcp.no_token;
    if ui.checkbox(&mut no_token, loc.t(Key::SettingsMcpNoToken)).changed() {
        settings.mcp.no_token = no_token;
        changed = true;
    }
    if !settings.mcp.no_token {
        ui.add_space(4.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsMcpToken))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );
        let resp = ui.add(
            TextEdit::singleline(&mut settings.mcp.token)
                .desired_width(ui.available_width())
                .password(true)
                .hint_text("Bearer…"),
        );
        if resp.changed() {
            changed = true;
        }
    }
    ui.add_space(8.0);
    ui.label(
        RichText::new(settings.mcp.http_endpoint())
            .font(FontId::monospace(12.0))
            .color(tokens.ink.to_color32()),
    );
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if ui.button(loc.t(Key::SettingsMcpCopyUrl)).clicked() {
            ui.ctx().copy_text(settings.mcp.http_endpoint());
        }
        if ui.button(loc.t(Key::SettingsMcpCopyJson)).clicked() {
            ui.ctx().copy_text(settings.mcp.cursor_mcp_json());
        }
        if ui.button(loc.t(Key::SettingsMcpCopyCmd)).clicked() {
            ui.ctx().copy_text(settings.mcp.launch_command());
        }
    });
    ui.add_space(6.0);
    ui.label(
        RichText::new(loc.t(Key::SettingsMcpHint))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    changed
}

fn path_row(
    ui: &mut Ui,
    tokens: &Tokens,
    loc: Locale,
    label: Key,
    hint_key: Key,
    value: &mut String,
    resolved: &Path,
) -> bool {
    let mut changed = false;
    ui.label(
        RichText::new(loc.t(label))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(4.0);
    let hint = resolved.display().to_string();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let edit_w = (ui.available_width() - 72.0).max(120.0);
        let resp = ui.add(TextEdit::singleline(value).desired_width(edit_w).hint_text(hint));
        if resp.changed() {
            changed = true;
        }
        // UI-C-23: папку выбирает диалог на своём потоке; ключ — поле.
        let key = format!("settings.dir.{hint_key:?}");
        if ui.add_sized([64.0, 24.0], egui::Button::new(loc.t(Key::SettingsBrowse))).clicked() {
            crate::dialogs::spawn(
                ui.ctx(),
                &key,
                crate::dialogs::Kind::Folder,
                directory_dialog(resolved),
            );
        }
        if let Some(Some(dir)) = crate::dialogs::take_one(&key) {
            *value = dir.to_string_lossy().into_owned();
            changed = true;
        }
    });
    ui.label(
        RichText::new(loc.t(hint_key))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    changed
}

/// Native folder picker. Starts in `start` when it exists.
fn directory_dialog(start: &Path) -> rfd::FileDialog {
    let mut dialog = rfd::FileDialog::new().set_title("VectRE");
    if start.exists() {
        dialog = dialog.set_directory(start);
    } else if let Some(parent) = start.parent().filter(|p| p.exists()) {
        dialog = dialog.set_directory(parent);
    }
    dialog
}

fn visibility_hint(loc: Locale, mode: NavVisibility) -> &'static str {
    loc.t(match mode {
        NavVisibility::AutoHide => Key::SettingsNavHintAutoHide,
        NavVisibility::Manual => Key::SettingsNavHintManual,
        NavVisibility::AlwaysVisible => Key::SettingsNavHintAlwaysVisible,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_cover_every_mode_in_both_locales() {
        for &loc in Locale::all() {
            for &mode in NavVisibility::all() {
                assert!(!visibility_hint(loc, mode).is_empty());
                assert!(!mode.label(loc).is_empty());
            }
        }
    }

    #[test]
    fn paints_without_a_window() {
        let ctx = egui::Context::default();
        let mut settings = Settings::default();
        let statuses = [
            HostStatus::Off,
            HostStatus::Starting,
            HostStatus::Running { addr: "127.0.0.1:7392".parse().unwrap() },
            HostStatus::Failed("127.0.0.1:7392 is busy".into()),
            HostStatus::Stopping,
        ];
        for tab in [SettingsTab::Program, SettingsTab::Projects, SettingsTab::Mcp] {
            for (i, status) in statuses.iter().enumerate() {
                settings.mcp.gui = i % 2 == 0;
                settings.mcp.gui_no_token = i == 3;
                settings.mcp.gui_token = if i == 1 { String::new() } else { "3f1c".into() };
                settings.mcp.agent_writes =
                    if i % 2 == 1 { WritePolicy::Paused } else { WritePolicy::Direct };
                let mut panel = McpPanel {
                    status: status.clone(),
                    show_token: i == 2,
                    restart: false,
                    connect: ConnectState::default(),
                    credentials: None,
                    discovery: None,
                };
                ctx.run_ui(egui::RawInput::default(), |ui| {
                    let tokens = vect_theme::NXT_DARK;
                    let mut tab = tab;
                    let _ = show(ui, &tokens, &mut settings, &mut tab, &mut panel);
                })
                .drop_without_applying_deltas();
                assert!(!panel.restart);
            }
        }
    }

    #[test]
    fn every_host_status_has_a_line_in_both_locales() {
        for &loc in Locale::all() {
            let running = HostStatus::Running { addr: "127.0.0.1:1".parse().unwrap() };
            assert!(status_text(loc, &running).contains("http://127.0.0.1:1/mcp"));
            assert!(status_text(loc, &HostStatus::Failed("boom".into())).contains("boom"));
            assert!(!status_text(loc, &HostStatus::Off).is_empty());
        }
    }
}
