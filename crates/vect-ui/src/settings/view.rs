//! Settings window body: tabbed Program / Projects / MCP. The frame — title
//! bar with the gear, close cross, resize handles — is the `egui-window`
//! tool window the caller wraps it in (`app/tool_windows.rs::show_settings`).
//!
//! SET-1: the tab row stays put and the page under it scrolls — each tab
//! in its own `ScrollArea` (own offset), so a small window, a small screen
//! or a small size restored from `[windows]` (UI-7) never cuts a setting
//! off. The bar sits at the window's right edge, outside the page margin.
//! Every section is drawn with [`style`]: one heading, hint and gap look.

mod cache;
mod connect;
mod listing;
mod memory;
pub(crate) mod places;
mod style;

pub(crate) use connect::ConnectState;

pub(crate) use memory::ceiling_of;

use std::path::Path;

use egui::{Frame, Margin, RichText, TextEdit, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::mcp_host::HostStatus;
use crate::nav::NavVisibility;
use crate::settings::model::{Settings, WritePolicy};

use style::{FIELD_GAP, combo_width, field_label, heading, hint, mono, warning};

/// Window size on first open; the user may resize it within
/// `MIN_SIZE..=MAX_SIZE`, and the window remembers that (UI-7). The page
/// scrolls at any size, so the minimum only keeps a field row whole.
pub(crate) const SIZE: [f32; 2] = [640.0, 620.0];
pub(crate) const MIN_SIZE: [f32; 2] = [440.0, 280.0];
pub(crate) const MAX_SIZE: [f32; 2] = [1000.0, 1000.0];
const _: () = assert!(MIN_SIZE[0] <= SIZE[0] && SIZE[0] <= MAX_SIZE[0]);
const _: () = assert!(MIN_SIZE[1] <= SIZE[1] && SIZE[1] <= MAX_SIZE[1]);

/// Поля страницы: слева и справа — от рамки окна (полоса прокрутки — в
/// правом поле, над содержимым она не лежит).
const PAGE_X: i8 = 24;

/// Which settings page is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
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

/// Id области прокрутки вкладки `tab` (тесты и снимки прокручивают её).
#[must_use]
pub(crate) fn scroll_id(tab: SettingsTab) -> egui::Id {
    egui::Id::unique(("vect_settings_page", tab))
}

/// Draw the settings form. Returns `true` if any value changed this frame.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    settings: &mut Settings,
    tab: &mut SettingsTab,
    mcp: &mut McpPanel,
) -> bool {
    let loc = settings.application.language;
    // Ряд вкладок — над прокруткой: он не уезжает со страницей.
    Frame::NONE.inner_margin(Margin { left: PAGE_X, right: PAGE_X, top: 12, bottom: 0 }).show(
        ui,
        |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (which, key) in [
                    (SettingsTab::Program, Key::SettingsTabProgram),
                    (SettingsTab::Projects, Key::SettingsTabProjects),
                    (SettingsTab::Mcp, Key::SettingsMcp),
                ] {
                    let text = RichText::new(loc.t(key)).size(13.0);
                    if ui.selectable_label(*tab == which, text).clicked() {
                        *tab = which;
                    }
                }
            });
            ui.add_space(4.0);
            ui.separator();
        },
    );
    let mut changed = false;
    egui::ScrollArea::vertical().id_salt(scroll_id(*tab)).auto_shrink([false, false]).show(
        ui,
        |ui| {
            Frame::NONE
                .inner_margin(Margin { left: PAGE_X, right: PAGE_X, top: 10, bottom: 20 })
                .show(ui, |ui| {
                    changed = match *tab {
                        SettingsTab::Program => show_program_tab(ui, tokens, settings),
                        SettingsTab::Projects => show_projects_tab(ui, tokens, settings),
                        SettingsTab::Mcp => show_mcp_page(ui, tokens, settings, mcp),
                    };
                });
            keep_focus_visible(ui);
        },
    );
    changed
}

/// Поле страницы, получившее фокус с клавиатуры (Tab, Shift+Tab), — в
/// видимую часть: сама egui за фокусом не прокручивает, и Tab уводил бы
/// фокус под нижний край окна. Уже видимое поле страница не двигает.
fn keep_focus_visible(ui: &mut Ui) {
    let Some(id) = ui.ctx().memory(egui::Memory::focused) else {
        return;
    };
    let Some(widget) = ui.ctx().read_response(id) else {
        return;
    };
    if widget.gained_focus()
        && widget.layer_id == ui.layer_id()
        && ui.min_rect().contains_rect(widget.rect)
    {
        ui.scroll_to_rect(widget.rect, None);
    }
}

fn show_program_tab(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    let loc = settings.application.language;

    heading(ui, tokens, loc.t(Key::SettingsLanguage), true);
    let mut language = settings.application.language;
    egui::ComboBox::from_id_salt("vect_language")
        .selected_text(language.native_name())
        .width(combo_width(ui))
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
    heading(ui, tokens, loc.t(Key::SettingsNavRail), false);
    let mut vis = settings.application.nav_visibility;
    egui::ComboBox::from_id_salt("vect_nav_visibility")
        .selected_text(vis.label(loc))
        .width(combo_width(ui))
        .show_ui(ui, |ui| {
            for &mode in NavVisibility::all() {
                ui.selectable_value(&mut vis, mode, mode.label(loc));
            }
        });
    if vis != settings.application.nav_visibility {
        settings.application.nav_visibility = vis;
        changed = true;
    }
    ui.add_space(4.0);
    hint(ui, tokens, visibility_hint(loc, settings.application.nav_visibility));

    changed |= show_names_setting(ui, tokens, settings);
    changed |= listing::show_listing_setting(ui, tokens, settings);
    changed |= memory::show_memory_setting(ui, tokens, settings);
    changed |= cache::show_cache_setting(ui, tokens, settings);
    changed |= show_log_autosave(ui, tokens, settings);
    changed
}

/// «Автосохранение» программы: журнал консоли.
fn show_log_autosave(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let loc = settings.application.language;
    let app = &mut settings.application;
    heading(ui, tokens, loc.t(Key::SettingsAutosave), false);
    let changed = ui.checkbox(&mut app.autosave_logs, loc.t(Key::SettingsAutosaveLogs)).changed();
    hint(ui, tokens, loc.t(Key::SettingsAutosaveLogsHint));
    changed
}

/// «Автосохранение» проекта: индекс функций пишется в `.vectre` — место
/// флажков во вкладке «Проекты» (владелец, SET-2).
fn show_index_autosave(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let loc = settings.application.language;
    let app = &mut settings.application;
    heading(ui, tokens, loc.t(Key::SettingsAutosave), false);
    let mut changed = false;
    for (value, label, help) in [
        (
            &mut app.autosave_functions_after_discover,
            Key::SettingsAutosaveDiscover,
            Key::SettingsAutosaveDiscoverHint,
        ),
        (
            &mut app.autosave_functions_after_autoanalyze,
            Key::SettingsAutosaveAutoanalyze,
            Key::SettingsAutosaveAutoanalyzeHint,
        ),
    ] {
        changed |= ui.checkbox(value, loc.t(label)).changed();
        hint(ui, tokens, loc.t(help));
        ui.add_space(FIELD_GAP);
    }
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
    heading(ui, tokens, loc.t(Key::SettingsNames), false);
    let mut mode = settings.application.name_display;
    egui::ComboBox::from_id_salt("vect_name_display")
        .selected_text(label(mode))
        .width(combo_width(ui))
        .show_ui(ui, |ui| {
            for m in NameDisplay::ALL {
                ui.selectable_value(&mut mode, m, label(m));
            }
        });
    ui.add_space(4.0);
    hint(ui, tokens, loc.t(Key::SettingsNamesHint));
    let changed = mode != settings.application.name_display;
    settings.application.name_display = mode;
    changed
}

/// «Проекты»: два каталога, которые правятся, затем «Где лежат файлы» —
/// то, что из них и из каталога приложения следует (только чтение).
fn show_projects_tab(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    let loc = settings.application.language;
    let projects_resolved = settings.resolved_projects_dir();
    heading(ui, tokens, loc.t(Key::SettingsProjectsDir), true);
    changed |= path_row(
        ui,
        loc,
        Key::SettingsProjectsDirHint,
        &mut settings.application.projects_dir,
        &projects_resolved,
    );
    hint(ui, tokens, loc.t(Key::SettingsProjectsDirHint));
    let artifacts_resolved = settings.resolved_artifacts_dir();
    heading(ui, tokens, loc.t(Key::SettingsArtifactsDir), false);
    changed |= path_row(
        ui,
        loc,
        Key::SettingsArtifactsDirHint,
        &mut settings.application.artifacts_dir,
        &artifacts_resolved,
    );
    hint(ui, tokens, loc.t(Key::SettingsArtifactsDirHint));
    heading(ui, tokens, loc.t(Key::SettingsPlaces), false);
    places::show_places(ui, tokens, settings);
    changed |= show_index_autosave(ui, tokens, settings);
    changed
}

/// Вкладка «MCP»: хост в GUI, подключение агента, отдельный сервер.
fn show_mcp_page(
    ui: &mut Ui,
    tokens: &Tokens,
    settings: &mut Settings,
    mcp: &mut McpPanel,
) -> bool {
    let loc = settings.application.language;
    heading(ui, tokens, loc.t(Key::SettingsMcpGuiTitle), true);
    let mut changed = show_mcp_gui_section(ui, tokens, settings, mcp);
    heading(ui, tokens, loc.t(Key::SettingsMcpConnectTitle), false);
    connect::show_connect(ui, tokens, settings, mcp);
    // Отдельный сервер ничего не меняет в GUI — только собирает команду и
    // `mcp.json` для ручного запуска; его заменяет «Подключить агента»
    // (stdio-мост). Свёрнут под «Дополнительно» (владелец, SET-2).
    ui.add_space(FIELD_GAP);
    egui::CollapsingHeader::new(loc.t(Key::SettingsAdvanced))
        .id_salt("vect_settings_mcp_advanced")
        .default_open(false)
        .show(ui, |ui| {
            heading(ui, tokens, loc.t(Key::SettingsMcpServerTitle), true);
            changed |= show_mcp_tab(ui, tokens, settings);
        });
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
        field_label(ui, tokens, loc.t(Key::SettingsMcpPort));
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
    changed |= ui.checkbox(&mut settings.mcp.gui, loc.t(Key::SettingsMcpGuiEnabled)).changed();
    hint(ui, tokens, loc.t(Key::SettingsMcpGuiHint));
    ui.add_space(FIELD_GAP);
    changed |= port_row(ui, tokens, loc, &mut settings.mcp.gui_port);
    ui.add_space(4.0);
    changed |=
        ui.checkbox(&mut settings.mcp.gui_no_token, loc.t(Key::SettingsMcpGuiNoToken)).changed();
    if settings.mcp.gui_no_token {
        warning(ui, tokens, loc.t(Key::SettingsMcpGuiNoTokenWarn));
    } else {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            field_label(ui, tokens, loc.t(Key::SettingsMcpGuiToken));
            let shown = if settings.mcp.gui_token.is_empty() {
                "—".to_owned()
            } else if mcp.show_token {
                settings.mcp.gui_token.clone()
            } else {
                "•".repeat(12)
            };
            mono(ui, tokens, &shown);
        });
        ui.horizontal_wrapped(|ui| {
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
    ui.add_space(FIELD_GAP);
    mono(ui, tokens, &settings.mcp.gui_endpoint());
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if ui.button(loc.t(Key::SettingsMcpCopyClaude)).clicked() {
            ui.ctx().copy_text(settings.mcp.claude_add_command());
        }
        if ui.button(loc.t(Key::SettingsMcpCopyGuiJson)).clicked() {
            ui.ctx().copy_text(settings.mcp.gui_mcp_json());
        }
    });
    hint(ui, tokens, loc.t(Key::SettingsMcpJsonHint));
    ui.add_space(FIELD_GAP);
    // MG-4: шлюз записей агента (`App::agent_write`) читает настройку на
    // каждой записи — перезапуск хоста не нужен.
    // MCP-1: имена и комментарии человека — его, если он не разрешил иное.
    changed |= ui
        .checkbox(&mut settings.mcp.agents_may_overwrite_human, loc.t(Key::SettingsMcpOverHuman))
        .changed();
    hint(ui, tokens, loc.t(Key::SettingsMcpOverHumanHint));
    ui.add_space(4.0);
    let mut paused = settings.mcp.agent_writes == WritePolicy::Paused;
    if ui.checkbox(&mut paused, loc.t(Key::SettingsMcpAgentWritesPaused)).changed() {
        settings.mcp.agent_writes = if paused { WritePolicy::Paused } else { WritePolicy::Direct };
        changed = true;
    }
    hint(ui, tokens, loc.t(Key::SettingsMcpAgentWritesHint));
    ui.add_space(FIELD_GAP);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let color = match &mcp.status {
            HostStatus::Running { .. } => tokens.ok.to_color32(),
            HostStatus::Failed(_) => tokens.danger.to_color32(),
            _ => tokens.muted.to_color32(),
        };
        field_label(ui, tokens, loc.t(Key::SettingsMcpStatus));
        ui.label(RichText::new(status_text(loc, &mcp.status)).size(12.0).color(color));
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
    hint(ui, tokens, loc.t(Key::SettingsMcpHint));
    ui.add_space(FIELD_GAP);
    changed |= port_row(ui, tokens, loc, &mut settings.mcp.port);
    ui.add_space(4.0);
    changed |= ui.checkbox(&mut settings.mcp.no_token, loc.t(Key::SettingsMcpNoToken)).changed();
    if !settings.mcp.no_token {
        ui.add_space(4.0);
        field_label(ui, tokens, loc.t(Key::SettingsMcpToken));
        let resp = ui.add(
            TextEdit::singleline(&mut settings.mcp.token)
                .desired_width(ui.available_width())
                .password(true)
                .hint_text("Bearer…"),
        );
        changed |= resp.changed();
    }
    ui.add_space(FIELD_GAP);
    mono(ui, tokens, &settings.mcp.http_endpoint());
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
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
    changed
}

/// Каталог: поле (пусто — `resolved` подсказкой), «Обзор…» и «Открыть»
/// (проводник; нет каталога — кнопка выключена). Заголовок и пояснение
/// рисует вызывающий; `dialog_key` различает диалоги полей.
fn path_row(
    ui: &mut Ui,
    loc: Locale,
    dialog_key: Key,
    value: &mut String,
    resolved: &Path,
) -> bool {
    let mut changed = false;
    let hint_text = resolved.display().to_string();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let browse = loc.t(Key::SettingsBrowse);
        let open = loc.t(Key::SettingsOpenFolder);
        // Кнопки — по своему тексту, поле — всё, что осталось.
        let buttons: f32 = [browse, open]
            .into_iter()
            .map(|t| {
                let text = egui::WidgetText::from(t).into_galley(
                    ui,
                    Some(egui::TextWrapMode::Extend),
                    f32::INFINITY,
                    egui::TextStyle::Button,
                );
                text.size().x + 2.0 * ui.spacing().button_padding.x + ui.spacing().item_spacing.x
            })
            .sum();
        let edit_w = (ui.available_width() - buttons).max(120.0);
        changed |= ui
            .add(TextEdit::singleline(value).desired_width(edit_w).hint_text(hint_text))
            .changed();
        // UI-C-23: папку выбирает диалог на своём потоке; ключ — поле.
        let key = format!("settings.dir.{dialog_key:?}");
        if ui.button(browse).clicked() {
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
        if ui.add_enabled(resolved.is_dir(), egui::Button::new(open)).clicked() {
            places::open_folder(resolved);
        }
    });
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
