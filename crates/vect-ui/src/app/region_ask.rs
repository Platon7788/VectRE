//! RGN-3: вопрос «база и разрядность» для сырого региона без имени дампера.
//!
//! Воркер, открывая `.bin` без заголовка PE и без имени
//! `region_<BASE16>_<SIZE8>_<PROT>.bin`, отвечает `Msg::RegionAsk` (хеш его
//! байтов при нём). Ответ, запомненный для этих байт (каталог хранилищ
//! образцов, `vect_project::samples::load_region_answer`), открывает файл
//! без вопроса; иначе — решающая модалка (`Modal::new(…).close_button(true)`:
//! закрывается только кнопкой, × или Esc, клик мимо ничего не решает,
//! UIFIX-1): база (hex), 32/64, код или данные. «Открыть» запоминает ответ
//! в процессе (`vect_image::remember_region`) и для этих байт на диске и
//! повторяет то, что спросило: открытие вкладкой или добавление в проект.
//! Несколько файлов — вопросы по очереди.
//!
//! Тот же вопрос — из меню вкладки сырого региона без проекта («База и
//! разрядность…»): другой ответ — другой образец (ключ — байты, база,
//! разрядность, код/данные), прежняя вкладка закрывается — процесс держит
//! один ответ на путь, и её слот, переоткрытый с новым ответом, был бы уже
//! не её образцом.
//!
//! Файл региона в папке дампа (рядом `dump_manifest.json`) — тост с
//! кнопкой «Открыть папку дампа»: сама вкладка не подменяется.

use std::path::PathBuf;

use egui::RichText;
use egui_modal::{ButtonKind, Modal, ModalAction, ModalIcon};
use vect_image::RegionParams;

use super::App;
use crate::i18n::Key;
use crate::notice::{Notice, NoticeAction, Surface};
use crate::view::ImageTab;

/// Ширина карточки вопроса.
const WIDTH: f32 = 480.0;

/// Один вопрос «база и разрядность».
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegionAsk {
    pub path: PathBuf,
    /// Добавить в этот проект (`Job::AddImage`), а не открыть вкладкой.
    pub project: Option<PathBuf>,
    /// sha256 байтов файла — ключ запомненного ответа; `None` — ещё не
    /// посчитан (вопрос из меню вкладки: хеш — в фоне при записи ответа, не
    /// на потоке окна).
    pub file_sha256: Option<[u8; 32]>,
    /// Длина файла: база + длина не должны выйти за разрядность.
    pub file_len: u64,
    /// Набранная база (hex).
    pub base: String,
    pub bits: u32,
    pub code: bool,
    /// Вопрос из меню вкладки: её образец заменит новый ответ.
    pub replaces: Option<u64>,
}

impl RegionAsk {
    /// Ответ, если база разбирается и регион помещается в разрядность;
    /// иначе — ключ фразы, что не так.
    pub(crate) fn answer(&self) -> Result<RegionParams, Key> {
        let base = vect_image::parse_hex(&self.base).ok_or(Key::RegionAskBadBase)?;
        if u128::from(base) + u128::from(self.file_len) > 1u128 << self.bits {
            return Err(Key::RegionAskOutOfSpace);
        }
        Ok(RegionParams { base, bits: self.bits, code: self.code })
    }
}

/// Записать ответ для байтов файла в каталог хранилищ. Хеш известен
/// (вопрос воркера) — сразу; нет (вопрос из меню вкладки) — хеш и запись в
/// фоне: многогигабайтный файл не держит окно. Процесс уже знает ответ —
/// файл нужен следующему запуску.
fn save_answer(dir: PathBuf, path: PathBuf, sha: Option<[u8; 32]>, params: RegionParams) {
    let save = move |sha: [u8; 32]| {
        if let Err(err) = vect_project::samples::save_region_answer(&dir, &sha, params) {
            tracing::warn!(%err, "region answer not saved");
        }
    };
    match sha {
        Some(sha) => save(sha),
        None => {
            let spawned =
                std::thread::Builder::new().name("region-answer".into()).spawn(move || {
                    match vect_project::samples::file_sha256(&path) {
                        Ok(sha) => save(sha),
                        Err(err) => tracing::warn!(%err, "region answer not saved: hashing"),
                    }
                });
            if let Err(err) = spawned {
                tracing::warn!(%err, "region answer not saved: no thread");
            }
        }
    }
}

impl App {
    /// Ответ воркера «нужны база и разрядность» для `path`.
    pub(crate) fn on_region_ask(
        &mut self,
        path: PathBuf,
        project: Option<PathBuf>,
        file_sha256: [u8; 32],
    ) {
        self.analysis.finish();
        if let Some(params) = self
            .sample_store_dir()
            .and_then(|dir| vect_project::samples::load_region_answer(&dir, &file_sha256))
        {
            let answer = params.to_text();
            tracing::info!(path = %path.display(), %answer, "remembered region answer");
            vect_image::remember_region(&path, params);
            self.repeat_region_open(path, project);
            return;
        }
        if self.region_asks.iter().any(|a| a.path == path && a.project == project) {
            return;
        }
        let file_len = std::fs::metadata(&path).map_or(0, |m| m.len());
        self.region_asks.push(RegionAsk {
            path,
            project,
            file_sha256: Some(file_sha256),
            file_len,
            base: String::new(),
            bits: 32,
            code: true,
            replaces: None,
        });
    }

    /// Меню вкладки сырого региона: спросить снова, с нынешним ответом.
    pub(crate) fn ask_region_again(&mut self, image_id: u64) {
        let Some(tab) = self.view.images().iter().find(|i| i.image_id == image_id).cloned() else {
            return;
        };
        let now = match vect_image::raw_region(&tab.path) {
            vect_image::RawRegion::Region(spec) => spec.params,
            _ => RegionParams { base: tab.base, bits: tab.bits.max(32), code: true },
        };
        let file_len = std::fs::metadata(&tab.path).map_or(0, |m| m.len());
        self.region_asks.push(RegionAsk {
            path: tab.path,
            project: None,
            file_sha256: None,
            file_len,
            base: format!("{:X}", now.base),
            bits: now.bits,
            code: now.code,
            replaces: Some(image_id),
        });
    }

    /// Ответ на первый вопрос очереди: `None` — отмена.
    pub(crate) fn answer_region(&mut self, answer: Option<RegionParams>) {
        if self.region_asks.is_empty() {
            return;
        }
        let ask = self.region_asks.remove(0);
        let Some(params) = answer else { return };
        if let Some(old) = ask.replaces {
            // Ответ тот же, что у вкладки (имя или прежний ответ), — тот же
            // образец: ничего не меняется.
            let now = match vect_image::raw_region(&ask.path) {
                vect_image::RawRegion::Region(spec) => Some(spec.params),
                _ => None,
            };
            if now == Some(params) {
                return;
            }
            self.close_sample_tab(old);
        }
        vect_image::remember_region(&ask.path, params);
        if let Some(dir) = self.sample_store_dir() {
            save_answer(dir, ask.path.clone(), ask.file_sha256, params);
        }
        self.repeat_region_open(ask.path, ask.project);
    }

    /// Повторить то, что спросило: вкладка или добавление в проект.
    fn repeat_region_open(&mut self, path: PathBuf, project: Option<PathBuf>) {
        match project {
            Some(project) => self.queue_add_image(project, path),
            None => self.queue_open(path),
        }
    }

    /// Открыта вкладка сырого региона из папки дампа — тост с кнопкой
    /// «Открыть папку дампа».
    pub(crate) fn offer_region_folder(&mut self, image: &ImageTab) {
        if image.kind != vect_project::ImageKind::Region {
            return;
        }
        let Some(folder) = vect_image::region_dump_folder(&image.path) else { return };
        let detail = folder
            .file_name()
            .map_or_else(|| folder.display().to_string(), |n| n.to_string_lossy().into_owned());
        self.notify(&Notice::Offer {
            surface: Surface::Sample,
            what: Key::RegionInFolder,
            detail,
            action: NoticeAction::OpenDumpFolder { image_id: image.image_id },
        });
    }

    /// Кнопка тоста «Открыть папку дампа».
    pub(crate) fn open_region_folder(&mut self, image_id: u64) {
        let folder = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .and_then(|i| vect_image::region_dump_folder(&i.path));
        if let Some(folder) = folder {
            self.queue_open(folder);
        }
    }

    /// Карточка первого вопроса (если он есть).
    pub(super) fn show_region_ask(&mut self, ctx: &egui::Context) {
        let Some(ask) = self.region_asks.first_mut() else { return };
        let loc = self.settings.application.language;
        let file = ask
            .path
            .file_name()
            .map_or_else(|| ask.path.display().to_string(), |n| n.to_string_lossy().into_owned());
        let body = loc
            .t(Key::RegionAskBody)
            .replace("{file}", &file)
            .replace("{size}", &format!("{:#x}", ask.file_len));
        let checked = ask.answer();
        let mut open = true;
        let out = Modal::new("vect_region_ask")
            .close_button(true)
            .enter_when_typing(true)
            .theme(crate::theme::modal_theme())
            .title(loc.t(Key::RegionAskTitle))
            .icon(ModalIcon::Question)
            .width(WIDTH)
            .open(&mut open)
            .show(ctx, |ui, m| {
                ui.label(RichText::new(body).size(13.5).color(crate::theme::ink_dim()));
                ui.add_space(10.0);
                egui::Grid::new("vect_region_ask_grid").num_columns(2).spacing([12.0, 8.0]).show(
                    ui,
                    |ui| {
                        ui.label(loc.t(Key::RegionAskBase));
                        ui.add(
                            egui::TextEdit::singleline(&mut ask.base)
                                .hint_text("6CD0000")
                                .font(egui::TextStyle::Monospace)
                                .desired_width(180.0),
                        );
                        ui.end_row();
                        ui.label(loc.t(Key::RegionAskBits));
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut ask.bits, 32, "32");
                            ui.radio_value(&mut ask.bits, 64, "64");
                        });
                        ui.end_row();
                        ui.label(loc.t(Key::RegionAskKind));
                        ui.vertical(|ui| {
                            ui.radio_value(&mut ask.code, true, loc.t(Key::RegionAskCode));
                            ui.radio_value(&mut ask.code, false, loc.t(Key::RegionAskData));
                        });
                        ui.end_row();
                    },
                );
                if let Err(why) = &checked
                    && !ask.base.trim().is_empty()
                {
                    ui.add_space(6.0);
                    let text = loc.t(*why).replace("{bits}", &ask.bits.to_string());
                    ui.label(RichText::new(text).size(12.5).color(crate::theme::warn()));
                }
                m.footer(
                    |ui, s| {
                        let _ =
                            s.button(ui, loc.t(Key::ConfirmCancel), ButtonKind::Default).cancel();
                    },
                    |ui, s| {
                        let _ = s
                            .button(ui, loc.t(Key::RegionAskOpen), ButtonKind::Primary)
                            .enabled(checked.is_ok())
                            .primary();
                    },
                );
            });
        if out.action == Some(ModalAction::Primary) {
            let answer = self.region_asks.first().and_then(|a| a.answer().ok());
            if answer.is_some() {
                self.answer_region(answer);
            }
        } else if !open || out.action.is_some_and(ModalAction::is_cancel) {
            self.answer_region(None);
        }
    }
}
