//! Панель C: псевдокод функции в редакторе кода только для чтения
//! (`code-editor`, `ViewMode::Virtual` — раскладываются только видимые
//! строки; `Language::C` — подсветка).
//!
//! Модель ([`CModel`]) считается раз на снимок функции (ключ — образ, RVA,
//! номер снимка [`FunctionSnapshot::seq`]); документ редактора — тело
//! текста C за баннером, строка документа — строка модели. Над текстом —
//! слои хоста ([`layers`]): имена функций, данных и импортов — ссылки
//! (по спанам печати C-SPAN, без спана — по имени), печать диагностик
//! приглушена, комментарии инструкций — в конце строк, адреса строк — в
//! колонке gutter (пункт меню), строки под курсором листинга — знак «▶» и
//! фон.
//!
//! Что панель делает: выделение любого куска и копирование, поиск
//! (`Ctrl+F`, `F3`), подсветка вхождений имени под указателем и кареткой;
//! двойной клик или `Enter` по имени — переход (функция — выбрать её и
//! листинг на неё, данные — листинг на адрес, импорт — экспорт модуля
//! проекта, иначе ячейка IAT); `N` — переименование функции (диалог `F2`),
//! `X` — перекрёстки имени или строки, `;` — комментарий инструкции
//! строки; правый клик — те же действия меню. Клик по строке —
//! подсветка её адресов в листинге и листинг на первый; курсор листинга
//! — каретка на строку C (прокрутка, только если она вне окна).
//! Состояния «частично» (`done = false`) и «обрезано» (предел печати
//! [`C_PRINT_MAX_BYTES`]) — в полосе над текстом.

use std::hash::{Hash, Hasher};

use code_editor::{CodeEditor, EditorConfig, EditorLabels, Language, LoadOptions, ViewMode};
use egui::{Key as EKey, KeyboardShortcut, Modifiers};

use crate::i18n::Locale;
use crate::listing_source::XrefCache;
use crate::view::{FunctionSnapshot, ViewState};

mod layers;
mod model;
mod popup;
mod spans;
mod tokens;

pub(crate) use layers::CTarget;
pub(crate) use model::{CKey, CModel};
pub(crate) use popup::XrefsPopup;

/// Предел печати C в снимок: тело длиннее режется по границе строки, в
/// конец — строка-комментарий о том, сколько показано
/// ([`truncate_c`]). 4 МиБ — порядка 100 000 строк: kernel32 печатает
/// сотни КиБ, вид прокручивает их без потерь, а снимок в кэше
/// `ViewState` не держит десятки МиБ текста одной функции.
pub(crate) const C_PRINT_MAX_BYTES: usize = 4 << 20;

/// Размер шрифта C — как у листинга.
pub(crate) const FONT_SIZE: f32 = crate::listing_pane::FONT_SIZE;

/// Чем снимок обрезан пределом печати: строк тела показано и было.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CTruncated {
    pub shown_lines: u32,
    pub total_lines: u32,
    pub total_bytes: u64,
}

/// Обрезать текст C (`header_lines` строк баннера + тело + диагностики)
/// пределом печати: `None` — помещается. Режется по границе строки, в
/// конец — комментарий C с числами (его видно и в копии текста).
pub(crate) fn truncate_c(c: &mut String, max: usize) -> Option<CTruncated> {
    if c.len() <= max {
        return None;
    }
    let total_lines = c.lines().count() as u32;
    let total_bytes = c.len() as u64;
    let cut = c[..c.floor_char_boundary(max)].rfind('\n').map_or(0, |i| i + 1);
    c.truncate(cut);
    let shown_lines = c.lines().count() as u32;
    use std::fmt::Write as _;
    let _ = writeln!(
        c,
        "/* VectRE: output truncated at {max} bytes: {shown_lines} of {total_lines} lines shown ({total_bytes} bytes) */"
    );
    Some(CTruncated { shown_lines, total_lines, total_bytes })
}

/// Пустой кэш перекрёстков (образ, у которого ответов ещё нет).
pub(crate) static NO_XREFS: XrefCache = XrefCache::new();

/// Клавиши хоста в редакторе: `N` — имя, `X` — перекрёстки, `;` —
/// комментарий. Редактор отдаёт их с кареткой и символом под ней.
fn host_keys() -> Vec<KeyboardShortcut> {
    [EKey::N, EKey::X, EKey::Semicolon]
        .into_iter()
        .map(|k| KeyboardShortcut::new(Modifiers::NONE, k))
        .collect()
}

/// Новый редактор панели C: только чтение, виртуальный вид, язык C.
#[must_use]
fn new_editor() -> CodeEditor {
    let mut editor = CodeEditor::new("");
    editor.config = EditorConfig {
        language: Language::C,
        read_only: true,
        view: ViewMode::Virtual,
        font_size: FONT_SIZE,
        host_keys: host_keys(),
        highlight_occurrences: true,
        gutter_line_select: true,
        context_menu: true,
        ..EditorConfig::default()
    };
    editor
}

/// Ключи слоёв: слой пересобирается, когда его ключ сменился.
#[derive(Debug, Default)]
struct LayerKeys {
    spans: Option<u64>,
    comments: Option<u64>,
    addresses: Option<u64>,
    marks: Option<u64>,
}

fn key_of(parts: impl Hash) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Панель C образа: редактор, модель текущего снимка и адрес курсора
/// листинга, под который строка C уже подведена.
pub(crate) struct CPane {
    pub editor: CodeEditor,
    pub model: CModel,
    pub synced: Option<u64>,
    /// Адреса строк в колонке gutter (пункт контекстного меню).
    pub show_addr: bool,
    /// Список перекрёстков (`X`), открытый в панели.
    pub xrefs: Option<XrefsPopup>,
    /// Символы документа: `SymbolId(i)` — `targets[i]`.
    targets: Vec<CTarget>,
    /// Ссылок, построенных сопоставлением имени (без спана печати).
    fallback: usize,
    keys: LayerKeys,
    locale: Option<Locale>,
    /// Функция — отдельный документ; seq той же функции меняет только текст.
    document: Option<(u64, Option<u64>)>,
}

impl Default for CPane {
    fn default() -> Self {
        Self {
            editor: new_editor(),
            model: CModel::default(),
            synced: None,
            show_addr: false,
            xrefs: None,
            targets: Vec::new(),
            fallback: 0,
            keys: LayerKeys::default(),
            locale: None,
            document: None,
        }
    }
}

impl CPane {
    /// Другая функция — другой документ: текст, каретка, поиск, слои и
    /// список перекрёстков прежней закрываются.
    fn prepare_document(&mut self, image_id: u64, rva: Option<u64>) {
        if self.document == Some((image_id, rva)) {
            return;
        }
        self.document = Some((image_id, rva));
        self.editor.set_text("");
        self.model = CModel::default();
        self.targets.clear();
        self.fallback = 0;
        self.keys = LayerKeys::default();
        self.synced = None;
        self.xrefs = None;
    }

    /// Ссылок текста C, построенных сопоставлением имени (без спана печати).
    #[must_use]
    #[cfg(test)]
    pub(crate) fn fallback_refs(&self) -> usize {
        self.fallback
    }

    /// Куда ведёт символ `id` документа.
    #[must_use]
    fn target(&self, id: code_editor::SymbolId) -> Option<CTarget> {
        usize::try_from(id.0).ok().and_then(|i| self.targets.get(i)).copied()
    }

    /// Тема и подписи редактора — из темы программы и языка интерфейса.
    fn configure(&mut self, locale: Locale) {
        let theme = crate::theme::code_editor_theme();
        if self.editor.theme != *theme {
            self.editor.theme = theme.clone();
        }
        if self.locale != Some(locale) {
            self.locale = Some(locale);
            self.editor.labels = match locale {
                Locale::Ru => EditorLabels::russian(),
                _ => EditorLabels::default(),
            };
        }
    }
}

/// Id редактора C — на образ.
#[must_use]
pub(crate) fn c_id(image_id: u64) -> egui::Id {
    egui::Id::unique(("c", image_id))
}

/// Что панели нужно от App на кадр.
pub(crate) struct CFrame<'a> {
    pub image_id: u64,
    pub view: &'a ViewState,
    pub locale: Locale,
    pub analysis_open: bool,
    pub va_bits: u8,
    pub xrefs: &'a XrefCache,
    /// Курсор листинга образа: смена — строка C под него.
    pub listing_cursor: Option<u64>,
}

/// События панели C за кадр — разбирает App ([`crate::app`] `on_c_frame`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct CEvents {
    /// Клик по строке (0-based).
    pub clicked_line: Option<usize>,
    /// Переход по имени функции или данных.
    pub follow: Option<u64>,
    /// Переход по импорту: текст `mod!name` и ячейка IAT, если известна.
    pub import: Option<(String, Option<u64>)>,
    /// Переименовать функцию по адресу входа.
    pub rename: Option<u64>,
    /// Комментарий инструкции по адресу.
    pub comment: Option<u64>,
    /// Перекрёстки адреса — запросить у воркера.
    pub xrefs: Option<u64>,
}

/// Нарисовать панель C текущей функции: состояния без снимка, полоса
/// «частично / обрезано», текст. События — наверх.
pub(crate) fn show(ui: &mut egui::Ui, f: &CFrame<'_>, pane: &mut CPane) -> CEvents {
    use crate::i18n::Key;
    use crate::view::LoadState;
    use egui::RichText;
    let _prof = prof_core::profile_scope!("ui::c", category = "ui");
    let loc = f.locale;
    pane.prepare_document(f.image_id, f.view.current_rva());
    let snap = match f.view.current_snapshot() {
        None if !f.analysis_open => {
            ui.label(RichText::new(loc.t(Key::SampleLockedHint)).color(crate::theme::muted()));
            return CEvents::default();
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()));
            return CEvents::default();
        }
        // Light-снимок автоанализа — только статус (L1), текста в нём нет.
        Some(LoadState::Ready(snap)) if snap.light => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()));
            return CEvents::default();
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(crate::theme::danger()));
            return CEvents::default();
        }
        Some(LoadState::Ready(snap)) => snap,
    };
    load_snapshot(f, pane, snap);
    refresh_layers(f, pane, snap);
    sync_listing_cursor(f, pane);
    if pane.model.partial || pane.model.approximate || pane.model.truncated.is_some() {
        ui.horizontal_wrapped(|ui| {
            if pane.model.partial {
                ui.label(
                    RichText::new(loc.t(Key::CPartial)).size(11.0).color(crate::theme::warn()),
                );
            }
            if pane.model.approximate {
                ui.label(
                    RichText::new(loc.t(Key::CApproximate)).size(11.0).color(crate::theme::muted()),
                );
            }
            if let Some(t) = pane.model.truncated {
                ui.label(
                    RichText::new(format!(
                        "{} {} / {}",
                        loc.t(Key::CTruncated),
                        t.shown_lines,
                        t.total_lines
                    ))
                    .size(11.0)
                    .color(crate::theme::warn()),
                );
            }
        });
    }
    pane.configure(loc);
    pane.editor.config.height = ui.available_height();
    let functions = match f.view.functions_of(f.image_id) {
        Some(LoadState::Ready(rows)) => rows.as_slice(),
        _ => &[],
    };
    let mut hooks = popup::Hooks {
        targets: &pane.targets,
        model: &pane.model,
        functions,
        names: crate::listing_source::NameTips { mode: f.view.name_display(), loc, bits: 0 },
        show_addr: pane.show_addr,
        picked: None,
    };
    let out = pane.editor.show_with(ui, c_id(f.image_id), &mut hooks);
    let picked = hooks.picked.take();
    let body = pane.model.body(&snap.c);
    let mut ev = CEvents::default();
    if out.response.clicked() && out.symbol_activated.is_none() {
        ev.clicked_line = Some(out.cursor.0);
    }
    if let Some(s) = &out.symbol_activated
        && let Some(t) = pane.target(s.symbol)
    {
        follow(&mut ev, t, body.get(s.range.clone()).unwrap_or(""));
    }
    for k in &out.host_keys {
        let symbol = k.symbol.as_ref().and_then(|(id, _)| pane.target(*id));
        match k.shortcut.logical_key {
            EKey::N => {
                if let Some(CTarget::Addr(a)) = symbol {
                    ev.rename = Some(a);
                }
            }
            EKey::X => {
                let addr = match symbol {
                    Some(CTarget::Addr(a)) => Some(a),
                    _ => pane.model.line_addr(k.cursor.0),
                };
                if let Some(a) = addr {
                    let pos = pane
                        .editor
                        .geometry()
                        .offset_to_rect(k.offset)
                        .map_or(out.text_rect.left_top(), |r| r.left_bottom());
                    open_xrefs(pane, &mut ev, a, pos);
                }
            }
            EKey::Semicolon if pane.model.can_comment(k.cursor.0) => {
                ev.comment = pane.model.line_addr(k.cursor.0);
            }
            _ => {}
        }
    }
    match picked {
        Some(popup::Pick::Follow(t, range)) => follow(&mut ev, t, body.get(range).unwrap_or("")),
        Some(popup::Pick::Rename(a)) => ev.rename = Some(a),
        Some(popup::Pick::Xrefs(a, pos)) => open_xrefs(pane, &mut ev, a, pos),
        Some(popup::Pick::Comment(line)) => ev.comment = pane.model.line_addr(line),
        Some(popup::Pick::ToggleAddresses) => pane.show_addr = !pane.show_addr,
        None => {}
    }
    let popup_id = egui::Id::unique(("c-xrefs", f.image_id));
    if let Some(addr) = popup::xrefs(ui, popup_id, &mut pane.xrefs, f.xrefs, loc) {
        ev.follow = Some(addr);
    }
    ev
}

/// Переход по символу `t` (текст символа — `text`).
fn follow(ev: &mut CEvents, t: CTarget, text: &str) {
    match t {
        CTarget::Addr(a) => ev.follow = Some(a),
        CTarget::Import(iat) => ev.import = Some((text.to_owned(), iat)),
    }
}

/// Открыть список перекрёстков `addr` у точки `pos` и запросить их.
fn open_xrefs(pane: &mut CPane, ev: &mut CEvents, addr: u64, pos: egui::Pos2) {
    pane.xrefs = Some(XrefsPopup { addr, pos, opening: true, error: None });
    ev.xrefs = Some(addr);
}

/// Новый снимок — новая модель и текст документа. Тот же снимок функции,
/// перепечатанный (новые имена, комментарий), сохраняет прокрутку,
/// каретку и поиск.
fn load_snapshot(f: &CFrame<'_>, pane: &mut CPane, snap: &FunctionSnapshot) {
    let rva = f.view.current_rva().unwrap_or(0);
    let key = CKey { image_id: f.image_id, rva, seq: snap.seq };
    if pane.model.key == Some(key) {
        return;
    }
    let same_function =
        pane.model.key.is_some_and(|k| (k.image_id, k.rva) == (key.image_id, key.rva));
    // LST-1: текст C печатает имена для C (`Foo::bar`) идентификаторами C
    // (`Foo_bar`, C2: `vect_decomp::c_function_name`) — ими же и ссылки на
    // вызываемые и на саму функцию.
    let mode = f.view.name_display();
    let c_name = |r: &crate::view::FunctionRow| {
        vect_decomp::c_function_name(&vect_db::c_name(&r.name, mode))
            .unwrap_or_else(|| format!("sub_{:X}", r.addr))
    };
    let (addr, name) = f.view.current_row().map_or((0, String::new()), |r| (r.addr, c_name(r)));
    let callees = snap
        .xrefs_to
        .iter()
        .chain(&snap.xrefs_from)
        .filter_map(|x| f.view.row_at_addr(f.image_id, x.addr).map(|r| (c_name(r), x.addr)));
    pane.model = CModel::new(key, snap, addr, &name).with_names(callees);
    let body = pane.model.body(&snap.c);
    if same_function {
        pane.editor.load_text(body, LoadOptions::keep_view());
    } else {
        pane.editor.set_text(body);
    }
    pane.keys = LayerKeys::default();
    // Новый снимок: строку C под курсор листинга подводим заново.
    pane.synced = None;
}

/// Пересобрать слои, ключ которых сменился: символы — имена образа,
/// комментарии — их версия, адреса — пункт меню, отметки — подсветка
/// курсора листинга.
fn refresh_layers(f: &CFrame<'_>, pane: &mut CPane, snap: &FunctionSnapshot) {
    use crate::view::LoadState;
    let functions = match f.view.functions_of(f.image_id) {
        Some(LoadState::Ready(rows)) => rows.as_slice(),
        _ => &[],
    };
    let data = f.view.data_names_of(f.image_id);
    let k = key_of((
        pane.model.key,
        f.view.names_version(f.image_id),
        f.view.data_names_version(f.image_id),
        data.is_some(),
        functions.len(),
    ));
    if pane.keys.spans != Some(k) {
        pane.keys.spans = Some(k);
        let names = layers::Names { data, functions };
        let built = layers::build(&pane.model, pane.model.body(&snap.c), &names);
        if built.fallback > 0 {
            tracing::debug!(
                key = ?pane.model.key,
                by_name = built.fallback,
                by_span = pane.model.symbol_spans(),
                "C: references built by name match, not by print span"
            );
        }
        pane.targets = built.targets;
        pane.fallback = built.fallback;
        let _ = pane.editor.set_spans(built.spans);
    }
    let k = key_of((pane.model.key, f.view.comments_version()));
    if pane.keys.comments != Some(k) {
        pane.keys.comments = Some(k);
        let comments = layers::comments(&pane.model, f.view.comments_map(f.image_id));
        pane.editor.set_inline_suffix(comments);
    }
    let k = key_of((pane.model.key, pane.show_addr, f.va_bits));
    if pane.keys.addresses != Some(k) {
        pane.keys.addresses = Some(k);
        let labels =
            if pane.show_addr { layers::addresses(&pane.model, f.va_bits) } else { Vec::new() };
        pane.editor.set_gutter_labels(labels);
    }
    let highlighted = f.view.highlighted_c_lines();
    let k = key_of((pane.model.key, highlighted));
    if pane.keys.marks != Some(k) {
        pane.keys.marks = Some(k);
        let (markers, fills) = layers::marks(highlighted, pane.model.line_count());
        pane.editor.set_markers(markers);
        pane.editor.set_line_highlights(fills);
    }
}

/// Курсор листинга сменился — каретка C на строку его адреса; прокрутка —
/// только если строка вне окна (`reveal_line`). Клик в C листинг не
/// двигает, поэтому курсор листинга всегда чужой и строку C ведёт.
fn sync_listing_cursor(f: &CFrame<'_>, pane: &mut CPane) {
    if pane.synced == f.listing_cursor {
        return;
    }
    pane.synced = f.listing_cursor;
    if let Some(line) = f.listing_cursor.and_then(|a| pane.model.line_of_addr(a)) {
        pane.editor.set_cursor(line, 0);
        pane.editor.reveal_line(line);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod layer_tests;
