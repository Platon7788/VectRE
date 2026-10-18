//! Строки дерева проектов и таблицы свободных семплов из проекции
//! ([`super::model::View`]). Текст ячеек собирается один раз на
//! пересборку (смена плана, базы, проб, локали), кадр только читает его:
//! `TreeNode::cell` / `TableRow::cell` — копия строки в буфер виджета.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use egui::Color32;
use egui_vtable::{RowStyle, TableRow};
use egui_vtree::{TreeArena, TreeNode};
use vect_project::ImageKind;

use super::model::{
    ProjectView, SampleMeta, SamplesView, Seq, View, file_label, path_key, project_label,
};
use super::probe::{FileStat, Prober};
use crate::i18n::{Key, Locale};

/// Колонки дерева: Имя | Формат | Хэш | Размер | Состояние.
pub const TREE_COLS: usize = 5;
/// Колонки таблицы: Имя | Формат | Хэш | Размер | Каталог.
pub const FREE_COLS: usize = 5;
pub const COL_NAME: usize = 0;
pub const COL_SIZE: usize = 3;

/// Тон строки — цвет берётся из палитры при сборке.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Normal,
    Current,
    Pending,
    Missing,
    Weak,
    Failed,
}

/// Палитра тонов (из токенов темы — сборка не знает egui-стиль).
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub accent: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub danger: Color32,
}

impl Palette {
    fn style(&self, tone: Tone) -> Option<RowStyle> {
        let fg = match tone {
            Tone::Normal => return None,
            Tone::Weak => return Some(RowStyle { bg: None, fg: None, weak: true }),
            Tone::Current => self.accent,
            Tone::Pending => self.ok,
            Tone::Missing => self.warn,
            Tone::Failed => self.danger,
        };
        Some(RowStyle { bg: None, fg: Some(fg), weak: false })
    }
}

/// Что за узел дерева.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeWhat {
    Project {
        path: PathBuf,
        current: bool,
        new: bool,
        loaded: bool,
        missing: bool,
    },
    Sample {
        project: PathBuf,
        image_id: Option<u64>,
        pending: Option<Seq>,
        meta: SampleMeta,
        /// SCR-2: у образца есть сохранённый анализ без проекта.
        stored: bool,
    },
    /// «загрузка…», «пусто…», ошибка чтения.
    Note {
        project: PathBuf,
    },
}

impl TreeWhat {
    /// Проект этого узла (сам проект или родитель семпла/заметки).
    #[must_use]
    pub fn project(&self) -> &Path {
        match self {
            Self::Project { path, .. } => path,
            Self::Sample { project, .. } | Self::Note { project } => project,
        }
    }
}

/// Узел дерева проектов.
#[derive(Debug, Clone)]
pub struct TreeRow {
    pub key: u64,
    pub what: TreeWhat,
    cells: [String; TREE_COLS],
    size: Option<u64>,
    search: String,
    style: Option<RowStyle>,
    tip: String,
}

impl TreeNode for TreeRow {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        if let Some(s) = self.cells.get(col) {
            out.push_str(s);
        }
    }

    fn row_style(&self) -> Option<RowStyle> {
        self.style
    }

    fn cell_editable(&self, col: usize) -> bool {
        col == COL_NAME && matches!(self.what, TreeWhat::Project { .. })
    }

    fn compare(&self, other: &Self, col: usize) -> Ordering {
        compare_cells(&self.cells, self.size, &other.cells, other.size, col)
    }

    fn matches(&self, needle: &str) -> bool {
        matches_needle(&self.search, needle)
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        (col == COL_NAME && !self.tip.is_empty()).then(|| self.tip.clone())
    }

    /// Устойчивый ключ ([`project_key`] / [`sample_key`]): переносит
    /// выделение через пересборку и узнаёт перетаскиваемые узлы (RV-H 27).
    fn key(&self) -> Option<u64> {
        Some(self.key)
    }
}

/// Строка таблицы свободных семплов.
#[derive(Debug, Clone)]
pub struct FreeRow {
    pub key: u64,
    pub meta: SampleMeta,
    pub pending: Option<Seq>,
    /// SCR-2: sha256 образца и есть ли у него сохранённый анализ.
    pub sha: Option<[u8; 32]>,
    pub stored: bool,
    cells: [String; FREE_COLS],
    size: Option<u64>,
    search: String,
    style: Option<RowStyle>,
    tip: String,
}

impl TableRow for FreeRow {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        if let Some(s) = self.cells.get(col) {
            out.push_str(s);
        }
    }

    fn row_style(&self) -> Option<RowStyle> {
        self.style
    }

    fn compare(&self, other: &Self, col: usize) -> Ordering {
        compare_cells(&self.cells, self.size, &other.cells, other.size, col)
    }

    fn matches(&self, needle: &str) -> bool {
        matches_needle(&self.search, needle)
    }

    fn key(&self) -> Option<u64> {
        Some(self.key)
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        (col == COL_NAME || col == FREE_COLS - 1).then(|| self.tip.clone())
    }
}

fn compare_cells(
    a: &[String],
    a_size: Option<u64>,
    b: &[String],
    b_size: Option<u64>,
    col: usize,
) -> Ordering {
    if col == COL_SIZE {
        // Неизвестный размер — в конце, дальше по имени (полный порядок).
        return match (a_size, b_size) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
        .then_with(|| cmp_text(&a[COL_NAME], &b[COL_NAME]));
    }
    let (x, y) = (a.get(col).map_or("", String::as_str), b.get(col).map_or("", String::as_str));
    cmp_text(x, y).then_with(|| cmp_text(&a[COL_NAME], &b[COL_NAME]))
}

fn cmp_text(a: &str, b: &str) -> Ordering {
    let ci = a.chars().flat_map(char::to_lowercase).cmp(b.chars().flat_map(char::to_lowercase));
    ci.then_with(|| a.cmp(b))
}

fn matches_needle(search: &str, needle: &str) -> bool {
    let needle = needle.trim();
    needle.is_empty() || search.contains(&needle.to_lowercase())
}

/// Ключ строки — устойчив между пересборками.
#[derive(Hash)]
enum RowKey<'a> {
    Project(&'a str),
    Sample(&'a str, u64),
    Pending(Seq),
    Note(&'a str),
    Free(&'a str),
}

fn key_of(k: &RowKey<'_>) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    k.hash(&mut h);
    h.finish()
}

#[must_use]
pub fn project_key(path: &Path) -> u64 {
    key_of(&RowKey::Project(&path_key(path)))
}

#[must_use]
pub fn sample_key(project: &Path, image_id: Option<u64>, pending: Option<Seq>) -> u64 {
    match (image_id, pending) {
        (_, Some(seq)) => key_of(&RowKey::Pending(seq)),
        (Some(id), None) => key_of(&RowKey::Sample(&path_key(project), id)),
        (None, None) => key_of(&RowKey::Note(&path_key(project))),
    }
}

#[must_use]
pub fn free_key(path: &Path) -> u64 {
    key_of(&RowKey::Free(&path_key(path)))
}

/// Состояние семпла текущего проекта в рабочей области.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkState {
    Analyzed,
    Unlocked,
    Open,
}

/// Всё, что сборка берёт извне.
pub struct BuildCtx<'a> {
    pub locale: Locale,
    pub palette: Palette,
    pub prober: &'a Prober,
    /// Состояние семпла (проект, номер записи) открытого проекта.
    pub work: &'a dyn Fn(&Path, u64) -> Option<WorkState>,
    /// Раскрыт ли проект (ключ — [`path_key`]).
    pub expanded: &'a dyn Fn(&Path) -> bool,
    /// SCR-2: хранилище образца с этим sha256, если оно есть на диске.
    pub stored: &'a dyn Fn(&[u8; 32]) -> Option<PathBuf>,
}

/// Дерево проектов из проекции.
#[must_use]
pub fn build_tree(view: &View, cx: &BuildCtx<'_>) -> TreeArena<TreeRow> {
    let mut arena = TreeArena::new();
    for project in &view.projects {
        let row = project_row(project, cx);
        let id = arena.add_root(row);
        let expanded = (cx.expanded)(&project.path);
        let pal = &cx.palette;
        match &project.samples {
            SamplesView::Ready(samples) if samples.is_empty() => {
                let text = cx.locale.t(Key::HubEmptyProject);
                let _ = arena.add_child(id, note(project, text, Tone::Weak, pal));
            }
            SamplesView::Ready(samples) => {
                for s in samples {
                    let _ = arena.add_child(id, sample_row(project, s, cx));
                }
            }
            SamplesView::Loading => {
                let text = cx.locale.t(Key::HubStLoading);
                let _ = arena.add_child(id, note(project, text, Tone::Weak, pal));
            }
            SamplesView::Failed(err) => {
                let _ = arena.add_child(id, note(project, err, Tone::Failed, pal));
            }
            SamplesView::Unknown => {
                let _ = arena.set_expandable(id, true);
            }
        }
        // Непрочитанный проект раскрывается только после чтения (запрос
        // уходит по раскрытию): до того у него нет детей.
        let _ = arena.set_expanded(id, expanded && project.samples != SamplesView::Unknown);
    }
    arena
}

fn note(project: &ProjectView, text: &str, tone: Tone, palette: &Palette) -> TreeRow {
    TreeRow {
        key: sample_key(&project.path, None, None),
        what: TreeWhat::Note { project: project.path.clone() },
        cells: [text.to_owned(), String::new(), String::new(), String::new(), String::new()],
        size: None,
        search: String::new(),
        style: palette.style(tone),
        tip: text.to_owned(),
    }
}

fn project_row(p: &ProjectView, cx: &BuildCtx<'_>) -> TreeRow {
    let loc = cx.locale;
    let stat = cx.prober.stat(p.disk_path());
    let missing = !p.new && stat.is_some_and(|s| s.exists == Some(false));
    let mut state: Vec<String> = Vec::new();
    if p.current {
        state.push(loc.t(Key::HubStCurrent).to_owned());
    }
    if p.new {
        state.push(loc.t(Key::HubStNew).to_owned());
    }
    if let Some(was) = &p.was {
        state.push(loc.t(Key::HubStRenamed).replace("{name}", &project_label(was)));
    }
    if missing {
        state.push(loc.t(Key::HubStMissing).to_owned());
    }
    match &p.samples {
        SamplesView::Ready(s) => state.push(loc.samples_count(s.len())),
        SamplesView::Failed(_) => state.push(loc.t(Key::HubStUnreadable).to_owned()),
        SamplesView::Loading | SamplesView::Unknown => {}
    }
    let tone = if missing || matches!(p.samples, SamplesView::Failed(_)) {
        Tone::Missing
    } else if p.new || p.was.is_some() {
        Tone::Pending
    } else if p.current {
        Tone::Current
    } else {
        Tone::Normal
    };
    let name = p.name();
    let size = stat.and_then(|s| s.size);
    TreeRow {
        key: project_key(&p.path),
        what: TreeWhat::Project {
            path: p.path.clone(),
            current: p.current,
            new: p.new,
            loaded: matches!(p.samples, SamplesView::Ready(_)),
            missing,
        },
        search: format!("{} {}", name, p.path.display()).to_lowercase(),
        cells: [
            name,
            "vectre".into(),
            String::new(),
            size.map(human_size).unwrap_or_default(),
            state.join(" · "),
        ],
        size,
        style: cx.palette.style(tone),
        tip: p.path.display().to_string(),
    }
}

fn sample_row(p: &ProjectView, s: &super::model::SampleView, cx: &BuildCtx<'_>) -> TreeRow {
    let loc = cx.locale;
    let stat = cx.prober.stat(&s.meta.path);
    let missing = stat.is_some_and(|st| st.exists == Some(false));
    let (state, tone) = if missing {
        (loc.t(Key::HubStMissing).to_owned(), Tone::Missing)
    } else if let Some(from) = &s.moved_from {
        (loc.t(Key::HubStMovedFrom).replace("{name}", &project_label(from)), Tone::Pending)
    } else if s.pending.is_some() {
        (loc.t(Key::HubStAdded).to_owned(), Tone::Pending)
    } else if p.current {
        match s.image_id.and_then(|id| (cx.work)(&p.path, id)) {
            Some(WorkState::Analyzed) => (loc.t(Key::HubSampleAnalyzed).to_owned(), Tone::Normal),
            Some(WorkState::Unlocked) => (loc.t(Key::HubSampleUnlocked).to_owned(), Tone::Normal),
            Some(WorkState::Open) => (loc.t(Key::HubStOpen).to_owned(), Tone::Normal),
            None => (String::new(), Tone::Normal),
        }
    } else {
        (String::new(), Tone::Normal)
    };
    let sha = s.meta.sha256.or_else(|| stat.and_then(|st| st.sha256));
    let store = sha.and_then(|h| (cx.stored)(&h));
    let mut tip = s.meta.path.display().to_string();
    let state = match &store {
        Some(path) => {
            tip = format!(
                "{tip}\n{}",
                loc.t(Key::HubStoredTip).replace("{path}", &path.display().to_string())
            );
            let mark = loc.t(Key::HubStoredMark);
            if state.is_empty() { mark.to_owned() } else { format!("{state} · {mark}") }
        }
        None => state,
    };
    let (cells, size, search) = sample_cells(&s.meta, stat, state);
    TreeRow {
        key: sample_key(&p.path, s.image_id, s.pending),
        what: TreeWhat::Sample {
            project: p.path.clone(),
            image_id: s.image_id,
            pending: s.pending,
            meta: s.meta.clone(),
            stored: store.is_some(),
        },
        cells,
        size,
        search,
        style: cx.palette.style(tone),
        tip,
    }
}

fn sample_cells(
    meta: &SampleMeta,
    stat: Option<&FileStat>,
    last: String,
) -> ([String; 5], Option<u64>, String) {
    let name = file_label(&meta.path);
    let kind = meta.kind.or_else(|| stat.and_then(|s| s.kind));
    let sha = meta.sha256.or_else(|| stat.and_then(|s| s.sha256));
    let hash = sha.map(|h| short_hash(&h)).unwrap_or_default();
    let size = stat.and_then(|s| s.size);
    let search = format!("{} {} {}", name, meta.path.display(), hash).to_lowercase();
    (
        [name, kind_label(kind).into(), hash, size.map(human_size).unwrap_or_default(), last],
        size,
        search,
    )
}

/// Таблица свободных семплов.
#[must_use]
pub fn build_free(view: &View, cx: &BuildCtx<'_>) -> Vec<FreeRow> {
    view.free
        .iter()
        .map(|f| {
            let stat = cx.prober.stat(&f.meta.path);
            let missing = stat.is_some_and(|s| s.exists == Some(false));
            let sha = f.meta.sha256.or_else(|| stat.and_then(|s| s.sha256));
            let store = sha.and_then(|h| (cx.stored)(&h));
            let mut dir = f.meta.path.parent().map(|d| d.display().to_string()).unwrap_or_default();
            if store.is_some() {
                dir = format!("{} · {dir}", cx.locale.t(Key::HubStoredMark));
            }
            let (cells, size, search) = sample_cells(&f.meta, stat, dir);
            let tone = if missing {
                Tone::Missing
            } else if f.pending.is_some() {
                Tone::Pending
            } else {
                Tone::Normal
            };
            let mut tip = f.meta.path.display().to_string();
            if missing {
                tip = format!("{tip}\n{}", cx.locale.t(Key::HubStMissing));
            }
            if let Some(path) = &store {
                let line =
                    cx.locale.t(Key::HubStoredTip).replace("{path}", &path.display().to_string());
                tip = format!("{tip}\n{line}");
            }
            FreeRow {
                key: free_key(&f.meta.path),
                meta: f.meta.clone(),
                pending: f.pending,
                sha,
                stored: store.is_some(),
                cells,
                size,
                search,
                style: cx.palette.style(tone),
                tip,
            }
        })
        .collect()
}

#[must_use]
pub fn kind_label(kind: Option<ImageKind>) -> &'static str {
    match kind {
        Some(ImageKind::Pe) => "PE",
        Some(ImageKind::Minidump) => "DMP",
        Some(ImageKind::Snapshot) => "SNAP",
        Some(ImageKind::Region) => "RGN",
        None => "",
    }
}

#[must_use]
pub fn short_hash(sha: &[u8; 32]) -> String {
    sha[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[must_use]
pub fn human_size(n: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    #[allow(clippy::cast_precision_loss)]
    let f = |d: u64| n as f64 / d as f64;
    if n >= GB {
        format!("{:.1} GB", f(GB))
    } else if n >= MB {
        format!("{:.1} MB", f(MB))
    } else if n >= KB {
        format!("{:.0} KB", f(KB))
    } else {
        format!("{n} B")
    }
}

/// Карта `ключ строки → NodeId` — перенос выделения через пересборку.
#[must_use]
pub fn keys_of(arena: &TreeArena<TreeRow>) -> HashMap<u64, egui_vtree::NodeId> {
    let mut out = HashMap::new();
    let mut stack: Vec<egui_vtree::NodeId> = arena.roots().to_vec();
    while let Some(id) = stack.pop() {
        if let Some(node) = arena.get(id) {
            out.insert(node.data().key, id);
            stack.extend_from_slice(node.children());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_hub::model::{FreeView, SampleView};

    fn palette() -> Palette {
        Palette {
            accent: Color32::BLUE,
            ok: Color32::GREEN,
            warn: Color32::YELLOW,
            danger: Color32::RED,
        }
    }

    fn sample(path: &str, id: Option<u64>, pending: Option<Seq>) -> SampleView {
        SampleView {
            meta: SampleMeta {
                path: path.into(),
                kind: Some(ImageKind::Pe),
                sha256: Some([0xfa; 32]),
            },
            image_id: id,
            pending,
            moved_from: None,
        }
    }

    fn view() -> View {
        View {
            projects: vec![
                ProjectView {
                    path: "/p/A.vectre".into(),
                    was: None,
                    new: false,
                    current: true,
                    samples: SamplesView::Ready(vec![
                        sample("/b/ADVAPI32.dll", Some(1), None),
                        sample("/b/new.exe", None, Some(4)),
                    ]),
                },
                ProjectView {
                    path: "/p/B.vectre".into(),
                    was: None,
                    new: false,
                    current: false,
                    samples: SamplesView::Unknown,
                },
            ],
            free: vec![FreeView {
                meta: SampleMeta::of_path("/b/free.dmp".into()),
                added: 1,
                pending: None,
            }],
        }
    }

    fn build(view: &View, prober: &Prober) -> (TreeArena<TreeRow>, Vec<FreeRow>) {
        build_with(view, prober, &|_| None)
    }

    fn build_with(
        view: &View,
        prober: &Prober,
        stored: &dyn Fn(&[u8; 32]) -> Option<PathBuf>,
    ) -> (TreeArena<TreeRow>, Vec<FreeRow>) {
        let work = |_: &Path, id: u64| (id == 1).then_some(WorkState::Analyzed);
        let expanded = |p: &Path| p.ends_with("A.vectre") || p.ends_with("B.vectre");
        let cx = BuildCtx {
            locale: Locale::En,
            palette: palette(),
            prober,
            work: &work,
            expanded: &expanded,
            stored,
        };
        (build_tree(view, &cx), build_free(view, &cx))
    }

    /// SCR-2: образец с хранилищем образца — отметка «сохранённый анализ»
    /// в состоянии (дерево) и в каталоге (свободные), путь — в подсказке.
    #[test]
    fn samples_with_a_saved_analysis_are_marked() {
        let prober = Prober::default();
        let mut v = view();
        v.free[0].meta.sha256 = Some([0xfa; 32]);
        let store = |sha: &[u8; 32]| (sha[0] == 0xfa).then(|| PathBuf::from("/s/fa.vectre"));
        let (arena, free) = build_with(&v, &prober, &store);
        let mark = Locale::En.t(Key::HubStoredMark);
        let a = arena.get(arena.roots()[0]).expect("A");
        let child = arena.get(a.children()[0]).expect("child").data();
        assert!(cell(child, 4).contains(mark), "{}", cell(child, 4));
        assert!(matches!(child.what, TreeWhat::Sample { stored: true, .. }));
        assert!(TreeNode::hover_text(child, COL_NAME).unwrap().contains("/s/fa.vectre"));
        assert!(free[0].stored);
        let mut dir = String::new();
        TableRow::cell(&free[0], FREE_COLS - 1, &mut dir);
        assert!(dir.starts_with(mark), "{dir}");
        // Без хранилища — без отметки.
        let (arena, free) = build(&v, &prober);
        let a = arena.get(arena.roots()[0]).expect("A");
        let child = arena.get(a.children()[0]).expect("child").data();
        assert!(!cell(child, 4).contains(mark));
        assert!(!free[0].stored);
    }

    fn cell(row: &TreeRow, col: usize) -> String {
        let mut s = String::new();
        TreeNode::cell(row, col, &mut s);
        s
    }

    #[test]
    fn projects_are_parents_and_samples_children() {
        let prober = Prober::default();
        let v = view();
        let (arena, free) = build(&v, &prober);
        assert_eq!(arena.roots().len(), 2);
        let a = arena.get(arena.roots()[0]).expect("A");
        assert_eq!(cell(a.data(), 0), "A");
        assert!(cell(a.data(), 4).contains("current"), "{}", cell(a.data(), 4));
        assert!(a.expanded());
        assert_eq!(a.children().len(), 2);
        let child = arena.get(a.children()[0]).expect("child").data();
        assert_eq!(cell(child, 0), "ADVAPI32.dll");
        assert_eq!(cell(child, 1), "PE");
        assert_eq!(cell(child, 2), "fafafafa");
        assert_eq!(cell(child, 4), Locale::En.t(Key::HubSampleAnalyzed));
        let pending = arena.get(a.children()[1]).expect("pending").data();
        assert_eq!(cell(pending, 4), Locale::En.t(Key::HubStAdded));
        assert_eq!(pending.style.and_then(|s| s.fg), Some(Color32::GREEN));
        // An unread project is lazily expandable, collapsed, childless.
        let b = arena.get(arena.roots()[1]).expect("B");
        assert!(b.children().is_empty() && b.expandable() && !b.expanded());
        assert_eq!(free.len(), 1);
        assert_eq!(free[0].meta.path, PathBuf::from("/b/free.dmp"));
    }

    #[test]
    fn missing_files_are_flagged_not_fatal() {
        let mut prober = Prober::default();
        let gone = FileStat { exists: Some(false), size: None, kind: None, sha256: None };
        prober.insert_for_test(Path::new("/b/ADVAPI32.dll"), gone);
        prober.insert_for_test(Path::new("/b/free.dmp"), gone);
        let v = view();
        let (arena, free) = build(&v, &prober);
        let a = arena.get(arena.roots()[0]).expect("A");
        let child = arena.get(a.children()[0]).expect("child").data();
        assert_eq!(cell(child, 4), Locale::En.t(Key::HubStMissing));
        assert_eq!(child.style.and_then(|s| s.fg), Some(Color32::YELLOW));
        assert_eq!(free[0].style.and_then(|s| s.fg), Some(Color32::YELLOW));
    }

    #[test]
    fn keys_survive_a_rebuild_and_filter_matches_name_path_hash() {
        let prober = Prober::default();
        let v = view();
        let (a1, _) = build(&v, &prober);
        let (a2, _) = build(&v, &prober);
        let k1: std::collections::HashSet<u64> = keys_of(&a1).into_keys().collect();
        let k2: std::collections::HashSet<u64> = keys_of(&a2).into_keys().collect();
        assert_eq!(k1, k2);
        let a = a1.get(a1.roots()[0]).expect("A");
        let child = a1.get(a.children()[0]).expect("child").data();
        assert!(TreeNode::matches(child, "advapi"));
        assert!(TreeNode::matches(child, "FAFA"));
        assert!(TreeNode::matches(child, "/b/"));
        assert!(!TreeNode::matches(child, "kernel"));
    }

    #[test]
    fn sizes_sort_numerically_with_unknown_last() {
        let a = ["a".to_owned(), String::new(), String::new(), "2 KB".into(), String::new()];
        let b = ["b".to_owned(), String::new(), String::new(), "900 B".into(), String::new()];
        assert_eq!(compare_cells(&a, Some(2048), &b, Some(900), COL_SIZE), Ordering::Greater);
        assert_eq!(compare_cells(&a, None, &b, Some(900), COL_SIZE), Ordering::Greater);
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(3 * 1024 * 1024), "3.0 MB");
    }
}
