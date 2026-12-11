//! Модель хаба проекта без egui: что лежит на диске (база), какие правки
//! отложены до «Принять» (план), как они выглядят вместе (проекция) и в
//! какие шаги писателя `.vectre` превращаются (компиляция).
//!
//! Правки хаба — **отложенные**: пока пользователь не нажал «Принять»,
//! ни один файл не меняется, «Отмена» просто забывает план. Каждая правка
//! проверяется на проекции «база + уже принятые в план правки» и
//! отвергается сразу, если она невозможна (проект с тем же именем, семпл
//! уже в проекте, список семплов проекта ещё не прочитан…).
//!
//! Проекция — чистая функция `(база, план) → вид`; её рисуют дерево и
//! таблица, по ней же считаются шаги исполнения, так что «что видно» и
//! «что будет сделано» не расходятся.

mod apply;
mod plan;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use vect_perf::recorded_path::plain_file_name;
use vect_project::ImageKind;

use super::SamplesPeek;
use crate::worker::ProjectFileOp;

/// Номер правки в плане — стабилен, пока правка жива (удаление других
/// правок его не сдвигает).
pub type Seq = u64;

/// Что известно о файле семпла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleMeta {
    pub path: PathBuf,
    pub kind: Option<ImageKind>,
    pub sha256: Option<[u8; 32]>,
}

impl SampleMeta {
    #[must_use]
    pub fn of_path(path: PathBuf) -> Self {
        Self { path, kind: None, sha256: None }
    }

    #[must_use]
    pub fn name(&self) -> String {
        file_label(&self.path)
    }
}

/// Запись реестра свободных семплов (не в проекте).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeEntry {
    pub meta: SampleMeta,
    /// Когда семпл попал в список (UNIX-секунды).
    pub added: u64,
}

/// Откуда семпл берётся при добавлении в проект.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Src {
    /// Файл с диска (диалог, перетаскивание из проводника).
    File,
    /// Из списка свободных — оттуда он уходит.
    Free,
    /// Из другого проекта — перенос: там он удаляется.
    Stored { project: PathBuf, image_id: u64 },
}

/// Одна отложенная правка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    CreateProject(PathBuf),
    RenameProject {
        from: PathBuf,
        to: PathBuf,
    },
    /// Файл `.vectre` — в корзину; его семплы становятся свободными. Список
    /// семплов проекта должен быть прочитан (RV-H 11): иначе нечего
    /// освобождать, и семплы пропали бы вместе с файлом.
    DeleteProject(PathBuf),
    /// Убрать проект из списка (файл не трогается).
    ForgetProject(PathBuf),
    Attach {
        src: Src,
        meta: SampleMeta,
        to: PathBuf,
    },
    /// Убрать сохранённый семпл из проекта — он становится свободным.
    Detach {
        project: PathBuf,
        image_id: u64,
        meta: SampleMeta,
    },
    AddFree(SampleMeta),
    ForgetFree(PathBuf),
}

impl Op {
    /// Правка убирает данные с места: файл проекта (в корзину) или аннотации семпла в проекте
    /// (имена, комментарии — `remove_image` чистит их каскадом). Перенос в
    /// другой проект (`Attach` из `Src::Stored`) аннотации везёт с собой
    /// (RV-D 14) — не стирает.
    #[must_use]
    pub fn is_destructive(&self) -> bool {
        matches!(self, Self::DeleteProject(_) | Self::Detach { .. })
    }

    /// Правка ссылается на проект `path` (как на цель или источник).
    fn mentions(&self, path: &Path) -> bool {
        match self {
            Self::CreateProject(p) | Self::DeleteProject(p) | Self::ForgetProject(p) => {
                same_path(p, path)
            }
            Self::RenameProject { from, to } => same_path(from, path) || same_path(to, path),
            Self::Attach { src, to, .. } => {
                same_path(to, path)
                    || matches!(src, Src::Stored { project, .. } if same_path(project, path))
            }
            Self::Detach { project, .. } => same_path(project, path),
            Self::AddFree(_) | Self::ForgetFree(_) => false,
        }
    }
}

/// Почему правка не принята в план.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    NoProject,
    ProjectExists,
    /// Список семплов проекта не прочитан (или не читается).
    NotLoaded,
    AlreadyInProject,
    NoSample,
    AlreadyFree,
    NotFree,
    IsCurrent,
    SameProject,
    BadName,
}

/// Семпл в проекции: сохранённый в `.vectre` или ещё только в плане.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleView {
    pub meta: SampleMeta,
    /// Id в `.vectre` — только у сохранённых.
    pub image_id: Option<u64>,
    /// Правка, которая его сюда положила (`None` — лежит на диске).
    pub pending: Option<Seq>,
    /// Перенос: из какого проекта.
    pub moved_from: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamplesView {
    /// Не запрашивался (свёрнутый проект).
    Unknown,
    Loading,
    Failed(String),
    Ready(Vec<SampleView>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectView {
    pub path: PathBuf,
    /// Путь на диске до переименования в плане.
    pub was: Option<PathBuf>,
    /// Создаётся планом.
    pub new: bool,
    /// Открыт в рабочей области.
    pub current: bool,
    pub samples: SamplesView,
}

impl ProjectView {
    #[must_use]
    pub fn name(&self) -> String {
        project_label(&self.path)
    }

    /// Путь, под которым проект сейчас лежит на диске (до переименования).
    #[must_use]
    pub fn disk_path(&self) -> &Path {
        self.was.as_deref().unwrap_or(&self.path)
    }

    fn contains_sample(&self, meta: &SampleMeta) -> bool {
        let SamplesView::Ready(samples) = &self.samples else {
            return false;
        };
        samples.iter().any(|s| {
            same_path(&s.meta.path, &meta.path)
                || matches!((s.meta.sha256, meta.sha256), (Some(a), Some(b)) if a == b && a != [0; 32])
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeView {
    pub meta: SampleMeta,
    pub added: u64,
    pub pending: Option<Seq>,
}

/// Проекция: что покажут дерево и таблица.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    pub projects: Vec<ProjectView>,
    pub free: Vec<FreeView>,
}

impl View {
    #[must_use]
    pub fn project(&self, path: &Path) -> Option<&ProjectView> {
        self.projects.iter().find(|p| same_path(&p.path, path))
    }

    fn project_idx(&self, path: &Path) -> Option<usize> {
        self.projects.iter().position(|p| same_path(&p.path, path))
    }

    fn free_idx(&self, path: &Path) -> Option<usize> {
        self.free.iter().position(|f| same_path(&f.meta.path, path))
    }

    #[must_use]
    pub fn is_free(&self, path: &Path) -> bool {
        self.free_idx(path).is_some()
    }
}

/// MP-1: проекты, открытые в рабочей области, — все и активный (проект
/// текущей вкладки или выбранный последним).
#[derive(Debug, Clone, Copy, Default, Hash)]
pub struct Open<'a> {
    pub active: Option<&'a Path>,
    pub all: &'a [PathBuf],
}

impl Open<'_> {
    /// Проект `path` открыт.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        self.all.iter().any(|c| same_path(c, path))
    }

    /// MP-2: цель кнопки хаба, когда в дереве ничего не выбрано, — только
    /// единственный открытый проект. При нескольких «активный» был бы
    /// догадкой (проект текущей вкладки не виден в хабе): кнопка ждёт
    /// выбора в дереве.
    #[must_use]
    pub fn default_target(&self) -> Option<&Path> {
        match self.all {
            [only] => Some(only.as_path()),
            _ => None,
        }
    }
}

/// Что лежит на диске (насколько хаб это знает).
#[derive(Clone, Copy)]
pub struct Base<'a> {
    /// Известные проекты по порядку (открытые, недавние, каталог проектов).
    pub projects: &'a [PathBuf],
    /// Открытые в рабочей области (у них «текущий» в дереве).
    pub current: Open<'a>,
    pub peeks: &'a HashMap<PathBuf, SamplesPeek>,
    pub free: &'a [FreeEntry],
    /// Ещё не прочитанные проекты считаются «Loading», а не «Unknown».
    pub loading: &'a dyn Fn(&Path) -> bool,
}

/// Что удаление проекта сделает с его семплами — для подтверждения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    pub project: PathBuf,
    /// Семплы, которые станут свободными; `None` — список не читается
    /// (освобождать нечего, о чём и говорит подтверждение).
    pub samples: Option<Vec<SampleMeta>>,
}

/// Побочный эффект шага на стороне UI (реестр свободных, недавние проекты).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    FreeAdd(FreeEntry),
    FreeRemove(PathBuf),
    RememberRecent(PathBuf),
    ForgetRecent(PathBuf),
}

/// Действие писателя проекта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    File(ProjectFileOp),
    /// Добавить файлы в проект одним заданием (`Job::AddImages`): подряд
    /// идущие добавления в один проект — один шаг, ответ — по файлу.
    Add {
        project: PathBuf,
        items: Vec<AddItem>,
    },
    Remove {
        project: PathBuf,
        image_id: u64,
    },
    /// Перенести образ со всеми аннотациями (`Job::MoveImage`).
    Move {
        from: PathBuf,
        image_id: u64,
        to: PathBuf,
    },
}

/// Файл шага «добавить»: путь, подпись в ошибке, эффекты, если он добавлен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddItem {
    pub path: PathBuf,
    pub label: String,
    pub on_ok: Vec<Effect>,
}

#[cfg(test)]
impl Action {
    /// Добавить один файл без эффектов, подпись — его путь.
    #[must_use]
    pub fn add_one(project: PathBuf, path: PathBuf) -> Self {
        let item = AddItem { label: path.display().to_string(), path, on_ok: Vec::new() };
        Self::Add { project, items: vec![item] }
    }
}

/// Шаг исполнения плана.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// `None` — только эффекты на стороне UI.
    pub action: Option<Action>,
    pub on_ok: Vec<Effect>,
    /// Что это за шаг — для сообщения об ошибке.
    pub label: String,
}

/// Отложенные правки хаба.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    ops: Vec<(Seq, Op)>,
    next: Seq,
    /// Растёт на каждое изменение — ключ кэша проекции.
    version: u64,
}

/// Почему имя проекта не годится.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    Empty,
    BadChars,
    Reserved,
    TooLong,
}

/// Имя файла проекта (`name.vectre`) из того, что ввёл пользователь.
///
/// # Errors
/// Пустое имя, запрещённые в имени файла Windows символы, имя устройства
/// (`CON`, `COM1`…), точка/пробел в конце, слишком длинное имя.
pub fn project_file_name(input: &str) -> Result<String, NameError> {
    let mut name = input.trim();
    if let Some(stem) = name.strip_suffix(".vectre") {
        name = stem.trim_end();
    }
    if name.is_empty() || name == "." || name == ".." {
        return Err(NameError::Empty);
    }
    if name.chars().any(|c| c.is_control() || r#"<>:"/\|?*"#.contains(c)) {
        return Err(NameError::BadChars);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(NameError::BadChars);
    }
    if plain_file_name(name).is_none() {
        return Err(NameError::Reserved);
    }
    if name.chars().count() > 120 {
        return Err(NameError::TooLong);
    }
    Ok(format!("{name}.vectre"))
}

/// Свободное имя нового проекта в `dir`: `project`, `project-2`, …
#[must_use]
pub fn unique_project_path(dir: &Path, view: &View, exists: &dyn Fn(&Path) -> bool) -> PathBuf {
    for n in 1..10_000u32 {
        let name = if n == 1 { "project.vectre".to_owned() } else { format!("project-{n}.vectre") };
        let path = dir.join(name);
        if view.project(&path).is_none() && !exists(&path) {
            return path;
        }
    }
    dir.join(format!("project-{}.vectre", unix_now()))
}

/// Пути равны с точностью до регистра и вида разделителя на Windows.
#[must_use]
pub fn same_path(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
        a == b || norm(a) == norm(b)
    } else {
        a == b
    }
}

/// Ключ пути для множеств/карт: тот же смысл равенства, что [`same_path`].
#[must_use]
pub fn path_key(p: &Path) -> String {
    if cfg!(windows) {
        p.to_string_lossy().replace('/', "\\").to_lowercase()
    } else {
        p.to_string_lossy().into_owned()
    }
}

#[must_use]
pub fn project_label(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[must_use]
pub fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
