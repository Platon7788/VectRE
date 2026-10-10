//! MCP-2 (дизайн §5.3): проекты и образцы — `projects`, `project_samples`,
//! `samples_recent`. Источники: открытый проект (у GUI-хоста — проект GUI,
//! его список образцов), недавние проекты и свободные образцы GUI
//! ([`crate::catalog`]), сам `.vectre` на чтение.

use std::path::{Path, PathBuf};

use super::args::{
    NoArgs, ProjectRefOut, ProjectSamplesArgs, ProjectSamplesOut, ProjectsOut, SampleOut,
    SamplesRecentArgs, SamplesRecentOut,
};
use super::*;
use crate::catalog;

/// По умолчанию строк у `samples_recent`.
const RECENT_DEFAULT: usize = 50;

/// Имя файла пути.
fn file_label(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// Байты как hex.
fn sha_hex(sha: &[u8; 32]) -> String {
    hex(sha)
}

/// Образцы проекта `path` из самого `.vectre` (на чтение, с повтором, пока
/// его держит другой владелец) — с состоянием индекса функций.
fn read_samples(path: &Path) -> Result<Vec<SampleOut>, String> {
    let held = vect_project::open_patiently(path, true, vect_project::PEER_WAIT)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let records = held.images().map_err(|e| e.to_string())?;
    Ok(records
        .into_iter()
        .map(|r| {
            let index = match held.function_index_candidate(r.id, vect_db::DISCOVERY_ANALYZER) {
                Ok(Some(c)) => Some(if c.check_file().is_some() { "fresh" } else { "stale" }),
                Ok(None) => Some("none"),
                Err(_) => None,
            };
            SampleOut {
                image_id: None,
                name: file_label(&r.path),
                path: r.path.display().to_string(),
                sha256: Some(sha_hex(&r.sha256)),
                kind: Some(r.kind.as_str().to_owned()),
                present: r.path.is_file(),
                index_state: index.map(str::to_owned),
                added: None,
                scope: None,
            }
        })
        .collect())
}

/// Сколько образов в проекте `path`; `None` — файл не прочитан (занят,
/// нет, чужой).
fn count_images(path: &Path) -> Option<usize> {
    let p = vect_project::Project::open_read(path).ok()?;
    p.images().ok().map(|v| v.len())
}

impl VectServer {
    /// Идентификаторы открытых у хоста образов по каноническому пути.
    fn open_ids(&self) -> Vec<(PathBuf, String)> {
        self.ws
            .list()
            .into_iter()
            .filter_map(|(id, slot)| {
                vect_project::canonical_path(Path::new(&slot.path)).ok().map(|k| (k, id.0))
            })
            .collect()
    }

    /// Образцы открытого проекта: у GUI-хоста — список GUI (файл проекта
    /// держит его писатель), у отдельного — из `.vectre`.
    async fn current_samples(&self) -> Result<Option<(PathBuf, Vec<SampleOut>)>, McpError> {
        if let Some(ctx) = self.ws.gui_context() {
            let Some(p) = &ctx.project else { return Ok(None) };
            let samples = p
                .samples
                .iter()
                .map(|s| SampleOut {
                    image_id: None,
                    name: file_label(&s.path),
                    path: s.path.display().to_string(),
                    sha256: s.sha256.as_ref().map(sha_hex),
                    kind: Some(s.kind.clone()),
                    present: s.path.is_file(),
                    index_state: None,
                    added: None,
                    scope: None,
                })
                .collect();
            return Ok(Some((p.path.clone(), samples)));
        }
        let Some(path) = self.ws.project_path() else { return Ok(None) };
        let p = path.clone();
        let samples = tokio::task::spawn_blocking(move || read_samples(&p))
            .await
            .map_err(join_failed)?
            .map_err(invalid)?;
        Ok(Some((path, samples)))
    }

    /// Проставить `image_id` образцам, открытым у хоста.
    fn mark_open(&self, samples: &mut [SampleOut]) {
        let open = self.open_ids();
        for s in samples {
            let key = vect_project::canonical_path(Path::new(&s.path)).ok();
            s.image_id =
                key.and_then(|k| open.iter().find(|(p, _)| *p == k).map(|(_, id)| id.clone()));
        }
    }
}

fn samples_text(title: &str, samples: &[SampleOut]) -> String {
    let mut text = format!("{title}: {} samples\n", samples.len());
    for s in samples {
        let _ = writeln!(
            text,
            "  {}{}  {}  {}{}",
            s.name,
            s.image_id.as_ref().map(|i| format!(" [{i}]")).unwrap_or_default(),
            s.kind.as_deref().unwrap_or("?"),
            s.path,
            if s.present { "" } else { "  (missing)" }
        );
    }
    text
}

#[tool_router(router = samples_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "projects",
        description = "Проекты: открытый у этого хоста (у GUI-хоста — проект GUI) и недавние проекты GUI (`recent_projects` из `VectRE.app` рядом с GUI; только чтение) — путь, есть ли файл, сколько образов (`null` — файл занят или не читается). Открыть проект — `project_open` (у GUI-хоста — в самом GUI).",
        output_schema = schema_for_type::<ProjectsOut>()
    )]
    async fn projects(
        &self,
        Parameters(NoArgs {}): Parameters<NoArgs>,
    ) -> Result<CallToolResult, McpError> {
        let current = self.ws.project_path();
        let dir = catalog::settings_dir();
        let d = dir.clone();
        let cur = current.clone();
        let recent = tokio::task::spawn_blocking(move || {
            let Some(d) = d else { return Vec::new() };
            catalog::recent_projects(&d)
                .into_iter()
                .enumerate()
                .map(|(rank, path)| {
                    // Открытый у GUI проект заперт его писателем: число — из контекста.
                    let busy = cur.as_ref().is_some_and(|c| paths_same(c, &path));
                    ProjectRefOut {
                        name: path
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        present: path.is_file(),
                        rank,
                        images: if busy { None } else { count_images(&path) },
                        path: path.display().to_string(),
                    }
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(join_failed)?;
        let mut recent = recent;
        if let Some(ctx) = self.ws.gui_context()
            && let Some(p) = &ctx.project
        {
            for r in &mut recent {
                if paths_same(Path::new(&r.path), &p.path) {
                    r.images = Some(p.images);
                }
            }
        }
        let mut text = format!(
            "current project: {}\nrecent projects ({}):\n",
            current.as_ref().map_or_else(|| "none".to_owned(), |p| p.display().to_string()),
            recent.len()
        );
        for r in &recent {
            let _ = writeln!(
                text,
                "  {}  {}{}",
                r.name,
                r.path,
                match (r.present, r.images) {
                    (false, _) => "  (missing)".to_owned(),
                    (true, Some(n)) => format!("  {n} images"),
                    (true, None) => String::new(),
                }
            );
        }
        let out = ProjectsOut {
            current: current.map(|p| p.display().to_string()),
            recent,
            settings_dir: dir.map(|d| d.display().to_string()),
        };
        both(text, &out)
    }

    #[tool(
        name = "project_samples",
        description = "Образцы проекта (по умолчанию — открытого): имя, путь, sha256 содержимого, вид (`pe`/`minidump`), есть ли файл, состояние индекса функций (`fresh`/`stale`/`none`) и `image_id`, если образ открыт у этого хоста. Другой `.vectre` читается без записи; занятый другим процессом — отказ.",
        output_schema = schema_for_type::<ProjectSamplesOut>()
    )]
    async fn project_samples(
        &self,
        Parameters(ProjectSamplesArgs { project }): Parameters<ProjectSamplesArgs>,
    ) -> Result<CallToolResult, McpError> {
        let current = self.current_samples();
        let (path, mut samples) = match project {
            Some(p) if !self.ws.project_path().is_some_and(|c| paths_same(&c, Path::new(&p))) => {
                if vect_project::is_share_or_device(Path::new(&p)) {
                    return Err(invalid(format!(
                        "{p}: network paths and devices are not opened, only a regular file"
                    )));
                }
                let path = PathBuf::from(&p);
                let q = path.clone();
                let samples = tokio::task::spawn_blocking(move || read_samples(&q))
                    .await
                    .map_err(join_failed)?;
                match samples {
                    Ok(s) => (path, s),
                    Err(text) => return Ok(refused(text)),
                }
            }
            _ => match current.await? {
                Some(found) => found,
                None => return Err(invalid(crate::workspace::ProjectFailure::NoProject)),
            },
        };
        self.mark_open(&mut samples);
        let text = samples_text(&path.display().to_string(), &samples);
        both(text, &ProjectSamplesOut { project: path.display().to_string(), samples })
    }

    #[tool(
        name = "samples_recent",
        description = "Недавние образцы: `scope` = `project` (образцы открытого проекта), `projectless` (свободные образцы хаба GUI — файлы вне проектов, новые первыми) или `all`. Сохранённый анализ образца без проекта — стадия SCR (поле `note`).",
        output_schema = schema_for_type::<SamplesRecentOut>()
    )]
    async fn samples_recent(
        &self,
        Parameters(SamplesRecentArgs { scope, limit }): Parameters<SamplesRecentArgs>,
    ) -> Result<CallToolResult, McpError> {
        let scope = scope.unwrap_or_else(|| "all".to_owned());
        let (with_project, projectless) = match scope.as_str() {
            "project" => (true, false),
            "projectless" => (false, true),
            "all" => (true, true),
            other => {
                return Err(invalid(format!(
                    "scope {other:?}: expected `project`, `projectless` or `all`"
                )));
            }
        };
        let limit = limit.unwrap_or(RECENT_DEFAULT).clamp(1, MAX_LIMIT);
        let mut samples = Vec::new();
        if with_project && let Some((_, mut found)) = self.current_samples().await? {
            for s in &mut found {
                s.scope = Some("project".to_owned());
            }
            samples.extend(found);
        }
        if projectless {
            let free = tokio::task::spawn_blocking(|| {
                catalog::settings_dir().map(|d| catalog::free_samples(&d)).unwrap_or_default()
            })
            .await
            .map_err(join_failed)?;
            samples.extend(free.into_iter().map(|f| SampleOut {
                image_id: None,
                name: file_label(&f.path),
                present: f.path.is_file(),
                path: f.path.display().to_string(),
                sha256: f.sha256,
                kind: f.kind,
                index_state: None,
                added: Some(f.added),
                scope: Some("projectless".to_owned()),
            }));
        }
        samples.truncate(limit);
        self.mark_open(&mut samples);
        let note = projectless.then(|| {
            "a projectless sample's stored analysis (names, comments without a project) \
             lands with the per-sample store in SCR-1/SCR-2"
                .to_owned()
        });
        let text = samples_text(&format!("recent samples ({scope})"), &samples);
        both(text, &SamplesRecentOut { scope, samples, note })
    }
}

/// Один ли это путь (канонически, без учёта регистра у Windows).
fn paths_same(a: &Path, b: &Path) -> bool {
    match (vect_project::canonical_path(a), vect_project::canonical_path(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
    }
}
