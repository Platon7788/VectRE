//! MCP-2 (дизайн §5.3): проекты и образцы — `projects`, `project_samples`,
//! `samples_recent`. Источники: открытый проект (у GUI-хоста — проект GUI,
//! его список образцов), недавние проекты и свободные образцы GUI
//! ([`crate::catalog`]), сам `.vectre` на чтение.

use std::path::{Path, PathBuf};

use std::time::UNIX_EPOCH;

use vect_perf::recorded_path::{asked_path, recorded_path};

use super::args::{
    NoArgs, OpenProjectOut, ProjectRefOut, ProjectSamplesArgs, ProjectSamplesOut, ProjectsOut,
    SampleOut, SamplesRecentArgs, SamplesRecentOut, StoredOut,
};
use super::*;
use crate::catalog;
use crate::workspace::paths_eq;

/// По умолчанию строк у `samples_recent`.
const RECENT_DEFAULT: usize = 50;

/// Имя файла пути.
fn file_label(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// Есть ли файл по записанному пути. Путь выбрал автор проекта или образца:
/// не обычный локальный — не проверяется, и ответ говорит почему.
fn presence(path: &Path) -> (Option<bool>, Option<String>) {
    match recorded_path(path) {
        Ok(path) => (Some(path.is_file()), None),
        Err(why) => (None, Some(why.to_string())),
    }
}

/// Байты как hex.
fn sha_hex(sha: &[u8; 32]) -> String {
    hex(sha)
}

/// Образцы проекта `path` из самого `.vectre` (на чтение, с повтором, пока
/// его держит другой владелец) — с состоянием индекса функций.
fn read_samples(path: &Path) -> Result<Vec<SampleOut>, String> {
    let held = vect_project::open_patiently(path, true, vect_project::PEER_WAIT).map_err(|e| {
        // Ошибка формата уже называет файл.
        if e.format_note().is_some() { e.to_string() } else { format!("{}: {e}", path.display()) }
    })?;
    let records = held.images().map_err(|e| e.to_string())?;
    Ok(records
        .into_iter()
        .map(|r| {
            let index = match held.function_index_candidate(r.id, vect_db::DISCOVERY_ANALYZER) {
                Ok(Some(c)) => recorded_path(&r.path)
                    .ok()
                    .map(|file| if c.check_file(&file).is_some() { "fresh" } else { "stale" }),
                Ok(None) => Some("none"),
                Err(_) => None,
            };
            let (present, not_checked) = presence(&r.path);
            SampleOut {
                image_id: None,
                name: file_label(&r.path),
                path: r.path.display().to_string(),
                sha256: Some(sha_hex(&r.sha256)),
                kind: Some(r.kind.as_str().to_owned()),
                present,
                not_checked,
                index_state: index.map(str::to_owned),
                added: None,
                scope: None,
                project: Some(path.display().to_string()),
                stored: None,
                note: None,
                store: None,
            }
        })
        .collect())
}

/// Сколько образов в проекте `path` (`None` — файл не прочитан: занят,
/// нет, чужой) и пометка файла другого формата
/// ([`vect_project::Error::format_note`]) — его список показывает, а не
/// падает.
fn count_images(path: &Path) -> (Option<usize>, Option<String>) {
    match vect_project::Project::open_read(path).and_then(|p| p.images()) {
        Ok(v) => (Some(v.len()), None),
        Err(e) => (None, e.format_note().map(str::to_owned)),
    }
}

impl VectServer {
    /// Идентификаторы открытых у хоста образов по каноническому пути — с
    /// проектом образа (MP-3).
    fn open_ids(&self) -> Vec<(PathBuf, Option<PathBuf>, String)> {
        self.ws
            .list()
            .into_iter()
            .filter_map(|(id, slot)| {
                let project = self.ws.image_project(&slot);
                vect_project::canonical_path(Path::new(&slot.path)).ok().map(|k| (k, project, id.0))
            })
            .collect()
    }

    /// Открытый у хоста проект, который назвал `asked` (по пути), или
    /// активный (`None`).
    fn open_project_named(&self, asked: Option<&str>) -> Option<PathBuf> {
        match asked {
            None => self.ws.project_path(),
            Some(a) => self.ws.project_paths().into_iter().find(|c| paths_eq(c, Path::new(a))),
        }
    }

    /// Образцы открытого проекта `project`: у GUI-хоста — список GUI (файл
    /// проекта держит его писатель; MP-3 — любой из открытых), у
    /// отдельного — из `.vectre`.
    async fn current_samples(
        &self,
        project: &Path,
    ) -> Result<Option<(PathBuf, Vec<SampleOut>)>, McpError> {
        if let Some(ctx) = self.ws.gui_context() {
            let Some(p) = ctx.project_at(project) else { return Ok(None) };
            let samples = p
                .samples
                .iter()
                .map(|s| {
                    let (present, not_checked) = presence(&s.path);
                    SampleOut {
                        image_id: None,
                        name: file_label(&s.path),
                        path: s.path.display().to_string(),
                        sha256: s.sha256.as_ref().map(sha_hex),
                        kind: Some(s.kind.clone()),
                        present,
                        not_checked,
                        index_state: None,
                        added: None,
                        scope: None,
                        project: Some(p.path.display().to_string()),
                        stored: None,
                        note: None,
                        store: None,
                    }
                })
                .collect();
            return Ok(Some((p.path.clone(), samples)));
        }
        let path = project.to_path_buf();
        let p = path.clone();
        let samples = tokio::task::spawn_blocking(move || read_samples(&p))
            .await
            .map_err(join_failed)?
            .map_err(invalid)?;
        Ok(Some((path, samples)))
    }

    /// Проставить `image_id` образцам, открытым у хоста.
    /// MP-3: у GUI-хоста — образ вкладки проекта образца (`s.project`),
    /// иначе вкладки без проекта; вкладка того же файла в другом проекте —
    /// не этот образец. У отдельного сервера — по пути, как раньше.
    fn mark_open(&self, samples: &mut [SampleOut]) {
        let open = self.open_ids();
        let gui = self.ws.is_gui();
        for s in samples {
            // Записанный путь, который трогать нельзя, сравнивается текстом:
            // такой файл мог открыть сам пользователь.
            let path = Path::new(&s.path);
            let key = recorded_path(path).map_or_else(
                |_| Some(path.to_path_buf()),
                |path| vect_project::canonical_path(&path).ok(),
            );
            let Some(key) = key else {
                s.image_id = None;
                continue;
            };
            let want = s.project.as_deref().map(Path::new);
            let of = |project: Option<&Path>| {
                open.iter()
                    .find(|(p, owner, _)| *p == key && (!gui || owner.as_deref() == project))
                    .map(|(_, _, id)| id.clone())
            };
            s.image_id = of(want).or_else(|| if want.is_some() { of(None) } else { None });
        }
    }
}

fn samples_text(title: &str, samples: &[SampleOut]) -> String {
    let mut text = format!("{title}: {} samples\n", samples.len());
    for s in samples {
        // SCR-2: сохранённый анализ образца без проекта — коротко.
        let stored = s.stored.as_ref().map_or_else(String::new, |st| {
            format!(
                "  saved: {} names, {} comments, {} seeds, {} regions, {} other{}",
                st.names,
                st.comments,
                st.seeds,
                st.regions,
                st.other,
                if st.function_index { ", function index" } else { "" }
            )
        });
        // Образец не прочитан (хранилище другого формата) — вместо пути
        // образца путь хранилища.
        let (path, missing) = match (&s.store, s.path.is_empty()) {
            (Some(store), true) => (format!("store {store}"), ""),
            _ => (
                s.path.clone(),
                match s.present {
                    Some(true) => "",
                    Some(false) => "  (missing)",
                    None => "  (not checked)",
                },
            ),
        };
        let unchecked = s.not_checked.as_ref().map(|why| format!("  path not touched: {why}"));
        let _ = writeln!(
            text,
            "  {}{}  {}  {path}{missing}{}{stored}{}",
            s.name,
            s.image_id.as_ref().map(|i| format!(" [{i}]")).unwrap_or_default(),
            s.kind.as_deref().unwrap_or("?"),
            unchecked.unwrap_or_default(),
            s.note.as_ref().map(|n| format!("  saved analysis: {n}")).unwrap_or_default()
        );
    }
    text
}

#[tool_router(router = samples_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "projects",
        description = "Проекты: открытые у этого хоста (`open`; у GUI-хоста — все открытые в GUI, активный — `current`) и недавние проекты GUI (`recent_projects` из `VectRE.app` рядом с GUI; только чтение) — путь, есть ли файл, сколько образов (`null` — файл занят или не читается; файл другого формата — `note`: `old format — recreate` или `newer format — needs a newer VectRE`). Открыть проект — `project_open` (у GUI-хоста — в самом GUI).",
        output_schema = schema_for_type::<ProjectsOut>()
    )]
    async fn projects(
        &self,
        Parameters(NoArgs {}): Parameters<NoArgs>,
    ) -> Result<CallToolResult, McpError> {
        let current = self.ws.project_path();
        let opened = self.ws.project_paths();
        let dir = catalog::settings_dir();
        let d = dir.clone();
        let recent = tokio::task::spawn_blocking(move || {
            let Some(d) = d else { return Vec::new() };
            catalog::recent_projects(&d)
                .into_iter()
                .enumerate()
                .map(|(rank, path)| {
                    // Открытый у GUI проект заперт его писателем: число — из контекста.
                    let busy = opened.iter().any(|c| paths_same(c, &path));
                    let (images, note) = if busy { (None, None) } else { count_images(&path) };
                    ProjectRefOut {
                        name: path
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        present: path.is_file(),
                        rank,
                        images,
                        note,
                        path: path.display().to_string(),
                    }
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(join_failed)?;
        let mut recent = recent;
        let ctx = self.ws.gui_context();
        if let Some(ctx) = &ctx {
            for p in &ctx.projects {
                for r in &mut recent {
                    if paths_same(Path::new(&r.path), &p.path) {
                        r.images = Some(p.images);
                    }
                }
            }
        }
        // MP-3: все открытые проекты — у GUI-хоста их бывает несколько.
        let open: Vec<OpenProjectOut> = self
            .ws
            .project_paths()
            .into_iter()
            .map(|p| OpenProjectOut {
                name: p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                images: ctx.as_ref().and_then(|c| c.project_at(&p)).map(|g| g.images),
                active: current.as_ref() == Some(&p),
                path: p.display().to_string(),
            })
            .collect();
        let mut text = format!(
            "current project: {}\n",
            current.as_ref().map_or_else(|| "none".to_owned(), |p| p.display().to_string()),
        );
        if open.len() > 1 {
            let _ = writeln!(text, "open projects ({}):", open.len());
            for o in &open {
                let _ = writeln!(
                    text,
                    "  {}  {}{}{}",
                    o.name,
                    o.path,
                    o.images.map(|n| format!("  {n} images")).unwrap_or_default(),
                    if o.active { "  (active)" } else { "" }
                );
            }
        }
        let _ = writeln!(text, "recent projects ({}):", recent.len());
        for r in &recent {
            let _ = writeln!(
                text,
                "  {}  {}{}",
                r.name,
                r.path,
                match (r.present, r.images, &r.note) {
                    (false, ..) => "  (missing)".to_owned(),
                    (true, Some(n), _) => format!("  {n} images"),
                    (true, None, Some(note)) => format!("  ({note})"),
                    (true, None, None) => String::new(),
                }
            );
        }
        let out = ProjectsOut {
            current: current.map(|p| p.display().to_string()),
            open,
            recent,
            settings_dir: dir.map(|d| d.display().to_string()),
        };
        both(text, &out)
    }

    #[tool(
        name = "project_samples",
        description = "Образцы проекта (по умолчанию — открытого): имя, путь, sha256 содержимого, вид (`pe`/`minidump`), есть ли файл (`present: null` — не проверялось, причина — `not_checked`), состояние индекса функций (`fresh`/`stale`/`none`) и `image_id`, если образ открыт у этого хоста. Другой `.vectre` читается без записи; занятый другим процессом — отказ.",
        output_schema = schema_for_type::<ProjectSamplesOut>()
    )]
    async fn project_samples(
        &self,
        Parameters(ProjectSamplesArgs { project }): Parameters<ProjectSamplesArgs>,
    ) -> Result<CallToolResult, McpError> {
        let named = self.open_project_named(project.as_deref());
        let (path, mut samples) = match project {
            Some(p) if named.is_none() => {
                let path = asked_path(Path::new(&p))
                    .map_err(|why| invalid(format!("{p}: not opened: {why}")))?
                    .to_path_buf();
                let q = path.clone();
                let samples = tokio::task::spawn_blocking(move || read_samples(&q))
                    .await
                    .map_err(join_failed)?;
                match samples {
                    Ok(s) => (path, s),
                    Err(text) => return Ok(refused(text)),
                }
            }
            _ => match named {
                Some(open) => match self.current_samples(&open).await? {
                    Some(found) => found,
                    None => return Err(invalid(crate::workspace::ProjectFailure::NoProject)),
                },
                None => return Err(invalid(crate::workspace::ProjectFailure::NoProject)),
            },
        };
        self.mark_open(&mut samples);
        let text = samples_text(&path.display().to_string(), &samples);
        both(text, &ProjectSamplesOut { project: path.display().to_string(), samples })
    }

    #[tool(
        name = "samples_recent",
        description = "Недавние образцы: `scope` = `project` (образцы открытого проекта), `projectless` (свободные образцы хаба GUI, новые первыми, и образцы только с сохранённым анализом) или `all`. `stored` — сохранённый анализ образца без проекта (имена, комментарии, seed'ы, области, индекс функций; хранилище другого формата — `note` строки: `old format — clear the saved analysis` или `newer format — needs a newer VectRE`, путь хранилища — `store`; если образец из него не прочитан — `path` пуст, `present: false`); `note` ответа — каталога хранилищ у хоста нет.",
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
        // MP-3: образцы каждого открытого проекта (у GUI-хоста их бывает
        // несколько), активный — первым.
        let mut opened = self.ws.project_paths();
        if let Some(active) = self.ws.project_path() {
            opened.retain(|p| *p != active);
            opened.insert(0, active);
        }
        for project in opened {
            if with_project && let Some((_, mut found)) = self.current_samples(&project).await? {
                for s in &mut found {
                    s.scope = Some("project".to_owned());
                }
                samples.extend(found);
            }
        }
        let store_dir = self.ws.sample_store_dir();
        if projectless {
            let dir = store_dir.clone();
            let free = tokio::task::spawn_blocking(move || projectless_samples(dir.as_deref()))
                .await
                .map_err(join_failed)?;
            samples.extend(free);
        }
        samples.truncate(limit);
        self.mark_open(&mut samples);
        let note = (projectless && store_dir.is_none()).then(|| {
            "this host has no sample-store directory: the saved analysis of samples \
             without a project is not read"
                .to_owned()
        });
        let text = samples_text(&format!("recent samples ({scope})"), &samples);
        both(text, &SamplesRecentOut { scope, samples, note })
    }
}

/// SCR-2: образцы без проекта — свободные образцы хаба GUI (новые первыми)
/// с их сохранённым анализом, затем образцы, у которых есть только
/// хранилище (новые первыми по времени файла). Блокирующий.
fn projectless_samples(store_dir: Option<&Path>) -> Vec<SampleOut> {
    let free = catalog::settings_dir().map(|d| catalog::free_samples(&d)).unwrap_or_default();
    let mut stores: Vec<(std::time::SystemTime, PathBuf)> = store_dir
        .map(vect_project::samples::list)
        .unwrap_or_default()
        .into_iter()
        .map(|p| (std::fs::metadata(&p).and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH), p))
        .collect();
    stores.sort_by_key(|a| std::cmp::Reverse(a.0));
    // Сводка хранилища и пометка файла другого формата (не прочитан).
    let stored_of = |store: &Path| -> (Option<StoredOut>, Option<String>) {
        match vect_project::samples::summary(store) {
            Ok(s) => (
                s.map(|s| StoredOut {
                    store: store.display().to_string(),
                    names: s.names,
                    comments: s.comments,
                    seeds: s.seeds,
                    regions: s.regions,
                    other: s.other,
                    function_index: s.function_index,
                }),
                None,
            ),
            Err(e) => (None, e.format_note().map(str::to_owned)),
        }
    };
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<SampleOut> = free
        .into_iter()
        .map(|f| {
            let sha = f.sha256.as_deref().and_then(parse_sha);
            let store =
                store_dir.zip(sha).map(|(d, sha)| vect_project::samples::store_path(d, &sha));
            let (stored, note) =
                store.as_deref().filter(|p| p.is_file()).map_or((None, None), stored_of);
            // Хранилище другого формата — его путь отдельно от пути образца.
            let unread = note.as_ref().and(store.as_ref()).map(|p| p.display().to_string());
            if let Some(p) = store {
                seen.insert(p);
            }
            let (present, not_checked) = presence(&f.path);
            SampleOut {
                image_id: None,
                name: file_label(&f.path),
                present,
                not_checked,
                path: f.path.display().to_string(),
                sha256: f.sha256,
                kind: f.kind,
                index_state: None,
                added: Some(f.added),
                scope: Some("projectless".to_owned()),
                project: None,
                stored,
                note,
                store: unread,
            }
        })
        .collect();
    for (_, store) in stores.into_iter().filter(|(_, p)| !seen.contains(p)) {
        let held = match vect_project::open_patiently(&store, true, vect_project::PEER_WAIT) {
            Ok(held) => held,
            // Хранилище другого формата: образ не прочитать — строка о
            // самом хранилище (sha256 — его имя), чтобы его было видно.
            Err(e) => {
                if let Some(note) = e.format_note() {
                    out.push(old_store_row(&store, note));
                }
                continue;
            }
        };
        let rec = held.sample_image_id().ok().and_then(|id| held.image(id).ok().flatten());
        drop(held);
        let Some(rec) = rec else { continue };
        let (present, not_checked) = presence(&rec.path);
        out.push(SampleOut {
            image_id: None,
            name: file_label(&rec.path),
            present,
            not_checked,
            path: rec.path.display().to_string(),
            sha256: Some(sha_hex(&rec.sha256)),
            kind: Some(rec.kind.as_str().to_owned()),
            index_state: None,
            added: None,
            scope: Some("projectless".to_owned()),
            project: None,
            stored: stored_of(&store).0,
            note: None,
            store: None,
        });
    }
    out
}

/// Строка `samples_recent` о хранилище другого формата: образ в нём не
/// прочитан — образца в строке нет (`path` пуст, `present = false`), путь
/// самого хранилища — в `store`, sha256 — его имя, `note`.
fn old_store_row(store: &Path, note: &str) -> SampleOut {
    SampleOut {
        image_id: None,
        name: UNREAD_SAMPLE.to_owned(),
        present: Some(false),
        not_checked: None,
        path: String::new(),
        sha256: store.file_stem().map(|s| s.to_string_lossy().into_owned()),
        kind: None,
        index_state: None,
        added: None,
        scope: Some("projectless".to_owned()),
        project: None,
        stored: None,
        note: Some(note.to_owned()),
        store: Some(store.display().to_string()),
    }
}

/// Имя строки, чей образец не прочитан (хранилище другого формата).
const UNREAD_SAMPLE: &str = "(sample not read)";

/// sha256 из hex.
fn parse_sha(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Один ли это путь (канонически, без учёта регистра у Windows).
fn paths_same(a: &Path, b: &Path) -> bool {
    match (vect_project::canonical_path(a), vect_project::canonical_path(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
    }
}
