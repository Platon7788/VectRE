//! Образы и проект рабочего пространства: `open`, `close`, `images`,
//! `project_open` / `project_save` / `project_close`.

use super::*;

/// RGN-3: у сырого региона — откуда база и разрядность и его строки
/// `RGN003x` (разрядность принята, файл в папке дампа, …) — в текст ответа
/// `open` / `gui_open`.
pub(crate) fn region_notes(image: &vect_image::Image, text: &mut String) {
    let Some(r) = image.region() else { return };
    let from = if r.from_name { "the file name" } else { "the answer" };
    let kind = if r.params.code { "code" } else { "data" };
    let _ = write!(text, "\nraw region ({kind}): base and bitness from {from}");
    for line in image.diagnostics().iter().filter(|l| l.starts_with("RGN003")) {
        let _ = write!(text, "\nnote: {line}");
    }
}

impl VectServer {
    /// RGN-3: аргументы `base`/`bits`/`code` — ответ для файла `path` в
    /// процессе (`vect_image::remember_region`). Порознь — отказ с тем, чего
    /// не хватает; файл уже открыт с другим ответом — отказ (два ответа
    /// одному пути процесс не держит, `close` сначала).
    pub(crate) fn remember_region_args(
        &self,
        path: &str,
        args: &super::args::RegionArgs,
    ) -> Result<(), McpError> {
        let (base, bits) = match (args.base, args.bits) {
            (None, None) if args.code.is_none() => return Ok(()),
            (Some(base), Some(bits)) => (base, bits),
            _ => {
                return Err(invalid(
                    "a raw region needs both base and bits (32 or 64); code is optional",
                ));
            }
        };
        if !matches!(bits, 32 | 64) {
            return Err(invalid(format!("bits is 32 or 64, not {bits}")));
        }
        let params = vect_image::RegionParams { base, bits, code: args.code.unwrap_or(true) };
        let file = Path::new(path);
        let same = |other: &Path| match (std::fs::canonicalize(other), std::fs::canonicalize(file))
        {
            (Ok(a), Ok(b)) => a == b,
            _ => other == file,
        };
        for (id, slot) in self.ws.list() {
            if let Some(r) = slot.image().region()
                && r.params != params
                && same(&r.file)
            {
                return Err(invalid(format!(
                    "{id} is this file open as base {:#x}, {}-bit, {}: close it first",
                    r.params.base,
                    r.params.bits,
                    if r.params.code { "code" } else { "data" }
                )));
            }
        }
        vect_image::remember_region(file, params);
        Ok(())
    }
}

/// Строка `images` об одном образе — та же у ресурса `vectre://{image}`.
pub(crate) fn image_line(i: &ImageInfo) -> String {
    let project = i.project.as_deref().map(|p| format!(", project {p}")).unwrap_or_default();
    format!("{}: {}: {}-bit, {} patches{project}\n", i.image, i.path, i.bits, i.patches)
}

#[tool_router(router = images_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "open",
        description = "Открыть PE, минидамп, папку дампа (или её `dump_manifest.json`) или файл сырого региона (база из имени `region_<BASE16>_<SIZE8>_<PROT>.bin`, иначе `base` + `bits`; `code: false` — данные); возвращает идентификатор образа — имя файла (`Engine.dll`; второй одноимённый — `Engine.dll~3f2a`, образ второго проекта GUI — `Engine.dll@<проект>`), тот же после перезапуска; `image` принимает и путь, и `imgN`. `project` — открытый проект, чьим образом станет файл (у GUI-хоста — когда файл во вкладках нескольких проектов). Образ — база в памяти сервера (~400 МиБ на прогретый kernel32): `close` освобождает",
        output_schema = schema_for_type::<Opened>()
    )]
    async fn open(
        &self,
        Parameters(OpenArgs { path, project, region }): Parameters<OpenArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.remember_region_args(&path, &region)?;
        // Чтение файла и разбор — в блокирующем потоке: исполнитель tokio не
        // ждёт диска.
        let (id, slot, warning) =
            self.ws.open_image_in(path.clone(), project).await.map_err(open_failed)?;
        let image = slot.image();
        let project = self.ws.image_project(&slot).map(|p| p.display().to_string());
        let out = Opened {
            image: id.0.clone(),
            path,
            bits: image.bits(),
            base: image.base(),
            entry: image.entry_point(),
            sections: sections_of(image),
            warning: warning.clone(),
            project,
        };
        let entry = match out.entry {
            Some(e) => format!("entry {e:#x}"),
            None => "no entry point".to_owned(),
        };
        let mut text = format!(
            "{id}: {}: {}-bit, base {:#x}, {entry}, {} sections",
            out.path,
            out.bits,
            out.base,
            out.sections.len()
        );
        // Образ открыт, но в `.vectre` не записан — сказать, а не промолчать.
        if let Some(w) = warning {
            let _ = write!(text, "\nwarning: {w}");
        }
        region_notes(image, &mut text);
        // LOG-1: чтение и разбор этого слота (у образа, открытого раньше, —
        // того первого открытия).
        Ok(with_perf(both(text, &out)?, slot.open_reports()))
    }

    #[tool(
        name = "close",
        description = "Закрыть образ (любое его имя: идентификатор, путь, `imgN`); его идентификатор больше не действует",
        output_schema = schema_for_type::<Closed>()
    )]
    async fn close(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        // Любое имя образа (`ids`): ответ — его идентификатор и путь.
        let slot = self.ws.get(&ImageId(image.clone()));
        let (id, path) = slot.map_or_else(
            || (image.clone(), String::new()),
            |s| (s.id().to_owned(), s.path.clone()),
        );
        if !self.ws.close(&ImageId(image.clone())) {
            return Err(invalid(format!("no such image: {image}")));
        }
        both(format!("closed {id}: {path}"), &Closed { image: id, path })
    }

    #[tool(
        name = "project_open",
        description = "Открыть файл `.vectre` в рабочем пространстве; последующие `open` регистрируют пути, `functions` и `decompile` читают overlay имён. У GUI-хоста проекты открывает пользователь: ответ — сводка проекта, открытого в GUI (любого из открытых), иначе отказ со списком открытых",
        output_schema = schema_for_type::<ProjectOut>()
    )]
    async fn project_open(
        &self,
        Parameters(ProjectPathArgs { path }): Parameters<ProjectPathArgs>,
    ) -> Result<CallToolResult, McpError> {
        let info = match self.ws.open_project(path).await {
            Ok(info) => info,
            Err(e) => return project_failed(e),
        };
        let out = ProjectOut { path: info.path, images: info.images, migrated: info.migrated };
        both(project_line("opened", &out), &out)
    }

    #[tool(
        name = "project_close",
        description = "Закрыть открытый `.vectre`: сервер забывает проект (файл он и так не держит — открывает на время каждой операции), seed'ы проекта уходят из открытых образов; следующие `functions` / `decompile` идут без overlay, пока не открыть проект снова.",
        output_schema = schema_for_type::<ProjectCloseOut>()
    )]
    async fn project_close(&self) -> Result<CallToolResult, McpError> {
        let closed = match self.ws.close_project().await {
            Ok(closed) => closed,
            Err(e) => return project_failed(e),
        };
        let msg = if closed { "project closed\n" } else { "no project was open\n" };
        both(msg, &ProjectCloseOut { closed })
    }

    #[tool(
        name = "project_save",
        description = "Сохранить открытые образы в файл `.vectre` (создать, если нет); overlay и список образов остаются на диске. У GUI-хоста — сводка проекта, открытого в GUI (любого из открытых): его записи уже в файле, вкладки без проекта в него не добавляются",
        output_schema = schema_for_type::<ProjectOut>()
    )]
    async fn project_save(
        &self,
        Parameters(ProjectPathArgs { path }): Parameters<ProjectPathArgs>,
    ) -> Result<CallToolResult, McpError> {
        let info = match self.ws.save_project(path).await {
            Ok(info) => info,
            Err(e) => return project_failed(e),
        };
        let out = ProjectOut { path: info.path, images: info.images, migrated: info.migrated };
        both(project_line("saved", &out), &out)
    }

    #[tool(
        name = "images",
        description = "Открытые образы: идентификатор, путь, разрядность, число патчей и проект (`project`, `null` — без проекта). У GUI-хоста — вкладки; один файл во вкладках двух проектов — два образа с разными идентификаторами",
        output_schema = schema_for_type::<ImagesOut>()
    )]
    async fn images(&self) -> Result<CallToolResult, McpError> {
        let images: Vec<ImageInfo> = self
            .ws
            .list()
            .into_iter()
            .map(|(id, slot)| ImageInfo {
                project: self.ws.image_project(&slot).map(|p| p.display().to_string()),
                image: id.0,
                path: slot.path.clone(),
                bits: slot.bits(),
                patches: slot.patch_count(),
            })
            .collect();
        let text = if images.is_empty() {
            "no images open\n".to_owned()
        } else {
            images.iter().map(image_line).collect()
        };
        both(text, &ImagesOut { images })
    }
}

/// Текст ответа `project_open` / `project_save`: `verb path: N images`, и
/// миграция файла старой схемы, если она была.
fn project_line(verb: &str, out: &ProjectOut) -> String {
    let mut line = format!("{verb} {}: {} images", out.path, out.images);
    if let Some(m) = &out.migrated {
        line.push_str("; ");
        line.push_str(m);
    }
    line
}
