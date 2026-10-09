//! Образы и проект рабочего пространства: `open`, `close`, `images`,
//! `project_open` / `project_save` / `project_close`.

use super::*;

#[tool_router(router = images_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "open",
        description = "Открыть PE-образ; возвращает идентификатор образа для остальных инструментов — имя файла (`Engine.dll`; второй одноимённый — `Engine.dll~3f2a`), тот же после перезапуска сервера; `image` принимает и путь, и прежние `imgN`. Число открытых образов ничем не ограничено, а каждый — база в памяти сервера (около 400 МиБ на прогретый образ размера kernel32): `close` освобождает",
        output_schema = schema_for_type::<Opened>()
    )]
    async fn open(
        &self,
        Parameters(OpenArgs { path }): Parameters<OpenArgs>,
    ) -> Result<CallToolResult, McpError> {
        // Чтение файла и разбор — в блокирующем потоке: исполнитель tokio не
        // ждёт диска.
        let (id, slot, warning) = self.ws.open_image(path.clone()).await.map_err(open_failed)?;
        let image = slot.image();
        let out = Opened {
            image: id.0.clone(),
            path,
            bits: image.bits(),
            base: image.base(),
            entry: image.entry_point(),
            sections: sections_of(image),
            warning: warning.clone(),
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
        description = "Открыть файл `.vectre` в рабочем пространстве; последующие `open` регистрируют пути, `functions` и `decompile` читают overlay имён",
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
        let out = ProjectOut { path: info.path, images: info.images };
        both(format!("opened {}: {} images", out.path, out.images), &out)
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
        description = "Сохранить открытые образы в файл `.vectre` (создать, если нет); overlay и список образов остаются на диске",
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
        let out = ProjectOut { path: info.path, images: info.images };
        both(format!("saved {}: {} images", out.path, out.images), &out)
    }

    #[tool(
        name = "images",
        description = "Открытые образы: идентификатор, путь, разрядность, число патчей",
        output_schema = schema_for_type::<ImagesOut>()
    )]
    async fn images(&self) -> Result<CallToolResult, McpError> {
        let images: Vec<ImageInfo> = self
            .ws
            .list()
            .into_iter()
            .map(|(id, slot)| ImageInfo {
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
