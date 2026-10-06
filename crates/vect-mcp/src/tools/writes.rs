//! Записи агента в проект: `rename`, `set_comment`, `make_function` и
//! проверка их адреса.

use super::*;

/// К чему должна относиться запись в проект.
#[derive(Debug, Clone, Copy)]
enum Target {
    /// Найденная функция образа.
    Function,
    /// Байт, который в образе есть.
    Mapped,
    /// Байт исполняемой секции образа (seed функции): вне образа — «is not
    /// in», вне кода — текст `vectre` для адреса вне кода.
    Code,
}

impl VectServer {
    /// Записи в проект без открытого проекта — отказ сразу, до проверки
    /// адреса (она может стоить поиска функций большого образа).
    fn require_project(&self) -> Result<(), McpError> {
        match self.ws.project_path() {
            Some(_) => Ok(()),
            None => Err(invalid(crate::workspace::ProjectFailure::NoProject)),
        }
    }

    /// Проверка адреса записи в проект (RV-H 34): `None` — годится, иначе
    /// ответ-отказ с текстом (`is_error`, как у чтений: аргумент верный,
    /// образ на него не отвечает).
    async fn check_target(
        &self,
        slot: &Arc<ImageSlot>,
        addr: u64,
        target: Target,
        ct: CancellationToken,
    ) -> Result<Option<CallToolResult>, McpError> {
        // Seed'ы проекта — во входе базы до проверки: «Сделать функцией»
        // из UI — тоже функция.
        self.overlay_of(slot).await?;
        let path = slot.path.clone();
        let refusal = slot
            .with_db(ct, move |db, img| match target {
                Target::Function => (!listed(db, img, &path).0.contains(&addr))
                    .then(|| format!("{addr:#x} is not a function in {path}")),
                Target::Mapped => {
                    (!mapped(db, img, addr)).then(|| format!("{addr:#x} is not in {path}"))
                }
                Target::Code => {
                    let executable = img
                        .parsed(db)
                        .sections()
                        .iter()
                        .any(|s| s.executable && (s.start..s.end).contains(&addr));
                    if !mapped(db, img, addr) {
                        Some(format!("{addr:#x} is not in {path}"))
                    } else {
                        (!executable).then(|| not_code(addr, &path))
                    }
                }
            })
            .await
            .map_err(read_failed)?;
        Ok(refusal.map(refused))
    }
}

#[tool_router(router = writes_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "rename",
        description = "Задать overlay-имя функции в открытом `.vectre` (`project_open` заранее). Адрес — найденная функция образа, имя — до 512 байт без управляющих символов. Пустое `name` снимает overlay. Пишется через журнал: `undo` в UI вернёт прежнее.",
        output_schema = schema_for_type::<RenameOut>()
    )]
    async fn rename(
        &self,
        Parameters(RenameArgs { image, addr, name }): Parameters<RenameArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let name = name.trim().to_owned();
        check_text("name", &name, MAX_NAME, false)?;
        self.require_project()?;
        // RV-H 34: имя — функции образа (с seed'ами проекта); снять overlay
        // можно и там, где функции больше нет, но не вне образа.
        let target = if name.is_empty() { Target::Mapped } else { Target::Function };
        if let Some(refusal) = self.check_target(&slot, addr, target, ctx.ct).await? {
            return Ok(refusal);
        }
        // Поиск id образа и запись — одна сессия проекта (без окна между
        // ними); в GUI-хосте — команда `App`, ответ после записи.
        if let Err(e) = self.ws.rename(&slot, addr, name.clone()).await {
            return project_failed(e);
        }
        let shown = if name.is_empty() { "<cleared>" } else { name.as_str() };
        both(format!("renamed {addr:#x} → {shown}\n"), &RenameOut { addr, name })
    }

    #[tool(
        name = "set_comment",
        description = "Установить комментарий по адресу в открытом `.vectre` (`project_open` заранее). Адрес — байт образа, текст — до 16 КиБ. Пустое `text` — удалить комментарий (журнал сохраняет обе версии, `undo` вернёт).",
        output_schema = schema_for_type::<SetCommentOut>()
    )]
    async fn set_comment(
        &self,
        Parameters(SetCommentArgs { image, addr, text }): Parameters<SetCommentArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let text = text.trim().to_owned();
        check_text("text", &text, MAX_COMMENT, true)?;
        self.require_project()?;
        // RV-H 34: комментарий — к байту образа, а не к адресу, которого нет.
        if let Some(refusal) = self.check_target(&slot, addr, Target::Mapped, ctx.ct).await? {
            return Ok(refusal);
        }
        if let Err(e) = self.ws.comment(&slot, addr, text.clone()).await {
            return project_failed(e);
        }
        let shown = if text.is_empty() { "<cleared>" } else { text.as_str() };
        both(format!("comment {addr:#x} := {shown}\n"), &SetCommentOut { addr, text })
    }

    #[tool(
        name = "make_function",
        description = "«Сделать функцией» (P в IDA): пометить адрес началом функции в открытом `.vectre` (`project_open` заранее) — seed проекта и входа базы; следующий `functions` находит её и её вызываемых. Адрес — байт исполняемой секции образа. Пишется через журнал: `undo` в UI вернёт.",
        output_schema = schema_for_type::<MakeFunctionOut>()
    )]
    async fn make_function(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        self.require_project()?;
        // Seed — только в коде: как «Сделать функцией» GUI
        // (`MakeFunctionNotCode`), текстом `vectre` для адреса вне кода.
        if let Some(refusal) = self.check_target(&slot, addr, Target::Code, ctx.ct).await? {
            return Ok(refusal);
        }
        let added = match self.ws.make_function(&slot, addr).await {
            Ok(added) => added,
            Err(e) => return project_failed(e),
        };
        let text = if added {
            format!("function {addr:#x} marked\n")
        } else {
            format!("function {addr:#x} was already marked\n")
        };
        both(text, &MakeFunctionOut { addr, added })
    }
}
