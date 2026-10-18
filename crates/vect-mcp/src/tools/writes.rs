//! Записи агента в проект: `rename`, `set_comment`, `make_function` и
//! проверка их адреса.

use super::args::{UndoOriginArgs, UndoOriginOut};
use super::*;
use crate::workspace::Expect;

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

/// FIX-RN: найденная функция, в CFG которой лежит `addr` (сам `addr` —
/// не начало найденной функции). Кандидаты — несколько ближайших начал не
/// выше `addr`: функции перемежаются, но не на десятки стартов.
pub(super) fn containing_function(
    db: &Database,
    img: ImageInput,
    found: &[u64],
    addr: u64,
) -> Option<u64> {
    let below = found.partition_point(|&s| s <= addr);
    found[..below]
        .iter()
        .rev()
        .take(8)
        .copied()
        .find(|&start| cfg(db, img, Function::new(db, start)).block_at(addr).is_some())
}

/// FIX-RN: почему `addr` — не начало функции, и что делать агенту:
/// `function` / `disasm` разбирают любой адрес кода, а имя ставится только
/// найденной функции (`make_function` добавляет её).
fn not_a_function_start(addr: u64, path: &str, inside: Option<u64>) -> String {
    let place = match inside {
        Some(f) => format!("it is inside {f:#x} (rename that function, or "),
        None => "discovery did not find a function here (".to_owned(),
    };
    format!(
        "{addr:#x} is not a function start in {path}: {place}call `make_function` \
         with {addr:#x} first, then `rename`)"
    )
}

/// FIX-RN: `expect` в форме показа (демангл полный, короткий, голый)
/// текущего искажённого имени — это и есть текущее имя: сырое.
fn canonical_expect(want: String, current: &str) -> String {
    if want == current {
        return want;
    }
    match vect_db::name_forms(current) {
        Some(f) if [&f.full, &f.short, &f.bare].iter().any(|form| **form == want) => {
            current.to_owned()
        }
        _ => want,
    }
}

/// Байт `addr` — в исполняемой секции образа.
fn executable(db: &Database, img: ImageInput, addr: u64) -> bool {
    img.parsed(db).sections().iter().any(|s| s.executable && (s.start..s.end).contains(&addr))
}

impl VectServer {
    /// Записи в проект без открытого проекта — отказ сразу, до проверки
    /// адреса (она может стоить поиска функций большого образа).
    fn require_project(&self) -> Result<(), McpError> {
        // MP-3: у GUI-хоста — любой открытый проект; в какой пишет запись,
        // решает проект вкладки образа.
        if self.ws.project_paths().is_empty() {
            return Err(invalid(crate::workspace::ProjectFailure::NoProject));
        }
        Ok(())
    }

    /// SCR-2: запись в образ слота — до проверки адреса (она может стоить
    /// поиска функций большого образа): нет файла знаний — отказ сразу.
    fn require_target(&self, slot: &ImageSlot) -> Result<(), McpError> {
        self.ws.can_write(slot).map_err(invalid)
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
                Target::Function => {
                    let found = listed(db, img, &path).0;
                    if found.binary_search(&addr).is_ok() {
                        None
                    } else if !mapped(db, img, addr) {
                        Some(format!("{addr:#x} is not in {path}"))
                    } else if !executable(db, img, addr) {
                        Some(format!("{addr:#x} is not a function in {path}: not executable code"))
                    } else {
                        // FIX-RN: `function` / `disasm` разбирают и этот
                        // адрес — отказ говорит, почему имя не ставится и
                        // что сделать.
                        let inside = containing_function(db, img, found, addr);
                        Some(not_a_function_start(addr, &path, inside))
                    }
                }
                Target::Mapped => {
                    (!mapped(db, img, addr)).then(|| format!("{addr:#x} is not in {path}"))
                }
                Target::Code => {
                    if !mapped(db, img, addr) {
                        Some(format!("{addr:#x} is not in {path}"))
                    } else {
                        (!executable(db, img, addr)).then(|| not_code(addr, &path))
                    }
                }
            })
            .await
            .map_err(read_failed)?;
        Ok(refusal.map(refused))
    }

    /// `expect` имени: что агент видел и имя образа без overlay (экспорт,
    /// PDB, `sub_*`) — его транзакция проекта сравнит, когда строки overlay
    /// нет.
    async fn expect_name(
        &self,
        slot: &Arc<ImageSlot>,
        addr: u64,
        want: String,
    ) -> Result<Expect, McpError> {
        let overlay = self.overlay_of(slot).await?.unwrap_or_default();
        let (want, absent) = slot
            .with_db(CancellationToken::new(), move |db, img| {
                let absent = vect_db::plain_function_name(db, img, addr);
                // FIX-RN: агент мог прочесть имя в форме демангла
                // (`demangled` ответов, форма показа `names`) — та же
                // функция, то же имя: сравнивается сырое, как хранится.
                let current = vect_db::FoldedNames::new(db, img, &[addr], &overlay)
                    .name(addr)
                    .unwrap_or_else(|| absent.clone());
                let want = canonical_expect(want.clone(), &current);
                (want, absent)
            })
            .await
            .map_err(read_failed)?;
        Ok(Expect { want, absent })
    }
}

#[tool_router(router = writes_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "undo_origin",
        description = "Откатить все свои правки в открытом проекте (`rename`, `set_comment`, `make_function` этого агента) в обратном порядке. Элемент, который после тебя менял кто-то другой (человек или другой агент), пропускается — в ответе: сколько откачено и что пропущено (кем изменено). Чужие правки не трогает. `project` — в каком проекте (путь `.vectre` или имя): у GUI-хоста с несколькими открытыми проектами обязателен, без него — отказ со списком; ответ называет проект. `image` — образ без проекта: откат в его хранилище образца (ответ называет файл хранилища).",
        output_schema = schema_for_type::<UndoOriginOut>()
    )]
    async fn undo_origin(
        &self,
        Parameters(UndoOriginArgs { project, image }): Parameters<UndoOriginArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = match &image {
            Some(image) => {
                let slot = self.slot(image)?;
                self.require_target(&slot)?;
                Some(slot)
            }
            None => {
                self.require_project()?;
                None
            }
        };
        let agent = crate::caller::current().label;
        let (reverted, skipped, project) = match self.ws.undo_origin(project, slot).await {
            Ok(r) => r,
            Err(e) => return project_failed(e),
        };
        let project = project.map(|p| p.display().to_string());
        let mut text = format!("{agent}: {reverted} edits reverted");
        if let Some(p) = &project {
            let _ = write!(text, " in {p}");
        }
        if skipped.is_empty() {
            text.push('\n');
        } else {
            let _ = writeln!(text, ", {} skipped (changed later by someone else):", skipped.len());
            for s in &skipped {
                let _ = writeln!(text, "  {s}");
            }
        }
        let out = UndoOriginOut { agent, project, reverted, skipped, text };
        both(out.text.clone(), &out)
    }

    #[tool(
        name = "rename",
        description = "Задать overlay-имя функции в открытом `.vectre` (`project_open` заранее); образ без проекта — в его хранилище образца (сохранённый анализ, тот же, что у вкладки GUI без проекта), если каталог хранилищ у хоста есть. Адрес — начало найденной функции (`function` → `found: true`; иначе сначала `make_function`), имя — до 512 байт без управляющих символов. Пустое `name` снимает overlay. Пишется через журнал с твоим именем агента: `undo` в UI вернёт прежнее, `undo_origin` откатит все твои правки. Имя, поставленное человеком, не перезаписывается — ответ с isError `human_owned: …` (оставь комментарий рядом); `expect` — имя, которое ты видел: сейчас другое — isError `conflict: …`.",
        output_schema = schema_for_type::<RenameOut>()
    )]
    async fn rename(
        &self,
        Parameters(RenameArgs { image, addr, name, expect }): Parameters<RenameArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let name = name.trim().to_owned();
        check_text("name", &name, MAX_NAME, false)?;
        self.require_target(&slot)?;
        // RV-H 34: имя — функции образа (с seed'ами проекта); снять overlay
        // можно и там, где функции больше нет, но не вне образа.
        let target = if name.is_empty() { Target::Mapped } else { Target::Function };
        if let Some(refusal) = self.check_target(&slot, addr, target, ctx.ct).await? {
            return Ok(refusal);
        }
        // MCP-1: «что видел» — у отдельного сервера с именем образа (без
        // overlay), с которым его сравнит транзакция проекта.
        let expect = match expect {
            Some(want) => Some(self.expect_name(&slot, addr, want.trim().to_owned()).await?),
            None => None,
        };
        // Поиск id образа и запись — одна сессия проекта (без окна между
        // ними); в GUI-хосте — команда `App`, ответ после записи.
        if let Err(e) = self.ws.rename(&slot, addr, name.clone(), expect).await {
            return project_failed(e);
        }
        let shown = if name.is_empty() { "<cleared>" } else { name.as_str() };
        both(format!("renamed {addr:#x} → {shown}\n"), &RenameOut { addr, name })
    }

    #[tool(
        name = "set_comment",
        description = "Установить комментарий по адресу в открытом `.vectre` (`project_open` заранее); образ без проекта — в его хранилище образца. Адрес — байт образа, текст — до 16 КиБ. Пустое `text` — удалить комментарий (журнал сохраняет обе версии, `undo` вернёт; `undo_origin` откатит все твои правки). Комментарий человека не перезаписывается — isError `human_owned: …`; `expect` — комментарий, который ты видел (пусто — не было): сейчас другой — isError `conflict: …`.",
        output_schema = schema_for_type::<SetCommentOut>()
    )]
    async fn set_comment(
        &self,
        Parameters(SetCommentArgs { image, addr, text, expect }): Parameters<SetCommentArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let text = text.trim().to_owned();
        check_text("text", &text, MAX_COMMENT, true)?;
        self.require_target(&slot)?;
        // RV-H 34: комментарий — к байту образа, а не к адресу, которого нет.
        if let Some(refusal) = self.check_target(&slot, addr, Target::Mapped, ctx.ct).await? {
            return Ok(refusal);
        }
        let expect =
            expect.map(|want| Expect { want: want.trim().to_owned(), absent: String::new() });
        if let Err(e) = self.ws.comment(&slot, addr, text.clone(), expect).await {
            return project_failed(e);
        }
        let shown = if text.is_empty() { "<cleared>" } else { text.as_str() };
        both(format!("comment {addr:#x} := {shown}\n"), &SetCommentOut { addr, text })
    }

    #[tool(
        name = "make_function",
        description = "«Сделать функцией» (P в IDA): пометить адрес началом функции в открытом `.vectre` (`project_open` заранее; образ без проекта — в его хранилище образца) — seed проекта и входа базы; следующий `functions` находит её и её вызываемых. Адрес — байт исполняемой секции образа. Пишется через журнал: `undo` в UI вернёт.",
        output_schema = schema_for_type::<MakeFunctionOut>()
    )]
    async fn make_function(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        self.require_target(&slot)?;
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

#[cfg(test)]
mod tests {
    use super::canonical_expect;

    #[test]
    fn an_expect_in_a_display_form_of_the_current_name_is_that_name() {
        let raw = "?QueryInterface@UObject@@UAGKABVFGuid@@PAPAX@Z";
        let forms = vect_db::name_forms(raw).expect("a mangled name");
        for form in [&forms.full, &forms.short, &forms.bare] {
            assert_eq!(canonical_expect(form.clone(), raw), raw, "{form}");
        }
        assert_eq!(canonical_expect(raw.to_owned(), raw), raw);
        assert_eq!(canonical_expect("other".to_owned(), raw), "other", "a real conflict stays");
        assert_eq!(canonical_expect("sub_1".to_owned(), "sub_2"), "sub_1");
    }
}
