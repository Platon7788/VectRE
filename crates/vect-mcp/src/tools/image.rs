//! Инструменты образа целиком (без функции): секции, вход, экспорты,
//! импорты, байты, поиск байт, строки. Чистый перенос из `tools/mod.rs`
//! (MCP-2, сторож размера); маршрутизатор — `image_tool_router`.

use super::*;

#[tool_router(router = image_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "sections",
        description = "Секции образа: имя, адреса, исполняемость",
        output_schema = schema_for_type::<SectionsOut>()
    )]
    async fn sections(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let (text, out) = slot
            .with_db(ctx.ct, move |db, img| {
                let sections = sections_of(img.parsed(db));
                (sections_text(&path, &sections), SectionsOut { sections })
            })
            .await
            .map_err(read_failed)?;
        both(text, &out)
    }

    #[tool(
        name = "entry",
        description = "Точка входа образа (`null`, если её нет)",
        output_schema = schema_for_type::<EntryOut>()
    )]
    async fn entry(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let addr = slot
            .with_db(ctx.ct, move |db, img| img.parsed(db).entry_point())
            .await
            .map_err(read_failed)?;
        let text = match addr {
            Some(a) => format!("entry {a:#x}\n"),
            None => "no entry point\n".to_owned(),
        };
        both(text, &EntryOut { addr })
    }

    #[tool(
        name = "exports",
        description = "Экспорты образа: имя, адрес и ординал; у слота с несколькими именами — главное (первое по таблице имён) и `aliases`",
        output_schema = schema_for_type::<ExportsOut>()
    )]
    async fn exports(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let (text, out) = slot
            .with_db(ctx.ct, move |db, img| {
                let exports: Vec<ExportOut> =
                    img.parsed(db).exports_slice().iter().map(ExportOut::of).collect();
                let mut text = format!("{path}: {} exports\n", exports.len());
                for e in &exports {
                    let _ = write!(text, "  {:#018x}  {}", e.addr, e.name);
                    if !e.aliases.is_empty() {
                        let _ = write!(text, " (aliases: {})", e.aliases.join(", "));
                    }
                    text.push('\n');
                }
                (text, ExportsOut { exports })
            })
            .await
            .map_err(read_failed)?;
        both(text, &out)
    }

    #[tool(
        name = "imports",
        description = "Импорты образа: DLL, имя или ординал, адрес ячейки IAT; у дампа — ещё модуль-импортёр. `iat: true` — ещё таблица слотов IAT: имя каждого слота по двум путям (адрес загрузчика в снимке — основной, таблица импорта — свидетель) с источником и обращениями кода (тянет функции образа)",
        output_schema = schema_for_type::<ImportsOut>()
    )]
    async fn imports(
        &self,
        Parameters(ImportsArgs { image, iat }): Parameters<ImportsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let (text, out) = slot
            .with_db(ctx.ct, move |db, img| {
                let imports: Vec<ImportOut> =
                    vect_db::imports(db, img).iter().map(ImportOut::of).collect();
                let mut text = format!("{path}: {} imports\n", imports.len());
                for i in &imports {
                    let what = match (&i.name, i.ordinal) {
                        (Some(n), _) => n.clone(),
                        (None, Some(o)) => format!("#{o}"),
                        (None, None) => "?".to_owned(),
                    };
                    // У дампа — чей это слот: `{importer}: {dll}!{what}`.
                    let who = i.importer.as_deref().map(|m| format!("{m}: ")).unwrap_or_default();
                    let _ = writeln!(text, "  {:#018x}  {who}{}!{what}", i.iat_addr, i.dll);
                }
                let iat = iat.then(|| {
                    let rows: Vec<IatSlotOut> =
                        vect_db::iat_table(db, img).rows.iter().map(IatSlotOut::of).collect();
                    let _ = writeln!(text, "{} IAT slots:", rows.len());
                    for r in &rows {
                        let what = match (&r.name, &r.source, &r.unnamed) {
                            (Some(n), Some(s), _) => format!("{n} [{s}]"),
                            (_, _, Some(why)) => format!("unnamed: {why}"),
                            _ => "?".to_owned(),
                        };
                        let _ = writeln!(
                            text,
                            "  {:#018x}  {what}  (call {} jmp {} load {} load+call {} other {})",
                            r.slot, r.calls, r.jumps, r.loads, r.loads_then_call, r.other
                        );
                    }
                    rows
                });
                (text, ImportsOut { imports, iat })
            })
            .await
            .map_err(read_failed)?;
        both(text, &out)
    }

    #[tool(
        name = "bytes",
        description = "Байты образа по адресу (не больше 4096): из страниц с патчами, где адрес в коде, иначе из образа; байт, которого нет (дырка между диапазонами дампа, конец образа), — `??` и в `missing`",
        output_schema = schema_for_type::<BytesOut>()
    )]
    async fn bytes(
        &self,
        Parameters(BytesArgs { image, addr, len }): Parameters<BytesArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        if len == 0 || len > MAX_BYTES {
            return Err(invalid(format!("len must be 1..={MAX_BYTES}, got {len}")));
        }
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<BytesOut> {
                let bytes = bytes_at(db, img, addr, len);
                // Отказ — только если в диапазоне нет ни байта.
                if bytes.iter().all(Option::is_none) {
                    return Err(format!("{addr:#x} is not in {path}"));
                }
                let mut text = String::new();
                for (i, line) in bytes.chunks(16).enumerate() {
                    let row: Vec<String> = line.iter().map(|&b| hex_or_hole(b)).collect();
                    let at = addr.wrapping_add((i * 16) as u64);
                    let _ = writeln!(text, "{at:#018x}  {}", row.join(" "));
                }
                let missing = missing_spans(addr, &bytes);
                let hex: String = bytes.iter().map(|&b| hex_or_hole(b)).collect();
                Ok((text, BytesOut { addr, len, hex, missing }))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "find_bytes",
        description = "Поиск шаблона байт (`\"48 8b ?? 05\"`, до 16 байт) по исполняемым секциям; находки по возрастанию, страницами",
        output_schema = schema_for_type::<FindBytesOut>()
    )]
    async fn find_bytes(
        &self,
        Parameters(FindBytesArgs { image, pattern, cursor, limit }): Parameters<FindBytesArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let parsed: Pattern = pattern.parse().map_err(invalid)?;
        let limit = page_limit(limit)?;
        let path = slot.path.clone();
        let versioned = slot.clone();
        let scope = scope_of("find_bytes", slot.id(), &pattern_text(&parsed));
        let (hits, (total, truncated), next_cursor) = slot
            .with_db(ctx.ct, move |db, img| {
                let version = versioned.version();
                let resumed = cursor::Cursor::resume(cursor.as_deref(), &scope, version)?;
                // RV-H 22: первая страница считает находки (до предела,
                // с флагом «обрезано»), следующие продолжают скан с адреса
                // из курсора и несут итог в нём — образ не сканируется
                // заново на каждую страницу.
                let (from, cap) = match &resumed {
                    Some(c) => (c.pos, None),
                    None => (0, Some(vect_db::MAX_FIND_HITS)),
                };
                // Отмена запроса — проба на каждой странице кода.
                let cancel = vect_db::job_cancel();
                let scan = vect_db::find_bytes_scan(
                    db,
                    img,
                    &parsed,
                    from,
                    limit.saturating_add(1),
                    cap,
                    &|| cancel.is_cancelled(),
                );
                if scan.stopped {
                    vect_db::unwind_cancelled();
                }
                let total = match resumed.and_then(|c| c.total) {
                    Some(total) => total,
                    None => (scan.counted, scan.truncated),
                };
                let mut hits = scan.hits;
                let next = (hits.len() > limit).then(|| {
                    let scope = scope.clone();
                    cursor::Cursor { scope, pos: hits[limit], version, total: Some(total) }.encode()
                });
                hits.truncate(limit);
                Ok::<_, cursor::CursorError>((hits, total, next))
            })
            .await
            .map_err(read_failed)?
            .map_err(invalid)?;
        let shown = if truncated { format!("{total}+") } else { total.to_string() };
        let mut text = format!("{path}: {shown} hits for {pattern}\n");
        addr_lines(&mut text, &hits);
        both(text, &FindBytesOut { hits, total, truncated, next_cursor })
    }
}
