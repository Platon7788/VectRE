//! Патчи и отчёты времени: `patch`, `patches` (только отдельный
//! `vectre-mcp`, спек MG §5.6), `perf`. Чистый перенос из `tools/mod.rs`
//! (MCP-2, сторож размера); маршрутизатор — `patches_tool_router`.

use super::*;

#[tool_router(router = patches_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "patch",
        description = "Записать байты по адресу в коде образа (`hex`: `\"90 90\"` или `\"9090\"`, в пределах одной страницы); меняется база сервера, не файл; читатели видят новую версию, курсоры прежней отвергаются",
        output_schema = schema_for_type::<PatchOut>()
    )]
    async fn patch(
        &self,
        Parameters(PatchArgs { image, addr, hex }): Parameters<PatchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let bytes = parse_hex(&hex).map_err(invalid)?;
        // Патч ждёт, пока живые снимки отпустят базу, — ждать должен
        // блокирующий поток, не исполнитель.
        let outcome = tokio::task::spawn_blocking(move || slot.patch(addr, &bytes))
            .await
            .map_err(join_failed)?
            .map_err(invalid)?;
        both(
            format!("patched {} bytes at {addr:#x}\n", outcome.applied),
            &PatchOut { addr, applied: outcome.applied },
        )
    }

    #[tool(
        name = "perf",
        description = "Последние отчёты о времени анализа (LOG-1): открытие, поиск функций, переписи — строка человеку и машинная `perf v=3 key=value`; ключи — `docs/perf-log.md`",
        output_schema = schema_for_type::<PerfOut>()
    )]
    async fn perf(
        &self,
        Parameters(PerfArgs { limit }): Parameters<PerfArgs>,
    ) -> Result<CallToolResult, McpError> {
        let limit = limit.unwrap_or(DEFAULT_PERF).min(vect_perf::RECENT_CAPACITY);
        let reports: Vec<PerfItem> = vect_perf::recent(limit).iter().map(perf_item).collect();
        let mut text = format!("{} reports\n", reports.len());
        for r in &reports {
            let _ = writeln!(text, "{}\n{}", r.human, r.machine);
        }
        both(text, &PerfOut { reports })
    }

    #[tool(
        name = "patches",
        description = "Журнал патчей образа в порядке применения: адрес, байты до и после, сколько `cfg` и `vir_ssa` исполнилось заново после каждого",
        output_schema = schema_for_type::<PatchesOut>()
    )]
    async fn patches(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let patches: Vec<PatchItem> = slot
            .patches()
            .into_iter()
            .map(|p| PatchItem {
                addr: p.addr,
                old_hex: hex(&p.old),
                new_hex: hex(&p.new),
                reexecuted_since: ReexecutedOut {
                    cfg: p.reexecuted_since.cfg,
                    vir_ssa: p.reexecuted_since.vir_ssa,
                },
            })
            .collect();
        let mut text = format!("{}: {} patches\n", slot.path, patches.len());
        for p in &patches {
            let _ = writeln!(
                text,
                "  {:#018x}  {} -> {}  reexecuted cfg {}, vir_ssa {}",
                p.addr, p.old_hex, p.new_hex, p.reexecuted_since.cfg, p.reexecuted_since.vir_ssa
            );
        }
        both(text, &PatchesOut { patches })
    }
}
