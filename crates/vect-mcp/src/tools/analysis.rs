//! MCP-2 (дизайн §5.3; MEM-1b): ход анализа образа — `analysis_status` — и
//! области кода с решениями правдоподобия — `code_regions`.

use super::args::{AnalysisStatusOut, CodeRegionOut, CodeRegionsOut, ImageArgs};
use super::*;
use crate::workspace::TabState;

impl VectServer {
    /// `analysis_status` у GUI-хоста: вкладка, как её опубликовал GUI.
    fn gui_status(&self, image: &str, slot: &ImageSlot) -> Option<AnalysisStatusOut> {
        let tab = slot.gui_tab()?;
        let ctx = self.ws.gui_context()?;
        let t = ctx.tabs.iter().find(|t| t.tab == tab)?;
        let a = &t.analysis;
        let phase = match t.state {
            TabState::Opening => "opening",
            TabState::Discovering { .. } => "discovering",
            TabState::Ready if a.running && a.paused => "paused",
            TabState::Ready if a.running => "autoanalysis",
            TabState::Ready => "ready",
        };
        let functions = match t.state {
            TabState::Ready => t.functions,
            _ => None,
        };
        Some(AnalysisStatusOut {
            image: image.to_owned(),
            phase: phase.to_owned(),
            #[allow(clippy::cast_precision_loss)]
            progress: (a.total > 0).then(|| a.done as f64 / a.total as f64),
            functions,
            analyzed: a.done,
            total: a.total,
            index: a.index_restored.map(|r| if r { "restored" } else { "fresh" }.to_owned()),
            sig_warm: a.warm.map(|(d, n)| [d, n]),
            paused: a.paused,
        })
    }
}

#[tool_router(router = analysis_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "analysis_status",
        description = "Ход анализа образа: фаза (`opening`, `discovering`, `autoanalysis`, `paused`, `ready` у GUI-хоста; `on_demand` у отдельного сервера — там анализ по вопросу), доля автоанализа, найдено функций, индекс функций (`restored` из проекта / `fresh`), прогрев сигнатур `[сделано, всего]`, пауза. Пауза и продолжение — `analysis_control` (GUI-хост).",
        output_schema = schema_for_type::<AnalysisStatusOut>()
    )]
    async fn analysis_status(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let id = slot.id().to_owned();
        let out = match self.gui_status(&id, &slot) {
            Some(out) => out,
            None => {
                let path = slot.path.clone();
                let functions = slot
                    .with_db_bulk(ctx.ct, move |db, img| listed(db, img, &path).0.len())
                    .await
                    .map_err(read_failed)?;
                AnalysisStatusOut {
                    image: id,
                    phase: "on_demand".to_owned(),
                    progress: None,
                    functions: Some(functions),
                    analyzed: 0,
                    total: 0,
                    index: Some("fresh".to_owned()),
                    sig_warm: None,
                    paused: false,
                }
            }
        };
        let mut text = format!("{}: {}", slot.path, out.phase);
        if let Some(n) = out.functions {
            let _ = write!(text, ", {n} functions");
        }
        if out.total > 0 {
            let _ = write!(text, ", autoanalysis {}/{}", out.analyzed, out.total);
        }
        if let Some(i) = &out.index {
            let _ = write!(text, ", index {i}");
        }
        if let Some([d, n]) = out.sig_warm {
            let _ = write!(text, ", signatures warm {d}/{n}");
        }
        text.push('\n');
        both(text, &out)
    }

    #[tool(
        name = "code_regions",
        description = "Области кода образа (исполняемые секции/регионы) и решение правдоподобия MEM-1b: неправдоподобна ли (обфускация, протектор), решение пользователя (`auto`/`include`/`exclude`), исключена ли из межпроцедурного анализа, функций внутри, доказательство. `excluded_functions` — функций в исключённых областях (их сигнатуры без вызывающих).",
        output_schema = schema_for_type::<CodeRegionsOut>()
    )]
    async fn code_regions(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        // Решения пользователя из проекта — во вход базы (отдельный сервер).
        self.overlay_of(&slot).await?;
        let path = slot.path.clone();
        let out = slot
            .with_db_bulk(ctx.ct, move |db, img| {
                let (found, _) = listed(db, img, &path);
                let all = vect_db::region_plausibility(db, img);
                let regions: Vec<CodeRegionOut> = all
                    .iter()
                    .map(|r| {
                        let lo = found.partition_point(|&a| a < r.start);
                        let hi = found.partition_point(|&a| a < r.end);
                        CodeRegionOut {
                            start: r.start,
                            end: r.end,
                            section: r.name.clone(),
                            implausible: r.auto_excluded,
                            policy: r.policy.key().to_owned(),
                            excluded: r.excluded,
                            functions: hi - lo,
                            proof: r.proof(),
                        }
                    })
                    .collect();
                let excluded_functions =
                    regions.iter().filter(|r| r.excluded).map(|r| r.functions).sum();
                CodeRegionsOut { regions, excluded_functions }
            })
            .await
            .map_err(read_failed)?;
        let mut text = format!("{}: {} executable regions\n", slot.path, out.regions.len());
        for r in &out.regions {
            let state = if r.excluded { "EXCLUDED" } else { "analysed" };
            let _ = writeln!(
                text,
                "  {} {:#x}-{:#x} {state} (policy {}, {} functions)",
                r.section, r.start, r.end, r.policy, r.functions
            );
            let _ = writeln!(text, "    {}", r.proof);
        }
        if out.excluded_functions > 0 {
            let _ = writeln!(
                text,
                "{} function(s) in regions excluded from interprocedural analysis",
                out.excluded_functions
            );
        }
        both(text, &out)
    }
}
