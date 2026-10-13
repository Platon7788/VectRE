//! Ручки App для сцен снимков UI-4 (`crate::shots::ui4`, фича
//! `test-harness`): «Конфликты», «Сессии», «Отладка» и обрезанное
//! копирование «Строк». Корпус снимков — три PE без агентов и без
//! минидампа, поэтому данные этих окон подкладываются здесь (синтетические,
//! в форме, которую дают хост MCP и `vect_image::DumpMeta`); окна рисуются
//! настоящим кодом.

use std::time::{Duration, SystemTime};

use vect_mcp::journal::{CallKind, CallRecord, Outcome};
use vect_mcp::sessions::{CloseReason, SessionRow, SessionsSnapshot};

use super::App;
use super::agent::requests::Touched;

impl App {
    /// Предел копирования окна строк вкладки — в строках.
    pub(crate) fn shots_strings_copy_rows(&mut self, image_id: u64, max_rows: usize) {
        let t = self.tables.entry(image_id).or_default();
        t.strings.copy_limits.max_rows = max_rows;
    }

    /// `n` конфликтов (имя, правленое человеком и агентом) у вкладки и
    /// открытая панель агентов.
    pub(crate) fn shots_conflicts(&mut self, image_id: u64, base: u64, n: u64) {
        for i in 0..n {
            let addr = base + 0x40 * i;
            let origins = if i % 3 == 0 {
                vec!["human".to_owned(), "agent:claude".to_owned(), "agent:revr".to_owned()]
            } else {
                vec!["human".to_owned(), "agent:claude".to_owned()]
            };
            self.agent.mcp2.touched.insert(
                (image_id, vect_project::ItemKind::Name, addr),
                Touched { addr, origins, last: format!("decode_packet_{i:02}") },
            );
        }
        self.agent.lane.panel_open = true;
    }

    /// Журнал MCP с вызовами двух агентов, учёт сессий (живые и закрытые с
    /// разными причинами) и консоль на канале «MCP» с раскрытыми
    /// «Сессиями и агентами».
    pub(crate) fn shots_mcp_sessions(&mut self) {
        let now = SystemTime::now();
        for (i, origin) in ["claude", "claude", "revr", "claude"].iter().enumerate() {
            self.agent.journal.push_for_shots(CallRecord {
                seq: i as u64,
                at: now - Duration::from_secs(40 - 10 * i as u64),
                kind: CallKind::Tool,
                name: ["functions", "rename", "decompile", "xrefs"][i].to_owned(),
                args: String::new(),
                image: Some("lua-x64-O2.exe".to_owned()),
                queued: Duration::ZERO,
                wall: Duration::from_millis(3 + i as u64),
                outcome: Outcome::Ok,
                result_bytes: 900,
                write: i == 1,
                perf: Vec::new(),
                error: String::new(),
                change: None,
                origin: (*origin).to_owned(),
            });
        }
        let row = |id: &str,
                   who: &str,
                   client: &str,
                   calls: u64,
                   ago: u64,
                   closed: Option<CloseReason>| SessionRow {
            id: id.to_owned(),
            key: None,
            claimed: Some(who.to_owned()),
            client: Some(client.to_owned()),
            started: now - Duration::from_secs(ago + 300),
            last: now - Duration::from_secs(ago),
            calls,
            in_flight: u32::from(closed.is_none() && calls > 10),
            closed: closed.map(|why| (now - Duration::from_secs(ago), why)),
        };
        let reasons = [CloseReason::Deleted, CloseReason::Idle, CloseReason::OneShotIdle];
        self.agent.shots_sessions = Some(SessionsSnapshot {
            live: vec![
                row("a3f9c2d1", "claude", "claude-code 2.1.4", 41, 2, None),
                row("77e01b4c", "revr", "revr 0.9", 7, 15, None),
            ],
            closed: (0..20)
                .map(|i| {
                    let id = format!("{:08x}", 0x1000_0000_u32 + i * 0x0101_0101);
                    let who = if i % 2 == 0 { "claude" } else { "probe" };
                    row(
                        &id,
                        who,
                        "mcp-cli 1.0",
                        u64::from(i % 5),
                        120 + 60 * u64::from(i),
                        Some(reasons[i as usize % 3]),
                    )
                })
                .collect(),
            refused: 1,
        });
        self.console_open = true;
        self.console_state.mcp_channel = true;
    }

    /// MP-3: журнал MCP с вызовами двух агентов и открытая панель агентов
    /// (без консоли) — сцена `mp-undo-menu`.
    pub(crate) fn shots_agents_panel(&mut self) {
        self.shots_mcp_sessions();
        self.console_open = false;
        self.console_state.mcp_channel = false;
        self.agent.lane.panel_open = true;
    }

    /// Синтетический минидамп-контекст у вкладки и открытое окно «Отладка»
    /// на разделе `section` (0 — исключение, 1 — нити, 2 — дескрипторы).
    pub(crate) fn shots_debug_meta(&mut self, image_id: u64, base: u64, section: usize) {
        use rdex::facts::{ExceptionRecord, Frame, FrameKind, HandleEntry, ModuleHit};
        let frame = |rip: u64| Frame {
            rip,
            rsp: 0,
            module: Some(ModuleHit { name: "lua-x64-O2.exe".into(), base, offset: rip - base }),
            function: Some((rip & !0xFF, rip | 0xFF)),
            how: FrameKind::Unwound,
            stop: None,
        };
        let tids = [0x1A2C_u32, 0x1B04, 0x20F8, 0x2210, 0x2390];
        let types = ["Event", "File", "Key", "Section", "Thread", "Mutant"];
        let meta = vect_image::DumpMeta {
            exception: Some(ExceptionRecord {
                thread_id: tids[0],
                code: 0xC000_0005,
                flags: 0,
                address: base + 0x1F3A,
                parameters: vec![1, 0x18],
            }),
            thread_ids: tids.to_vec(),
            thread_names: vec![(tids[0], "main".into()), (tids[2], "net-worker".into())],
            call_stacks: tids
                .iter()
                .enumerate()
                .map(|(t, &tid)| {
                    let frames = (0..6 + t as u64)
                        .map(|f| frame(base + 0x1F3A + 0x210 * f + 0x40 * t as u64));
                    (tid, frames.collect())
                })
                .collect(),
            handles: (0..1500u64)
                .map(|h| HandleEntry {
                    handle: 0x40 + 4 * h,
                    type_name: types[h as usize % types.len()].to_owned(),
                    object_name: if h % 3 == 0 {
                        format!("\\Sessions\\1\\BaseNamedObjects\\lua_evt_{h}")
                    } else {
                        String::new()
                    },
                    attributes: 0,
                    granted_access: [0x1F_0003, 0x12_019F, 0x2_0019][h as usize % 3],
                })
                .collect(),
            ..vect_image::DumpMeta::default()
        };
        self.dump_meta.insert(image_id, meta);
        self.tables.entry(image_id).or_default().debug.select_for_shots(section);
        self.debug_open = true;
    }
}
