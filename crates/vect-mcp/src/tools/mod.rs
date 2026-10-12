//! Инструменты — зеркало запросов `vect-db`. Каждый отвечает двумя блоками:
//! структурой (`structured_content`, схема из `schemars`) и текстом; у
//! инструментов с подкомандой `vectre` текст — её stdout дословно, из
//! `vect-print`.
//!
//! Анализа здесь нет: инструмент достаёт слот, берёт снимок через
//! [`ImageSlot::with_db`], зовёт запрос и принтер. Ошибки — двух родов, как
//! у `vectre` два потока. Аргумент, которого не может быть (чужой образ,
//! кривой шаблон, курсор от другой версии, `len` больше 4096), — ошибка
//! протокола `invalid_params`. Аргумент правильный, но образ на него не
//! отвечает (адрес вне кода, функция поднята не целиком, SSA не построена)
//! — ответ с `is_error`, чей текст слово в слово то, что `vectre` печатает
//! в stderr после `Error: `. Ошибка сервера (поток упал, запрос отменён) —
//! `internal_error`.
//!
//! Переписи (`census`, `ssa_census`) идут по функциям и между функциями
//! смотрят на токен запроса — тем же ходом (`census::census_walk`,
//! порциями) их считают задачи из [`crate::tasks`]. Записи — `patch` (база
//! сервера: [`ImageSlot::patch`] в `spawn_blocking`, ошибка ядра —
//! `invalid_params`) и записи проекта (`writes.rs`: у отдельного сервера
//! транзакция `.vectre`, у GUI-хоста команда его `App`).

mod analysis;
pub mod args;
mod bytes;
pub(crate) mod census;
pub mod changes;
mod classes;
pub mod cursor;
pub mod data_map;
mod decomp;
pub mod diagnostics;
mod dump;
pub mod gui;
pub mod gui_requests;
pub mod heaps;
mod image;
mod images;
mod knowledge;
mod patches;
mod samples;
mod search;
pub mod server_info;
mod strings;
mod writes;
use writes::containing_function;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use vect_db::queries::{Function, cfg, disassembler, function_bounds, vir_low};
use vect_db::{
    Database, Db as _, ImageInput, PageSource, Pattern, SearchError, SearchMode, SearchOptions,
    SearchQuery,
};
use vect_db::{
    abi_of, decompile as decompile_of, decompile_with_names, frame as frame_of, high as high_of,
    signature as signature_of, structure as structure_of, types as types_of,
};
use vect_lift::x86::X86Lifter;

use crate::VectServer;
use crate::tasks::Progress;
use crate::workspace::{ImageId, ImageSlot, OpenFailure, ProjectFailure, ReadError};
use args::{
    AddrArgs, BoundsOut, BytesArgs, BytesOut, CallOut, CallsOut, CensusArgs, CensusOut, CfgBlock,
    CfgOut, Closed, DecompileOut, DeobfOut, DiagnosticOut, DisasmBlock, DisasmOut, EntryOut,
    ExitOut, ExportOut, ExportsOut, FindBytesArgs, FindBytesOut, FrameOut, FunctionItem,
    FunctionOut, FunctionsArgs, FunctionsOut, HighBlockOut, HighOut, HighVarOut, ImageArgs,
    ImageInfo, ImagesOut, ImportOut, ImportsOut, InsnOut, MakeFunctionOut, OpenArgs, Opened,
    ParamOut, PatchArgs, PatchItem, PatchOut, PatchesOut, PerfArgs, PerfItem, PerfOut,
    ProjectCloseOut, ProjectOut, ProjectPathArgs, ReexecutedOut, RenameArgs, RenameOut, RetOut,
    SearchArgs, SearchHitOut, SearchOut, SectionOut, SectionsOut, SetCommentArgs, SetCommentOut,
    SignatureOut, SlotOut, SsaArgs, SsaBlockOut, SsaCensusArgs, SsaCensusOut, SsaOut, StructureOut,
    TypesOut, VirOut, XrefOut, XrefsOut, sections_of,
};
use bytes::{bytes_at, hex_or_hole, missing_spans};
use cursor::scope_of;

/// Сколько элементов отдаёт страница `functions`/`strings`/`find_bytes`
/// без `limit`.
pub const DEFAULT_LIMIT: usize = 500;
/// Больше элементов за страницу не отдаётся (RV-H 33): `limit` больше —
/// `invalid_params`. Прежде `limit` был без потолка, и одна страница
/// строк дампа (миллионы) собиралась в ответ целиком.
pub const MAX_LIMIT: usize = 10_000;
/// Больше байт за раз `bytes` не читает.
pub const MAX_BYTES: usize = 4096;
/// Длиннее имени `rename` не пишет (байт UTF-8, RV-H 34).
pub const MAX_NAME: usize = 512;
/// Длиннее комментария `set_comment` не пишет (байт UTF-8, RV-H 34).
pub const MAX_COMMENT: usize = 16 * 1024;

/// `min_len` у `strings` без аргумента.
pub const DEFAULT_MIN_LEN: usize = 5;
/// `top` у `census` без аргумента — как у `vectre census`.
pub const DEFAULT_TOP: usize = 40;
/// `states` у `ssa_census` без аргумента — как у `vectre ssa-census`.
pub const DEFAULT_STATES: usize = 4;
/// Сколько отчётов отдаёт `perf` без `limit`.
pub const DEFAULT_PERF: usize = 20;

/// Ответ инструмента из текста и структуры: `structured_content` — `value`,
/// `content` — один текстовый блок `text` (а не JSON-строка, которую кладёт
/// `CallToolResult::structured`).
///
/// Клиенты и мосты MCP, увидев `structuredContent`, часто читают только
/// его: всё полезное должно быть в структуре. У инструментов, чей ответ —
/// текст (`vir`, `ssa`, `structure`, `decompile`, `deobf`), структура несёт
/// его целиком в поле `text` (равном `content`); у остальных текст —
/// печать тех же полей. Таблица «инструмент → поле» и её проверка —
/// `contract_test` (новый инструмент без строки в ней — провал).
pub fn both<T: Serialize>(text: impl Into<String>, value: &T) -> Result<CallToolResult, McpError> {
    let value = serde_json::to_value(value)
        .map_err(|e| McpError::internal_error(format!("serialising the result: {e}"), None))?;
    let mut result = CallToolResult::structured(value);
    result.content = vec![ContentBlock::text(text)];
    Ok(result)
}

/// Ключ `_meta` ответа с отчётами о времени анализа (LOG-1).
pub const PERF_META: &str = "vectre/perf";

/// Отчёт LOG-1 для клиента: фаза, образ, исход и обе печати (человеку — EN).
pub(crate) fn perf_item(r: &vect_perf::PerfReport) -> PerfItem {
    PerfItem {
        phase: r.phase.key().to_owned(),
        image: r.image.clone(),
        outcome: r.outcome.key().to_owned(),
        human: r.human_line(vect_perf::Lang::En),
        machine: r.machine_line(),
    }
}

/// Положить отчёты LOG-1 в `_meta["vectre/perf"]` ответа: текст и
/// структура остаются зеркалом `vectre`.
pub(crate) fn with_perf(
    mut result: CallToolResult,
    reports: &[vect_perf::PerfReport],
) -> CallToolResult {
    if reports.is_empty() {
        return result;
    }
    let items: Vec<PerfItem> = reports.iter().map(perf_item).collect();
    let value = serde_json::to_value(items).unwrap_or_default();
    result.meta.get_or_insert_with(Default::default).0.insert(PERF_META.to_owned(), value);
    result
}

/// Найденные функции образа и, если поиск исполнился в этом вызове (не из
/// мемо), опубликованный отчёт о нём (LOG-1): CPU — блокирующего потока.
pub(crate) fn listed<'db>(
    db: &'db Database,
    img: ImageInput,
    path: &str,
) -> (&'db Vec<u64>, Option<vect_perf::PerfReport>) {
    let (found, run) = vect_db::queries::functions_measured(db, img);
    let report = run.map(|m| {
        let r = vect_perf::PerfReport::measured(
            vect_perf::Phase::Discovery,
            vect_perf::image_name(Path::new(path)),
            None,
            vect_perf::Outcome::Completed,
            &m,
            vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
                functions: found.len(),
                cached: false,
                sources: Some(vect_db::discovery_sources(db, img)),
            }),
        );
        vect_perf::publish(r.clone());
        r
    });
    (found, report)
}

/// Ответ-отказ инструмента: `is_error`, текст — тот, что `vectre` печатает
/// в stderr после `Error: `.
pub fn refused(text: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(text)])
}

/// Ошибка ядра или аргумента — `invalid_params` с её текстом.
pub fn invalid(e: impl std::fmt::Display) -> McpError {
    McpError::invalid_params(e.to_string(), None)
}

/// Ошибка чтения снимка — не вина клиента; кроме вкладки, закрытой в GUI
/// посреди запроса: это чужой идентификатор, `invalid_params`.
pub fn read_failed(e: ReadError) -> McpError {
    match e {
        ReadError::Closed(_) => invalid(e),
        _ => McpError::internal_error(e.to_string(), None),
    }
}

/// Ошибка `open`: аргумент — `invalid_params`, сбой сервера — `internal_error`.
fn open_failed(e: OpenFailure) -> McpError {
    match e {
        OpenFailure::Internal(text) => McpError::internal_error(text, None),
        e => invalid(e),
    }
}

/// Ошибка проекта как ответ: отказ GUI (записи агента на паузе) — ответ с
/// `is_error`; сбой сервера — `internal_error`; остальное — `invalid_params`
/// с текстом, как всегда.
fn project_failed(e: ProjectFailure) -> Result<CallToolResult, McpError> {
    match e {
        ProjectFailure::Refused(text) => Ok(refused(text)),
        ProjectFailure::Internal(text) => Err(McpError::internal_error(text, None)),
        e => Err(invalid(e)),
    }
}

/// Свёрнутые имена (overlay ?? export ?? pdb ?? `sub_*`) — общая с CLI
/// свёртка из `vect-db`: экспорты и PDB разбираются один раз на базу
/// (запросы `export_names` / `pdb_names`), а не на каждый вызов.
fn fold_names(
    db: &Database,
    img: ImageInput,
    found: &[u64],
    overlay: &BTreeMap<u64, String>,
) -> BTreeMap<u64, String> {
    vect_db::fold_names(db, img, found, overlay)
}

/// Байты как hex без пробелов, строчными.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Байты из hex — `"90 90"` или `"9090"`, пробелы не в счёт; хотя бы один
/// байт и не больше [`MAX_BYTES`] (RV-H 34: прежде строка любой длины
/// разбиралась целиком, прежде чем ядро отвергало патч). Текст ошибки —
/// для `invalid_params`.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    // Счёт до сборки: мегабайты hex не копируются, чтобы потом отказать.
    let count = s.chars().filter(|c| !c.is_whitespace()).count();
    if count > 2 * MAX_BYTES {
        return Err(format!("hex of {} bytes is longer than {MAX_BYTES} bytes", count.div_ceil(2)));
    }
    let digits: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() {
        return Err("empty hex".to_owned());
    }
    if !digits.len().is_multiple_of(2) {
        return Err(format!("hex has an odd number of digits ({})", digits.len()));
    }
    digits
        .chunks(2)
        .map(|pair| {
            let digit = |c: char| c.to_digit(16).ok_or_else(|| format!("bad hex digit {c:?}"));
            Ok((digit(pair[0])? * 16 + digit(pair[1])?) as u8)
        })
        .collect()
}

/// Текст для записи в проект (`name` / `text`, RV-H 34): не длиннее `max`
/// байт и без управляющих символов, кроме перевода строки и табуляции у
/// многострочного (`lines`). Прежде писалось что угодно: мегабайтное имя,
/// NUL и перевод строки в имени ломали печать `functions` и листинга.
fn check_text(what: &str, s: &str, max: usize, lines: bool) -> Result<(), McpError> {
    if s.len() > max {
        return Err(invalid(format!("{what} is {} bytes, at most {max}", s.len())));
    }
    let bad = |c: char| c.is_control() && !(lines && matches!(c, '\n' | '\r' | '\t'));
    if let Some(c) = s.chars().find(|&c| bad(c)) {
        return Err(invalid(format!("{what} contains the control character {c:?}")));
    }
    Ok(())
}

/// Ошибка `spawn_blocking` (паника внутри) — не вина клиента.
fn join_failed(e: tokio::task::JoinError) -> McpError {
    McpError::internal_error(e.to_string(), None)
}

/// Что вернуло замыкание снимка: текст и структура — или отказ образа.
type Answer<T> = Result<(String, T), String>;

/// Ответ из результата замыкания.
fn finish<T: Serialize>(answer: Answer<T>) -> Result<CallToolResult, McpError> {
    match answer {
        Ok((text, value)) => both(text, &value),
        Err(text) => Ok(refused(text)),
    }
}

/// Уверенность словом — тем же, что печатает `vect-print`: клиент читает
/// `"hypothesis"`, а не номер варианта.
fn confidence_word(c: vect_decomp::signature::Confidence) -> String {
    format!("{c:?}").to_lowercase()
}

/// Диагностики стадии как JSON. Вид — строкой по той же причине.
fn diagnostics_out(ds: &[vect_decomp::Diagnostic]) -> Vec<DiagnosticOut> {
    ds.iter()
        .map(|d| DiagnosticOut {
            kind: format!("{:?}", d.kind),
            addr: d.addr,
            message: d.message.clone(),
        })
        .collect()
}

/// Известное смещение SP или `None`: в JSON «неизвестно» и «потеряно»
/// сливаются в `null`, а различает их текст — там у них разные слова.
fn known_of(r: vect_decomp::Rel) -> Option<i64> {
    match r {
        vect_decomp::Rel::Known(k) => Some(k),
        _ => None,
    }
}

/// `limit` страницы: без аргумента — [`DEFAULT_LIMIT`]; ноль — ошибка
/// аргумента: пустая страница с курсором на то же место — петля для
/// клиента, идущего по `next_cursor` ([`cursor::CursorError::ZeroLimit`]);
/// больше [`MAX_LIMIT`] — тоже ([`cursor::CursorError::LimitTooLarge`]).
fn page_limit(limit: Option<usize>) -> Result<usize, McpError> {
    match limit {
        None => Ok(DEFAULT_LIMIT),
        Some(0) => Err(invalid(cursor::CursorError::ZeroLimit)),
        Some(n) if n > MAX_LIMIT => Err(invalid(cursor::CursorError::LimitTooLarge { got: n })),
        Some(n) => Ok(n),
    }
}

/// Шаблон в каноническом виде (`48 8b ?? 05`): `"48 8B  ??\t05"` — тот же
/// запрос, и курсор у них общий.
fn pattern_text(p: &Pattern) -> String {
    p.as_slice()
        .iter()
        .map(|b| b.map_or_else(|| "??".to_owned(), |b| format!("{b:02x}")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `states` у `ssa_census`: без аргумента — [`DEFAULT_STATES`]; ноль —
/// ошибка аргумента, как `limit == 0`: перепись «на нуле состояний» не
/// сравнивает ничего и отвечала бы минутами счёта ни о чём.
pub(crate) fn states_arg(states: Option<usize>) -> Result<usize, McpError> {
    match states {
        None => Ok(DEFAULT_STATES),
        Some(0) => Err(invalid("states must be at least 1, got 0")),
        // Больше, чем даёт генератор, — столько, сколько он даёт: иначе
        // каждое новое число — новый ключ мемо с тем же ответом.
        Some(n) => Ok(vect_db::clamp_states(n)),
    }
}

/// Текст `vectre` для адреса вне кода.
fn not_code(addr: u64, path: &str) -> String {
    format!("{addr:#x} is not executable code in {path}")
}

/// Есть ли байт `addr` в образе: на странице кода (с патчами) или в образе.
fn mapped(db: &Database, img: ImageInput, addr: u64) -> bool {
    db.pages().page_at(addr).is_some() || img.parsed(db).bytes_from(addr, 1).is_some()
}

/// Строка списка адресов: `"  {addr:#018x}\n"` на адрес.
fn addr_lines(out: &mut String, addrs: &[u64]) {
    for a in addrs {
        let _ = writeln!(out, "  {a:#018x}");
    }
}

/// Предшественники по преемникам: начало блока → начала тех, кто ведёт в
/// него, по возрастанию.
fn preds_of(blocks: &[(u64, Vec<u64>)]) -> BTreeMap<u64, Vec<u64>> {
    let mut preds: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (start, succs) in blocks {
        for s in succs {
            preds.entry(*s).or_default().push(*start);
        }
    }
    for p in preds.values_mut() {
        p.sort_unstable();
        p.dedup();
    }
    preds
}

impl VectServer {
    /// Слот по идентификатору из аргументов; нет такого — `invalid_params`.
    pub fn slot(&self, image: &str) -> Result<Arc<ImageSlot>, McpError> {
        self.ws.resolve(&ImageId(image.to_owned())).map_err(invalid)
    }

    /// Overlay имён образа из открытого проекта (и его seed'ы во входе базы
    /// отдельного сервера — в блокирующем потоке: redb и `stat` файла не идут
    /// на исполнитель; у GUI-хоста — overlay вкладки, как на экране). `None` —
    /// проекта нет.
    async fn overlay_of(
        &self,
        slot: &Arc<ImageSlot>,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, McpError> {
        self.ws
            .overlay(slot)
            .await
            .map_err(|e| McpError::internal_error(format!("reading the open project: {e}"), None))
    }

    /// Что останавливает обход обычного инструмента: токен запроса `ct` или
    /// остановка сервера.
    fn stop_with(&self, ct: &CancellationToken) -> Stop {
        Stop::any_of([ct.clone(), self.shutdown.clone()])
    }

    /// `function(image, addr)` — общий путь инструмента и ресурса
    /// `vectre://{image}/function/{addr}`.
    pub async fn read_function(
        &self,
        image: &str,
        addr: u64,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        // RV-H 33: имя — та же свёртка, что у `functions`/`xrefs`/`search`
        // (overlay проекта ?? экспорт ?? PDB ?? rdex ?? `sub_*`), а не
        // только экспорт: переименованная функция отвечает своим именем.
        let overlay = self.overlay_of(&slot).await?.unwrap_or_default();
        let answer = slot
            .with_db(ct, move |db, img| -> Answer<FunctionOut> {
                let f = Function::new(db, addr);
                let graph = cfg(db, img, f);
                if graph.is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bounds = function_bounds(db, img)
                    .iter()
                    .find(|(s, _)| *s == addr)
                    .map(|&(start, end)| BoundsOut { start, end });
                let name = vect_db::FoldedNames::new(db, img, &[addr], &overlay).name(addr);
                let calls = vect_db::call_graph(db, img);
                let callers = calls.callers.get(&addr).cloned().unwrap_or_default();
                let callees = calls.callees.get(&addr).cloned().unwrap_or_default();
                let mut out = FunctionOut::new(addr, name, bounds, graph.len(), callers, callees);
                // FIX-RN: CFG строится от любого адреса кода — найдена ли
                // функция здесь, говорит отдельное поле (имя ставится только
                // найденной).
                let found = listed(db, img, &path).0;
                out.found = found.binary_search(&addr).is_ok();
                if !out.found {
                    out.inside = containing_function(db, img, found, addr);
                }

                let mut text = format!("{addr:#x}: {} blocks", out.blocks);
                if let Some(n) = &out.name {
                    let _ = write!(text, ", {n}");
                }
                if !out.found {
                    match out.inside {
                        Some(f) => {
                            let _ = write!(text, ", not a found function (inside {f:#x})");
                        }
                        None => text.push_str(", not a found function"),
                    }
                }
                match &out.bounds {
                    Some(b) => {
                        let _ = write!(text, ", bounds {:#x}..{:#x}", b.start, b.end);
                    }
                    None => text.push_str(", no bounds in .pdata"),
                }
                text.push('\n');
                let _ = writeln!(text, "  callers: {}", join_hex(&out.callers));
                let _ = writeln!(text, "  callees: {}", join_hex(&out.callees));
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    /// `disasm(image, addr)` — общий путь инструмента и ресурса
    /// `vectre://{image}/disasm/{addr}`.
    pub async fn read_disasm(
        &self,
        image: &str,
        addr: u64,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ct, move |db, img| -> Answer<DisasmOut> {
                let listing = vect_db::listing(db, img, Function::new(db, addr));
                if listing.blocks.is_empty() {
                    return Err(not_code(addr, &path));
                }
                let framed = args::frame_texts(db, img, addr);
                let mut text = format!("{addr:#x}: {} blocks\n", listing.blocks.len());
                let blocks = listing
                    .blocks
                    .iter()
                    .map(|b| {
                        let marker = if b.start == addr { "*" } else { " " };
                        let _ = writeln!(
                            text,
                            "{marker} {:#x}..{:#x} -> [{}]",
                            b.start,
                            b.end,
                            join_hex(&b.succs)
                        );
                        let insns =
                            b.insns.iter().map(|i| InsnOut::of(i, &framed, &mut text)).collect();
                        DisasmBlock { start: b.start, end: b.end, insns, succs: b.succs.clone() }
                    })
                    .collect();
                Ok((text, DisasmOut { addr, blocks }))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    /// `ssa(image, addr, raw)` — общий путь инструмента и ресурса
    /// `vectre://{image}/ssa/{addr}`. Три исхода — как у `vectre ssa`:
    /// отказы лифтера печатаются и за ними идёт текст `bail`; ошибка
    /// построителя — цепочка `anyhow` (`{:?}`); успех — заголовок и тело.
    pub async fn read_ssa(
        &self,
        image: &str,
        addr: u64,
        raw: bool,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ct, move |db, img| -> Answer<SsaOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let lifted = vir_low(db, img, f);
                if !lifted.is_complete() {
                    return Err(format!(
                        "{}{addr:#x}: функция поднята не целиком, отказов {}",
                        vect_print::ssa_refusals(&lifted.refused),
                        lifted.refused.len()
                    ));
                }
                let built = if raw {
                    vect_db::queries::vir_ssa_raw(db, img, f)
                } else {
                    vect_db::queries::vir_ssa(db, img, f)
                };
                let ssa = match built {
                    Ok(ssa) => ssa,
                    Err(e) => {
                        let chain = anyhow::Error::msg(e.to_string())
                            .context(format!("{addr:#x}: SSA не построена"));
                        return Err(format!("{chain:?}"));
                    }
                };
                let bits = img.parsed(db).bits();
                let text =
                    vect_print::ssa_header(&path, bits, addr, lifted.end, ssa.blocks.len(), raw)
                        + &vect_print::ssa_body(lifted, ssa);
                let blocks = ssa
                    .blocks
                    .iter()
                    .map(|b| SsaBlockOut {
                        start: b.start,
                        end: b.end,
                        phis: b.phis.len(),
                        ops: b.ops.len(),
                        succs: b.succs.iter().map(|s| ssa.block(*s).start).collect(),
                        preds: b.preds.iter().map(|p| ssa.block(*p).start).collect(),
                    })
                    .collect();
                let out =
                    SsaOut { addr, end: ssa.end, raw, values: ssa.values.len(), blocks, text };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    /// `callers`/`callees`: список соседей по графу прямых вызовов.
    async fn calls(
        &self,
        image: &str,
        addr: u64,
        callers: bool,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ct, move |db, img| -> Answer<CallsOut> {
                if !listed(db, img, &path).0.contains(&addr) {
                    return Err(format!("{addr:#x} is not a function in {path}"));
                }
                let graph = vect_db::call_graph(db, img);
                let side = if callers { &graph.callers } else { &graph.callees };
                let items = side.get(&addr).cloned().unwrap_or_default();
                let what = if callers { "callers" } else { "callees" };
                let mut text = format!("{addr:#x}: {} {what}\n", items.len());
                addr_lines(&mut text, &items);
                Ok((text, CallsOut { addr, items }))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    /// `xrefs`: callers (`from`) и callees (`to`) одной функцией.
    async fn read_xrefs(
        &self,
        image: &str,
        addr: u64,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        // RV-H 33: имена с overlay проекта — как у `functions`, `search`,
        // `decompile` и `vectre xrefs --project`.
        let overlay = self.overlay_of(&slot).await?.unwrap_or_default();
        let answer = slot
            .with_db(ct, move |db, img| -> Answer<XrefsOut> {
                let (found, _) = listed(db, img, &path);
                if !found.contains(&addr) {
                    return Err(format!("{addr:#x} is not a function in {path}"));
                }
                let graph = vect_db::call_graph(db, img);
                let from_addrs = graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
                let to_addrs = graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
                // MEM-2: имена только тех, кто в ответе (INV-2 п. 6).
                let folded = vect_db::FoldedNames::new(db, img, found, &overlay);
                let mut names = folded.of(from_addrs);
                names.extend(folded.of(to_addrs));
                let from = xref_out(from_addrs, &names);
                let to = xref_out(to_addrs, &names);
                let printed = vect_print::xrefs(
                    addr,
                    &xref_print(from_addrs, &names),
                    &xref_print(to_addrs, &names),
                );
                Ok((printed, XrefsOut { addr, from, to, data_from: None, data_to: None }))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }
}

fn xref_print(addrs: &[u64], names: &BTreeMap<u64, String>) -> Vec<vect_print::Xref> {
    addrs
        .iter()
        .map(|&addr| vect_print::Xref {
            addr,
            name: names
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None)),
        })
        .collect()
}

fn xref_out(addrs: &[u64], names: &BTreeMap<u64, String>) -> Vec<XrefOut> {
    addrs.iter().map(|&addr| XrefOut::of(addr, names)).collect()
}

/// `[0x1, 0x2]` — как печатает `vectre cfg`.
fn join_hex(addrs: &[u64]) -> String {
    let inner: Vec<String> = addrs.iter().map(|a| format!("{a:#x}")).collect();
    format!("[{}]", inner.join(", "))
}

#[tool_router(vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "functions",
        description = "Найденные функции образа: адреса входов (с размером по `.pdata` и именем — overlay проекта ?? экспорт ?? PDB ?? `sub_*`), страницами по 500 (не больше 10 000); текст — как `vectre functions` для страницы: в его заголовке число функций страницы, всего — `total` в структуре",
        output_schema = schema_for_type::<FunctionsOut>()
    )]
    async fn functions(
        &self,
        Parameters(FunctionsArgs { image, cursor, limit }): Parameters<FunctionsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let limit = page_limit(limit)?;
        let path = slot.path.clone();
        let versioned = slot.clone();
        let overlay = self.overlay_of(&slot).await?;
        // LOG-1: отчёт о поиске, если он исполнился в этом вызове, — в `_meta`.
        let perf: Arc<std::sync::Mutex<Vec<vect_perf::PerfReport>>> = Arc::default();
        let perf_in = Arc::clone(&perf);
        let (text, out) = slot
            .with_db(ctx.ct, move |db, img| {
                let version = versioned.version();
                let (found, report) = listed(db, img, &path);
                perf_in.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(report);
                let scope = scope_of("functions", versioned.id(), "");
                let (page, next_cursor) =
                    cursor::page(found, cursor.as_deref(), &scope, limit, version)?;
                let image = img.parsed(db);
                let sizes: BTreeMap<u64, u64> =
                    function_bounds(db, img).iter().map(|&(s, e)| (s, e - s)).collect();
                if let Some(ref overlay) = overlay {
                    let names = vect_db::FoldedNames::new(db, img, found, overlay).of(&page);
                    let rows: Vec<(u64, String)> = page
                        .iter()
                        .map(|&addr| {
                            let name = names.get(&addr).cloned().unwrap_or_else(|| {
                                vect_print::folded_function_name(addr, None, None, None, None)
                            });
                            (addr, name)
                        })
                        .collect();
                    let text =
                        vect_print::functions_named(&path, image.bits(), image.base(), &rows);
                    let items = page
                        .into_iter()
                        .map(|addr| {
                            FunctionItem::new(
                                addr,
                                sizes.get(&addr).copied(),
                                names.get(&addr).cloned(),
                            )
                        })
                        .collect();
                    Ok::<_, cursor::CursorError>((
                        text,
                        FunctionsOut { items, total: found.len(), next_cursor },
                    ))
                } else {
                    // Имена — та же свёртка без overlay (RV-H 33: одно имя
                    // функции у всех инструментов), текст — как `vectre
                    // functions` без проекта.
                    let names = fold_names(db, img, &page, &BTreeMap::new());
                    let text = vect_print::functions(&path, image.bits(), image.base(), &page);
                    let items = page
                        .into_iter()
                        .map(|addr| {
                            FunctionItem::new(
                                addr,
                                sizes.get(&addr).copied(),
                                names.get(&addr).cloned(),
                            )
                        })
                        .collect();
                    Ok((text, FunctionsOut { items, total: found.len(), next_cursor }))
                }
            })
            .await
            .map_err(read_failed)?
            .map_err(invalid)?;
        let perf =
            std::mem::take(&mut *perf.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        Ok(with_perf(both(text, &out)?, &perf))
    }

    #[tool(
        name = "function",
        description = "Одна функция: имя (overlay проекта ?? экспорт ?? PDB ?? `sub_*`), границы по `.pdata`, число блоков, кто её зовёт и кого зовёт она; первый вызов на большом образе строит граф вызовов (секунды на kernel32), дальше он в мемо; разбирает любой адрес кода — `found: false` (и `inside` — функция, внутри которой адрес), если обход функций здесь функции не нашёл: `rename` такого адреса — после `make_function`",
        output_schema = schema_for_type::<FunctionOut>()
    )]
    async fn function(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.read_function(&image, addr, ctx.ct).await
    }

    #[tool(
        name = "disasm",
        description = "Листинг функции по блокам CFG: адрес, байты и текст каждой инструкции, преемники блоков",
        output_schema = schema_for_type::<DisasmOut>()
    )]
    async fn disasm(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.read_disasm(&image, addr, ctx.ct).await
    }

    #[tool(
        name = "callers",
        description = "Функции, зовущие данную прямым `call` (по графу прямых вызовов между найденными функциями); первый вызов на большом образе строит граф (секунды на kernel32), дальше он в мемо",
        output_schema = schema_for_type::<CallsOut>()
    )]
    async fn callers(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.calls(&image, addr, true, ctx.ct).await
    }

    #[tool(
        name = "callees",
        description = "Функции, которые данная зовёт прямым `call` (по графу прямых вызовов между найденными функциями); первый вызов на большом образе строит граф (секунды на kernel32), дальше он в мемо",
        output_schema = schema_for_type::<CallsOut>()
    )]
    async fn callees(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.calls(&image, addr, false, ctx.ct).await
    }

    #[tool(
        name = "search",
        description = "Поиск страницами: name (функции+overlay), string, insn (листинг текущей функции), hex, pattern с `??`, comment (только overlay-имена); текст — как `vectre search`",
        output_schema = schema_for_type::<SearchOut>()
    )]
    async fn search(
        &self,
        Parameters(args): Parameters<SearchArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.read_search(Parameters(args), ctx).await
    }

    #[tool(
        name = "census",
        description = "Перепись покрытия лифтера по всему образу; текст — как `vectre census`",
        output_schema = schema_for_type::<CensusOut>()
    )]
    async fn census(
        &self,
        Parameters(CensusArgs { image, top, intrinsics }): Parameters<CensusArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let top = top.unwrap_or(DEFAULT_TOP);
        let stop = self.stop_with(&ctx.ct);
        let kind = crate::tasks::CensusKind::Lifter { top, intrinsics };
        census::census_walk(&slot, ctx.ct, kind, stop, Progress::of_walk(self))
            .await
            .map_err(read_failed)?
            .result()
            .unwrap_or_else(|| Err(read_failed(ReadError::Cancelled)))
    }

    #[tool(
        name = "ssa_census",
        description = "Перепись SSA по всему образу: Low против SSA после проходов на `states` состояниях (по умолчанию 4); минуты на большом образе; текст — как `vectre ssa-census` без строки времени",
        output_schema = schema_for_type::<SsaCensusOut>()
    )]
    async fn ssa_census(
        &self,
        Parameters(SsaCensusArgs { image, states }): Parameters<SsaCensusArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let states = states_arg(states)?;
        let stop = self.stop_with(&ctx.ct);
        let kind = crate::tasks::CensusKind::Ssa { states };
        census::census_walk(&slot, ctx.ct, kind, stop, Progress::of_walk(self))
            .await
            .map_err(read_failed)?
            .result()
            .unwrap_or_else(|| Err(read_failed(ReadError::Cancelled)))
    }
}

/// Что останавливает перепись между функциями: токен запроса и токен
/// остановки сервера (Ctrl-C) — любой из них. В rmcp 3.3 остановка сервера
/// гасит и токен запроса, но обходчик смотрит на оба, чтобы не зависеть от
/// этого свойства SDK;
/// задача несёт один токен вычисления — её будущее `TaskManager::shutdown`
/// роняет сам, и страж на токене гасит его.
#[derive(Clone)]
pub(crate) struct Stop(Vec<CancellationToken>);

impl Stop {
    pub(crate) fn any_of(tokens: impl IntoIterator<Item = CancellationToken>) -> Self {
        Stop(tokens.into_iter().collect())
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.iter().any(CancellationToken::is_cancelled)
    }
}

/// Строка `images` об одном образе — та же у ресурса `vectre://{image}`.
pub(crate) fn image_line(i: &ImageInfo) -> String {
    format!("{}: {}: {}-bit, {} patches\n", i.image, i.path, i.bits, i.patches)
}

/// Текст `sections` — тот же у ресурса `vectre://{image}`.
pub(crate) fn sections_text(path: &str, sections: &[SectionOut]) -> String {
    let mut text = format!("{path}: {} sections\n", sections.len());
    for s in sections {
        let _ = writeln!(
            text,
            "  {:<8} {:#x}..{:#x}{}",
            s.name,
            s.start,
            s.end,
            if s.executable { "  x" } else { "" }
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::parse_hex;

    #[test]
    fn hex_with_or_without_spaces_and_the_three_refusals() {
        assert_eq!(parse_hex("90 90"), Ok(vec![0x90, 0x90]));
        assert_eq!(parse_hex("9090"), Ok(vec![0x90, 0x90]));
        assert_eq!(parse_hex(" 48 8B c4\n"), Ok(vec![0x48, 0x8b, 0xc4]));
        assert_eq!(parse_hex("  "), Err("empty hex".to_owned()));
        assert_eq!(parse_hex("909"), Err("hex has an odd number of digits (3)".to_owned()));
        assert_eq!(parse_hex("zz"), Err("bad hex digit 'z'".to_owned()));
        // RV-H 34: длина проверяется до разбора.
        assert_eq!(parse_hex(&"90 ".repeat(4096)).map(|b| b.len()), Ok(4096));
        assert_eq!(
            parse_hex(&"9".repeat(8193)),
            Err("hex of 4097 bytes is longer than 4096 bytes".to_owned())
        );
    }
}
