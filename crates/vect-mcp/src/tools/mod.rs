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
//! смотрят на токен запроса — тем же ходом (`census_walk`,
//! `ssa_census_walk`) их считают задачи из [`crate::tasks`]. Записи —
//! `patch` (база сервера: [`ImageSlot::patch`] в `spawn_blocking`, ошибка
//! ядра — `invalid_params`) и `rename` / `set_comment` / `make_function`
//! (проект: асинхронный API [`crate::Workspace`] — у отдельного сервера
//! транзакция `.vectre`, у GUI-хоста команда его `App`). Какой хост под
//! инструментом, инструмент не знает.

pub mod args;
pub mod cursor;
pub mod gui;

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
    Census, Database, Db as _, ImageInput, PageSource, Pattern, SearchError, SearchMode,
    SearchOptions, SearchQuery, SsaCensus, StringKind,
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
    CfgOut, Closed, CodeTally, DecompileOut, DeobfOut, DiagnosticOut, DisasmBlock, DisasmOut,
    EntryOut, ExitOut, ExportOut, ExportsOut, FindBytesArgs, FindBytesOut, Finding, FlagsOut,
    FrameOut, FunctionItem, FunctionOut, FunctionsArgs, FunctionsOut, HighBlockOut, HighOut,
    HighVarOut, ImageArgs, ImageInfo, ImagesOut, ImportOut, ImportsOut, InsnOut, MakeFunctionOut,
    OpenArgs, Opened, ParamOut, PatchArgs, PatchItem, PatchOut, PatchesOut, PerfArgs, PerfItem,
    PerfOut, ProjectCloseOut, ProjectOut, ProjectPathArgs, ReexecutedOut, RenameArgs, RenameOut,
    RetOut, SearchArgs, SearchHitOut, SearchOut, SectionOut, SectionsOut, SetCommentArgs,
    SetCommentOut, SignatureOut, SlotOut, SpanOut, SsaArgs, SsaBlockOut, SsaCensusArgs,
    SsaCensusOut, SsaOut, StringOut, StringsArgs, StringsOut, StructureOut, TypesOut, VirOut,
    XrefOut, XrefsOut,
};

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

/// Область курсора ([`cursor::Cursor::scope`]): инструмент, образ и
/// аргументы, от которых зависит список.
fn scope_of(tool: &str, image: &str, args: &str) -> String {
    if args.is_empty() { format!("{tool}/{image}") } else { format!("{tool}/{image}/{args}") }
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

/// Байты `[addr, addr + len)` по одному: из страниц (с патчами), где они
/// есть, из образа — где нет; `None` — байта нет (RV-H 23: дырка между
/// захваченными диапазонами дампа или конец образа не обрывают чтение и не
/// делают его ошибкой — отсутствующие байты отмечены, чтение идёт дальше).
fn bytes_at(db: &Database, img: ImageInput, addr: u64, len: usize) -> Vec<Option<u8>> {
    let image = img.parsed(db);
    let pages = db.pages();
    let mut out: Vec<Option<u8>> = Vec::with_capacity(len);
    while out.len() < len {
        let want = len - out.len();
        // Конец адресного пространства: дальше байт нет.
        let Some(at) = addr.checked_add(out.len() as u64) else {
            out.resize(len, None);
            break;
        };
        if let Some(page) = pages.page_at(at) {
            let bytes = page.bytes(db);
            let off = usize::try_from(at - page.start(db)).unwrap_or(usize::MAX);
            let owned = usize::try_from(page.end(db) - at).unwrap_or(usize::MAX).min(want);
            match off.checked_add(owned).and_then(|stop| bytes.get(off..stop)) {
                Some(chunk) if !chunk.is_empty() => out.extend(chunk.iter().copied().map(Some)),
                _ => out.push(None),
            }
            continue;
        }
        // Не код: образ — сплошным куском до первой страницы (у страницы
        // патчи) или конца захваченного диапазона.
        match image.bytes_from(at, want) {
            Some(run) => {
                let take = (1..run.len())
                    .find(|&k| pages.page_at(at + k as u64).is_some())
                    .unwrap_or(run.len());
                out.extend(run[..take].iter().copied().map(Some));
            }
            None => out.push(None),
        }
    }
    out
}

/// Диапазоны отсутствующих байт ответа `bytes`.
fn missing_spans(addr: u64, bytes: &[Option<u8>]) -> Vec<SpanOut> {
    let mut spans: Vec<SpanOut> = Vec::new();
    for (i, b) in bytes.iter().enumerate() {
        if b.is_some() {
            continue;
        }
        let at = addr.wrapping_add(i as u64);
        match spans.last_mut() {
            Some(last) if last.end == at => last.end = at.wrapping_add(1),
            _ => spans.push(SpanOut { start: at, end: at.wrapping_add(1) }),
        }
    }
    spans
}

/// Байт ответа `bytes` hex-ом; нет байта — `??`.
fn hex_or_hole(b: Option<u8>) -> String {
    b.map_or_else(|| "??".to_owned(), |b| format!("{b:02x}"))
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
                let name = fold_names(db, img, &[addr], &overlay).remove(&addr);
                let calls = vect_db::call_graph(db, img);
                let callers = calls.callers.get(&addr).cloned().unwrap_or_default();
                let callees = calls.callees.get(&addr).cloned().unwrap_or_default();
                let out = FunctionOut { addr, name, bounds, blocks: graph.len(), callers, callees };

                let mut text = format!("{addr:#x}: {} blocks", out.blocks);
                if let Some(n) = &out.name {
                    let _ = write!(text, ", {n}");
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
                        let insns = b
                            .insns
                            .iter()
                            .map(|i| {
                                let bytes = hex(&i.bytes);
                                let _ = writeln!(text, "{:#018x}  {bytes:<30}  {}", i.addr, i.text);
                                InsnOut { addr: i.addr, bytes, text: i.text.clone() }
                            })
                            .collect();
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
                let names = fold_names(db, img, found, &overlay);
                let from_addrs = graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
                let to_addrs = graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
                let from = xref_out(from_addrs, &names);
                let to = xref_out(to_addrs, &names);
                let printed = vect_print::xrefs(
                    addr,
                    &xref_print(from_addrs, &names),
                    &xref_print(to_addrs, &names),
                );
                Ok((printed, XrefsOut { addr, from, to }))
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
    addrs
        .iter()
        .map(|&addr| XrefOut {
            addr,
            name: names
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None)),
        })
        .collect()
}

/// `[0x1, 0x2]` — как печатает `vectre cfg`.
fn join_hex(addrs: &[u64]) -> String {
    let inner: Vec<String> = addrs.iter().map(|a| format!("{a:#x}")).collect();
    format!("[{}]", inner.join(", "))
}

#[tool_router(vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "open",
        description = "Открыть PE-образ; возвращает идентификатор образа для остальных инструментов. Число открытых образов ничем не ограничено, а каждый — база в памяти сервера (около 400 МиБ на прогретый образ размера kernel32): `close` освобождает",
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
        description = "Закрыть образ; его идентификатор больше не действует",
        output_schema = schema_for_type::<Closed>()
    )]
    async fn close(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        if !self.ws.close(&ImageId(image.clone())) {
            return Err(invalid(format!("no such image: {image}")));
        }
        both(format!("closed {image}"), &Closed { image: image.clone() })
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
                let exports: Vec<ExportOut> = img
                    .parsed(db)
                    .exports_slice()
                    .iter()
                    .map(|e| ExportOut {
                        name: e.name.clone(),
                        aliases: e.aliases.clone(),
                        addr: e.addr,
                        ordinal: e.ordinal,
                    })
                    .collect();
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
        description = "Импорты образа: DLL, имя или ординал, адрес ячейки IAT; у дампа — ещё модуль-импортёр",
        output_schema = schema_for_type::<ImportsOut>()
    )]
    async fn imports(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let (text, out) = slot
            .with_db(ctx.ct, move |db, img| {
                let imports: Vec<ImportOut> = vect_db::imports(db, img)
                    .iter()
                    .map(|i| ImportOut {
                        dll: i.dll.clone(),
                        name: i.name.clone(),
                        ordinal: i.ordinal,
                        iat_addr: i.iat_addr,
                        importer: i.importer.clone(),
                    })
                    .collect();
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
                (text, ImportsOut { imports })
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
        let scope = scope_of("find_bytes", &image, &pattern_text(&parsed));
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

    #[tool(
        name = "strings",
        description = "Строки образа (ASCII и UTF-16, все секции) не короче `min_len` (по умолчанию 5), по адресу, страницами",
        output_schema = schema_for_type::<StringsOut>()
    )]
    async fn strings(
        &self,
        Parameters(StringsArgs { image, min_len, cursor, limit }): Parameters<StringsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let limit = page_limit(limit)?;
        let path = slot.path.clone();
        let versioned = slot.clone();
        let min_len = min_len.unwrap_or(DEFAULT_MIN_LEN);
        let (items, total, next_cursor) = slot
            .with_db(ctx.ct, move |db, img| {
                let version = versioned.version();
                // Сначала страница ссылок, потом копии: весь список строк
                // образа (сотни тысяч у дампа) на каждую страницу не копируется.
                let all: Vec<&vect_db::FoundString> =
                    vect_db::strings(db, img).iter().filter(|s| s.text.len() >= min_len).collect();
                let scope = scope_of("strings", &image, &format!("min_len={min_len}"));
                cursor::page(&all, cursor.as_deref(), &scope, limit, version).map(|(page, next)| {
                    let items: Vec<StringOut> = page
                        .into_iter()
                        .map(|s| StringOut {
                            addr: s.addr,
                            kind: match s.kind {
                                StringKind::Ascii => "ascii",
                                StringKind::Utf16 => "utf16",
                            }
                            .to_owned(),
                            text: s.text.clone(),
                        })
                        .collect();
                    (items, all.len(), next)
                })
            })
            .await
            .map_err(read_failed)?
            .map_err(invalid)?;
        let mut text = format!("{path}: {total} strings of {min_len}+ characters\n");
        for s in &items {
            let _ = writeln!(text, "  {:#018x}  {:<5}  {}", s.addr, s.kind, s.text);
        }
        both(text, &StringsOut { items, total, next_cursor })
    }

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
                let scope = scope_of("functions", &image, "");
                let (page, next_cursor) =
                    cursor::page(found, cursor.as_deref(), &scope, limit, version)?;
                let image = img.parsed(db);
                let sizes: BTreeMap<u64, u64> =
                    function_bounds(db, img).iter().map(|&(s, e)| (s, e - s)).collect();
                if let Some(ref overlay) = overlay {
                    let names = fold_names(db, img, found, overlay);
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
                        .map(|addr| FunctionItem {
                            addr,
                            size: sizes.get(&addr).copied(),
                            name: names.get(&addr).cloned(),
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
                        .map(|addr| FunctionItem {
                            addr,
                            size: sizes.get(&addr).copied(),
                            name: names.get(&addr).cloned(),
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
        description = "Одна функция: имя (overlay проекта ?? экспорт ?? PDB ?? `sub_*`), границы по `.pdata`, число блоков, кто её зовёт и кого зовёт она; первый вызов на большом образе строит граф вызовов (секунды на kernel32), дальше он в мемо",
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
        name = "xrefs",
        description = "Кодовые xrefs функции: from / to (кто зовёт и кого) по графу прямых `call` между найденными функциями, имена с overlay открытого проекта; текст — как `vectre xrefs --project`",
        output_schema = schema_for_type::<XrefsOut>()
    )]
    async fn xrefs(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.read_xrefs(&image, addr, ctx.ct).await
    }

    #[tool(
        name = "search",
        description = "Поиск: name (функции+overlay), string, insn (листинг текущей функции), hex, pattern с `??`, comment (только overlay-имена); текст — как `vectre search`",
        output_schema = schema_for_type::<SearchOut>()
    )]
    async fn search(
        &self,
        Parameters(SearchArgs { image, mode, query, addr }): Parameters<SearchArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let mode: SearchMode = mode.parse().map_err(invalid)?;
        if mode == SearchMode::Insn && addr.is_none() {
            return Err(invalid(SearchError::NeedAddr));
        }
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let overlay = self.overlay_of(&slot).await?.unwrap_or_default();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Result<(String, SearchOut), SearchError> {
                let (found, _) = listed(db, img, &path);
                let names = fold_names(db, img, found, &overlay);
                let q = SearchQuery {
                    mode,
                    query: &query,
                    insn_addr: addr,
                    names: &names,
                    overlay: &overlay,
                };
                // Отмена запроса видна поиску: флаг задания потока.
                let opts = SearchOptions { cancel: vect_db::job_flag(), ..Default::default() };
                let (hits, truncated) = vect_db::search_bounded(db, img, &q, &opts)?;
                let text = vect_print::search(&path, mode, &query, &hits, truncated);
                let items = hits
                    .iter()
                    .map(|h| SearchHitOut { addr: h.addr, preview: h.preview.clone() })
                    .collect();
                Ok((text, SearchOut { total: hits.len(), truncated, items }))
            })
            .await
            .map_err(read_failed)?;
        // Отказ образа (адрес не функция) — ответ с `is_error`, как у
        // `vectre` в stderr; неверный запрос — `invalid_params`.
        match answer {
            Ok((text, value)) => both(text, &value),
            Err(SearchError::NeedFunction { addr }) => {
                Ok(refused(format!("{addr:#x} is not a function in {}", slot.path)))
            }
            Err(SearchError::Cancelled) => Err(read_failed(ReadError::Cancelled)),
            Err(e) => Err(invalid(e)),
        }
    }

    #[tool(
        name = "cfg",
        description = "CFG функции: блоки с преемниками и предшественниками; текст — как `vectre cfg`",
        output_schema = schema_for_type::<CfgOut>()
    )]
    async fn cfg(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<CfgOut> {
                let graph = cfg(db, img, Function::new(db, addr));
                let Some(entry) = graph.entry() else {
                    return Err(not_code(addr, &path));
                };
                let text = vect_print::cfg(addr, graph);
                let edges: Vec<(u64, Vec<u64>)> = graph
                    .blocks()
                    .map(|(_, b)| {
                        (b.start, b.succs.iter().map(|s| graph.block(*s).start).collect())
                    })
                    .collect();
                let preds = preds_of(&edges);
                let blocks = graph
                    .blocks()
                    .zip(edges)
                    .map(|((_, b), (start, succs))| CfgBlock {
                        start,
                        end: b.end,
                        succs,
                        preds: preds.get(&start).cloned().unwrap_or_default(),
                    })
                    .collect();
                Ok((text, CfgOut { addr, entry: graph.block(entry).start, blocks }))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "vir",
        description = "VIR-Low входного блока функции, инструкция за инструкцией; текст — как `vectre vir`",
        output_schema = schema_for_type::<VirOut>()
    )]
    async fn vir(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<VirOut> {
                let f = Function::new(db, addr);
                let graph = cfg(db, img, f);
                // Текст `vectre vir` на адресе вне кода: `context("не код")`.
                let Some(entry) = graph.entry() else {
                    return Err("не код".to_owned());
                };
                let block = graph.block(entry);
                let bits = img.parsed(db).bits();
                // Счёт операций и отказов — из того же обхода, что и текст.
                let vect_print::VirText { text, ops, refused } = vect_print::vir_counted(
                    &path,
                    bits,
                    block,
                    &PageSource::new(db, img),
                    &disassembler(bits),
                    &X86Lifter::new(bits),
                );
                let out = VirOut { addr, start: block.start, end: block.end, ops, refused, text };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "ssa",
        description = "SSA функции после проходов (`raw` — до них); текст — как `vectre ssa`; функция с отказами лифтера или без SSA — ответ с is_error и текстом отказа",
        output_schema = schema_for_type::<SsaOut>()
    )]
    async fn ssa(
        &self,
        Parameters(SsaArgs { image, addr, raw }): Parameters<SsaArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.read_ssa(&image, addr, raw, ctx.ct).await
    }

    #[tool(
        name = "signature",
        description = "Сигнатура функции: параметры, возврат, соглашение, сохраняемые регистры; текст — как `vectre signature`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<SignatureOut>()
    )]
    async fn signature(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<SignatureOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let abi = abi_of(db, img);
                let p = signature_of(db, img, f);
                let text = vect_print::signature(&path, bits, addr, p, &abi);
                let v = &p.value;
                let out = SignatureOut {
                    addr,
                    convention: format!("{:?}", v.convention).to_lowercase(),
                    convention_confidence: confidence_word(v.convention_confidence),
                    confidence: confidence_word(v.confidence),
                    params: v
                        .params
                        .iter()
                        .map(|p| ParamOut {
                            index: p.index,
                            loc: vect_print::param_location(p.loc, &abi),
                            kind: format!("{:?}", p.kind).to_lowercase(),
                            size: p.size,
                            confidence: confidence_word(p.confidence),
                        })
                        .collect(),
                    confirmed: v.confirmed_count(),
                    ret: v.ret.map(|r| RetOut {
                        kind: format!("{:?}", r.kind).to_lowercase(),
                        size: r.size,
                        confidence: confidence_word(r.confidence),
                    }),
                    purge: v.purge,
                    preserved: v
                        .preserved
                        .iter()
                        .map(|vn| abi.name(*vn).map_or_else(|| format!("{vn}"), str::to_owned))
                        .collect(),
                    noreturn: v.noreturn,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "frame",
        description = "Кадр стека функции: слоты, точки вызова, выходы; текст — как `vectre frame`. Как и `signature`, отвечает на любую функцию — неполный ответ объясняется в `diagnostics`",
        output_schema = schema_for_type::<FrameOut>()
    )]
    async fn frame(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<FrameOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let abi = abi_of(db, img);
                let p = frame_of(db, img, f);
                let text = vect_print::frame(&path, bits, addr, p, &abi);
                let v = &p.value;
                let exits = |xs: &[(u64, vect_decomp::Rel)]| -> Vec<ExitOut> {
                    xs.iter().map(|(at, r)| ExitOut { at: *at, sp: known_of(*r) }).collect()
                };
                let out = FrameOut {
                    addr,
                    balanced: v.balanced,
                    purge: v.purge,
                    slots: v
                        .slots
                        .iter()
                        .map(|s| SlotOut {
                            offset: s.offset,
                            size: s.size,
                            kind: vect_print::slot_kind(&s.kind, &abi),
                            reads: s.reads,
                            writes: s.writes,
                            indexed: s.indexed,
                        })
                        .collect(),
                    calls: v
                        .calls
                        .iter()
                        .map(|c| CallOut {
                            at: c.at,
                            sp: c.sp,
                            target: c.target,
                            stack_args: c.stack_args.iter().map(|a| (a.index, a.size)).collect(),
                            cleanup: c.cleanup,
                            purge: c.purge,
                        })
                        .collect(),
                    returns: exits(&v.returns),
                    tails: exits(&v.tails),
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "high",
        description = "VIR-High функции: деревья выражений, переменные, операторы блоков; текст — как `vectre high`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<HighOut>()
    )]
    async fn high(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<HighOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let abi = abi_of(db, img);
                let p = high_of(db, img, f);
                let text = vect_print::high(&path, bits, addr, p);
                let v = &p.value;
                let out = HighOut {
                    addr,
                    vars: v
                        .vars
                        .iter()
                        .map(|var| HighVarOut {
                            name: var.name.clone(),
                            origin: vect_print::high_origin(var.origin, &abi),
                            hint: vect_print::high_hint(var.hint),
                        })
                        .collect(),
                    blocks: v
                        .blocks
                        .iter()
                        .map(|b| HighBlockOut {
                            start: b.start,
                            end: b.end,
                            stmts: b.stmts.iter().map(|s| vect_print::high_stmt(v, s)).collect(),
                        })
                        .collect(),
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "structure",
        description = "Дерево регионов функции: `if`/`while`/`switch` как слова дерева, не C; текст — как `vectre structure`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<StructureOut>()
    )]
    async fn structure(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<StructureOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let h = high_of(db, img, f);
                let p = structure_of(db, img, f);
                let text = vect_print::structure(&path, bits, addr, p, &h.value);
                let out = StructureOut {
                    addr,
                    regions: p
                        .value
                        .regions
                        .iter()
                        .map(|r| vect_print::structure_region(&h.value, r))
                        .collect(),
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                    text,
                };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "decompile",
        description = "Печать C функции; текст — как `vectre decompile`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<DecompileOut>()
    )]
    async fn decompile(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let overlay = self.overlay_of(&slot).await?;
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<DecompileOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let named;
                let p = if let Some(ref overlay) = overlay {
                    let names = fold_names(db, img, listed(db, img, &path).0, overlay);
                    named = decompile_with_names(db, img, f, Some(&names));
                    &named
                } else {
                    decompile_of(db, img, f)
                };
                let text = vect_print::decompile_text(&path, bits, addr, p);
                let out = DecompileOut {
                    addr,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                    span_count: p.value.spans.len(),
                    text,
                };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "deobf",
        description = "Диагностики деобфа (`recovered` / Flattening / OpaquePredicate / VmDispatcher) и краткий C; текст — как `vectre deobf`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<DeobfOut>()
    )]
    async fn deobf(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<DeobfOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let p = decompile_of(db, img, f);
                let text = vect_print::deobf_text(&path, bits, addr, p);
                let out = DeobfOut {
                    addr,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                    recovered: vect_print::deobf_recovered(&p.diagnostics),
                    text,
                };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "types",
        description = "Типы функции: PDB TPI и вывод по High; текст — как `vectre types`. Нет PDB — выведенные типы, не ошибка. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<TypesOut>()
    )]
    async fn types(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<TypesOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                let bits = img.parsed(db).bits();
                let p = types_of(db, img, f);
                let text = vect_print::types(&path, bits, addr, p);
                let mut structs: Vec<String> = p
                    .value
                    .iter()
                    .filter_map(|(id, _)| vect_print::type_struct_line(&p.value, id))
                    .collect();
                structs.sort();
                let out = TypesOut {
                    addr,
                    structs,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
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
        let path = slot.path.clone();
        let top = top.unwrap_or(DEFAULT_TOP);
        let stop = self.stop_with(&ctx.ct);
        let walk = Progress::of_walk(self);
        let answer = slot
            .with_db_bulk(ctx.ct, move |db, img| {
                let w = census_walk(db, img, &path, &stop, &walk);
                Some((census_out(&path, img.parsed(db).bits(), w.out?, top, intrinsics), w.reports))
            })
            .await
            .map_err(read_failed)?;
        let ((text, out), perf) = answer.ok_or_else(|| read_failed(ReadError::Cancelled))?;
        Ok(with_perf(both(text, &out)?, &perf))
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
        let path = slot.path.clone();
        let states = states_arg(states)?;
        let stop = self.stop_with(&ctx.ct);
        let walk = Progress::of_walk(self);
        let answer = slot
            .with_db_bulk(ctx.ct, move |db, img| {
                let w = ssa_census_walk(db, img, &path, states, &stop, &walk);
                Some((ssa_census_out(&path, img.parsed(db).bits(), w.out?), w.reports))
            })
            .await
            .map_err(read_failed)?;
        let ((text, out), perf) = answer.ok_or_else(|| read_failed(ReadError::Cancelled))?;
        Ok(with_perf(both(text, &out)?, &perf))
    }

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
        description = "Последние отчёты о времени анализа (LOG-1): открытие, поиск функций, переписи — строка человеку и машинная `perf v=1 key=value`; ключи — `docs/perf-log.md`",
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

/// Итог переписи: свёртка (`None` — отменено) и отчёты LOG-1 — о поиске
/// функций, если он исполнился в этом обходе, и о самом обходе (он и при
/// отмене: сколько сделано из скольких).
pub(crate) struct Walked<T> {
    pub(crate) out: Option<T>,
    pub(crate) reports: Vec<vect_perf::PerfReport>,
}

/// Обход функций образа с проверкой `stop` между функциями, отчётом о ходе
/// и замером (стена, CPU блокирующего потока, пик памяти): `each` —
/// функции, `fold` — свёртка по мемо в конце.
fn walk<'db, T>(
    db: &'db Database,
    img: ImageInput,
    path: &str,
    phase: vect_perf::Phase,
    (stop, progress): (&Stop, &Progress),
    each: impl Fn(Function<'db>),
    fold: impl FnOnce() -> T,
) -> Walked<T> {
    let (found, discovery) = listed(db, img, path);
    let total = found.len();
    let meter = vect_perf::PhaseMeter::start(vect_perf::CpuSource::Thread);
    let mut done = 0;
    let mut out = None;
    for &f in found {
        if stop.is_cancelled() {
            break;
        }
        each(Function::new(db, f));
        done += 1;
        progress.step(done, total);
    }
    if done == total && !stop.is_cancelled() {
        out = Some(fold());
    }
    let report = vect_perf::PerfReport::measured(
        phase,
        vect_perf::image_name(Path::new(path)),
        None,
        if out.is_some() { vect_perf::Outcome::Completed } else { vect_perf::Outcome::Cancelled },
        &meter.finish(),
        vect_perf::Detail::Walk(vect_perf::WalkStats {
            paused: std::time::Duration::ZERO,
            done,
            failed: 0,
            cancelled: total - done,
            total,
        }),
    );
    vect_perf::publish(report.clone());
    Walked { out, reports: discovery.into_iter().chain([report]).collect() }
}

/// Перепись лифтера по функциям: `function_census` каждой, с проверкой
/// `stop` между функциями и отчётом о ходе; в конце — `census`, чья свёртка
/// по готовым мемо мгновенна. `out: None` — отменено.
pub(crate) fn census_walk<'db>(
    db: &'db Database,
    img: ImageInput,
    path: &str,
    stop: &Stop,
    progress: &Progress,
) -> Walked<&'db Census> {
    walk(
        db,
        img,
        path,
        vect_perf::Phase::Census,
        (stop, progress),
        |f| {
            vect_db::function_census(db, img, f);
        },
        || vect_db::census(db, img),
    )
}

/// Текст и структура `census` из готовой переписи.
pub(crate) fn census_out(
    path: &str,
    bits: u32,
    c: &Census,
    top: usize,
    intrinsics: bool,
) -> (String, CensusOut) {
    let text = vect_print::census(path, bits, c, top, intrinsics);
    let out = CensusOut {
        functions: c.functions,
        blocks: c.blocks,
        insns: c.insns,
        lifted: c.lifted,
        intrinsic: c.intrinsic,
        refused: c.refused,
        by_code: c
            .by_code
            .iter()
            .map(|(code, t)| CodeTally {
                code: format!("{code:?}"),
                seen: t.seen,
                refused: t.refused,
                intrinsic: t.intrinsic,
            })
            .collect(),
    };
    (text, out)
}

/// Перепись SSA по функциям: `ssa_verdict` каждой, с проверкой `stop`
/// между функциями и отчётом о ходе; в конце — `ssa_census` по мемо.
/// `out: None` — отменено.
pub(crate) fn ssa_census_walk<'db>(
    db: &'db Database,
    img: ImageInput,
    path: &str,
    states: usize,
    stop: &Stop,
    progress: &Progress,
) -> Walked<&'db SsaCensus> {
    walk(
        db,
        img,
        path,
        vect_perf::Phase::SsaCensus,
        (stop, progress),
        |f| {
            vect_db::ssa_verdict(db, img, f, states);
        },
        || vect_db::ssa_census(db, img, states),
    )
}

/// Текст и структура `ssa_census` из готовой переписи.
pub(crate) fn ssa_census_out(path: &str, bits: u32, c: &SsaCensus) -> (String, SsaCensusOut) {
    let text = vect_print::ssa_census(path, bits, c, None);
    let finding = |(addr, what): &(u64, String)| Finding { addr: *addr, what: what.clone() };
    let out = SsaCensusOut {
        functions: c.functions,
        complete: c.complete,
        same: c.same,
        same_error: c.same_error,
        diverged: c.diverged.iter().map(finding).collect(),
        liveness_violations: c.liveness_violations.iter().map(finding).collect(),
        flags: FlagsOut {
            low_flag_ops: c.flags.low_flag_ops,
            ssa_flag_ops: c.flags.ssa_flag_ops,
            ssa_flag_reads: c.flags.ssa_flag_reads,
        },
        states: c.states,
        error_reasons: c.error_reasons.clone(),
        incomplete_reasons: c.incomplete_reasons.clone(),
    };
    (text, out)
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

/// Секции образа как структура ответа.
pub(crate) fn sections_of(image: &vect_image::Image) -> Vec<SectionOut> {
    image
        .sections()
        .iter()
        .map(|s| SectionOut {
            name: s.name.clone(),
            start: s.start,
            end: s.end,
            executable: s.executable,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Progress, Stop, parse_hex, ssa_census_walk};
    use tokio_util::sync::CancellationToken;

    /// Обход обычного инструмента останавливает любой из двух токенов —
    /// запроса или сервера: транспорт без сессий гасит первый сам, но
    /// Ctrl-C гасит только второй.
    #[test]
    fn a_walk_stops_on_either_token() {
        let path = r"C:\Windows\System32\notepad.exe";
        if !vect_image::test_input::present(path) {
            return;
        }
        let file = std::fs::read(path).expect("read notepad.exe");
        let (db, img) = vect_db::open(&file).unwrap();
        let (request, shutdown) = (CancellationToken::new(), CancellationToken::new());
        let stop = Stop::any_of([request.clone(), shutdown.clone()]);
        let none = Progress::none();
        shutdown.cancel();
        let w = ssa_census_walk(&db, img, path, 1, &stop, &none);
        assert!(w.out.is_none(), "shutdown ignored");
        // LOG-1: остановленный обход — отчёт `cancelled`, ничего не сделано;
        // поиск исполнился в первом обходе — отчёт о нём впереди.
        let lines: Vec<String> = w.reports.iter().map(|r| r.machine_line()).collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(" phase=discovery ") && lines[0].contains(" outcome=completed "));
        assert!(
            lines[1].contains(" phase=ssa_census ") && lines[1].contains(" outcome=cancelled ")
        );
        assert!(lines[1].contains(" done=0 failed=0 cancelled="), "{}", lines[1]);
        let stop = Stop::any_of([request.clone(), CancellationToken::new()]);
        request.cancel();
        let w = ssa_census_walk(&db, img, path, 1, &stop, &none);
        assert!(w.out.is_none(), "request ignored");
        assert_eq!(w.reports.len(), 1, "discovery is a memo hit now");
        let stop = Stop::any_of([CancellationToken::new(), CancellationToken::new()]);
        let w = ssa_census_walk(&db, img, path, 1, &stop, &none);
        assert!(w.out.is_some());
        let last = w.reports[0].machine_line();
        assert!(last.contains(" outcome=completed ") && last.contains(" cancelled=0 "), "{last}");
    }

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
