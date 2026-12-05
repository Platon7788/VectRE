//! Тесты рабочего потока: общие помощники; сами тесты — в `tests/<тема>.rs`.

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use egui_listing::{LinkTarget, SymbolId, TokenClass};
use vect_db::{SearchMode, strings as strings_of};
use vect_project::Project;

use super::banner::{push_debug_context, push_dump_meta};
use super::chunk::data_names;
use super::dispatch::{PanicFallback, run_cancellable};
use super::opened::open_job_db;
use super::project_jobs::sniff_magic;
use super::snapshot::{load_catalog, mem_of, snapshot_of};
use super::*;
use crate::analysis::AnalysisPhase;
use crate::line_build;
use crate::line_build::{NameCtx, code_text};
use crate::listing_doc::ListingDoc;

mod add_image;
mod bench;
mod chunk_cost;
mod chunks;
mod detach;
mod frame_names;
mod lifecycle;
mod names;
mod project;
mod project_delete;
mod queue;
mod regions;
mod snapshot;
mod typed_data;
mod vftables;

fn full_snapshot(rva: u64, generation: u64) -> Job {
    Job::Snapshot {
        image_id: 1,
        addr: 0x1400_0000 + rva,
        rva,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: false,
        background: false,
        generation,
        open_gen: 0,
        names_version: 0,
    }
}

/// First message that is not `Progress` and satisfies `want`.
fn recv_until(worker: &Worker, want: impl Fn(&Msg) -> bool) -> Option<Msg> {
    let deadline = Instant::now() + REPLY_BOUND;
    loop {
        let (_, msg) = recv_tagged(worker, deadline)?;
        if want(&msg) {
            return Some(msg);
        }
    }
}

fn lua_path() -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x64-Od.exe");
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        None
    }
}

/// Предел ожидания ответа пула в тестах. Не мера скорости: только
/// страховка от зависания. Под полной загрузкой машины (параллельные
/// `cargo test` + release-гейты) ответ на создание `.vectre` занимал
/// больше прежних 10 с — отсюда щедрый общий предел вместо
/// подобранного на глаз для каждого вызова.
const REPLY_BOUND: Duration = Duration::from_secs(600);

/// Следующий ответ с эпохой, блокирующим ожиданием на канале.
fn recv_tagged(worker: &Worker, deadline: Instant) -> Option<(u64, Msg)> {
    worker.recv_tagged_within(deadline.saturating_duration_since(Instant::now()))
}

/// Первый ответ, не являющийся промежуточным (см. ниже).
fn recv_reply(worker: &Worker) -> Option<Msg> {
    let deadline = Instant::now() + REPLY_BOUND;
    loop {
        let (_, msg) = recv_tagged(worker, deadline)?;
        // `Progress` — heartbeat полосы; `FunctionsPartial` —
        // промежуточные пачки строк во время naming'а (после
        // понижения `PARTIAL_EVERY` до 64 они прилетают на любом
        // тестовом бинаре с 64+ функциями до финального
        // `Msg::Functions`); `Opened` — D3-маркер, что слот в
        // карте воркера (шлётся до финального `Msg::Functions`).
        // Тесту важен финальный ответ.
        if matches!(
            msg,
            Msg::Progress { .. }
                | Msg::FunctionsPartial { .. }
                | Msg::Opened { .. }
                | Msg::Perf { .. }
                | Msg::ImageFacts { .. }
        ) {
            continue;
        }
        return Some(msg);
    }
}

/// Сколько байт занимает строка: инструкция и данные — по байтам, дыра —
/// по числу в комментарии («… N bytes not mapped»); метки, баннеры и
/// разделители — 0.
fn line_bytes(l: &Line) -> u64 {
    match l.kind {
        LineKind::Instruction | LineKind::Data => l.bytes.len() as u64,
        LineKind::Comment => l
            .comment
            .as_ref()
            .and_then(|c| c.text.strip_prefix("… "))
            .and_then(|t| t.strip_suffix(" bytes not mapped"))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0),
        _ => 0,
    }
}

fn label_text(l: &Line) -> Option<&str> {
    l.label_token().map(|t| t.text.as_str())
}

/// `call 0000000140001280h` → `call busy`: старое правило подстановки
/// имён в текст — оракул для токенного пути. Целый hex-токен из ≥ 8 цифр
/// с суффиксом `h`, совпадающий с началом известной функции, заменяется
/// её именем; `[rsp+50h]` не трогается.
fn name_targets(text: &str, names: &BTreeMap<u64, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(|c: char| c.is_ascii_hexdigit()) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let len = tail.chars().take_while(|c| c.is_ascii_hexdigit()).count();
        let token = &tail[..len];
        let after = &tail[len..];
        let is_addr = after.starts_with('h')
            && len >= 8
            && !after[1..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && (pos == 0
                || !rest[..pos].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_'));
        if is_addr
            && let Ok(addr) = u64::from_str_radix(token, 16)
            && let Some(name) = names.get(&addr)
        {
            out.push_str(name);
            rest = &after[1..];
        } else {
            out.push_str(token);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn light_snapshot_of(image_id: u64, rva: u64, background: bool) -> Job {
    Job::Snapshot {
        image_id,
        addr: 0x1400_0000 + rva,
        rva,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: true,
        background,
        generation: 0,
        open_gen: 0,
        names_version: 0,
    }
}
