//! GUI VectRE: РѕРґРЅРѕ РѕРєРЅРѕ, Р±РёР±Р»РёРѕС‚РµРєР°, Functions С‚РµРєСѓС‰РµРіРѕ РѕР±СЂР°Р·Р°, РІРєР»Р°РґРєРё.
//!
//! salsa РЅРµ РЅР° UI-РїРѕС‚РѕРєРµ: Р·Р°РїСЂРѕСЃС‹ РёРґСѓС‚ РІ [`worker`], РІРёРґ РґРµСЂР¶РёС‚ СЃРЅРёРјРѕРє.
//! Overlay РёС‰РµС‚СЃСЏ РїРѕ RVA (`addr - image_base`). РќРµ eframe.
//!
//! `unsafe` only in `chrome/win32.rs` (DWM FFI), `event_loop` `WM_CLOSE`,
//! and `panic_hook` (`set_var` for `RUST_BACKTRACE` at process start).
//! Not `WM_NCHITTEST`.

#![deny(unsafe_code)]

mod analysis;
mod app;
mod catalog_rows;
mod chrome;
mod chunk_build;
mod confirm;
mod console;
mod data_items;
mod debug_pane;
mod diag;
mod dialogs;
mod event_loop;
mod gpu;
mod graph;
mod i18n;
mod line_build;
pub mod listing_doc;
mod listing_pane;
pub(crate) mod listing_source;
mod logs;
mod nav;
mod navmap;
mod panic_hook;
mod perf_log;
mod profiling;
mod project_hub;
mod project_writer;
mod sample_probe;
mod sample_tabs;
mod search_window;
mod settings;
mod shell;
mod sound;
mod status_bar;
mod theme;
mod tiles;
mod toast;
mod tools;
mod tray;
pub mod view;
mod vtable;
mod watcher;
mod windows;
mod worker;

use std::path::PathBuf;

#[cfg(test)]
pub use view::SCRATCH_IMAGE_ID;
pub use view::{
    CSpan, CfgBlock, CfgEdge, CfgEdgeKind, CfgLayout, CfgNode, ExportRow, FunctionRow,
    FunctionSnapshot, HexRow, ImageTab, ImportRow, ListingInsn, LoadState, LocalTypeKind,
    SCRATCH_ID_BASE, SearchHit, TypeRow, ViewState, ViewStatus, XrefRow, is_scratch, layout_cfg,
    parse_import_ref, rva_of, scratch_image_id,
};

/// РћС‚РєСЂС‹С‚СЊ РѕРґРЅРѕ РѕРєРЅРѕ. `path` вЂ” `.vectre` РёР»Рё PE/minidump; Р±РµР· РїСѓС‚Рё вЂ” РїСѓСЃС‚РѕР№ РІРёРґ.
///
/// РўРµСЃС‚С‹ СЌС‚РѕС‚ РІС…РѕРґ РЅРµ Р·РѕРІСѓС‚: GPU Рё HWND РЅРµ РЅСѓР¶РЅС‹ РґР»СЏ `ViewState`.
///
/// Several paths open several samples at once (each its own tab), the same
/// as dropping them onto the window.
pub fn run(paths: Vec<PathBuf>) -> anyhow::Result<()> {
    panic_hook::install();
    event_loop::run(paths)
}
