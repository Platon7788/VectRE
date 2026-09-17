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
mod chrome;
mod confirm;
mod console;
mod diag;
mod event_loop;
mod gpu;
mod i18n;
mod logs;
mod listing_view;
mod modal;
mod nav;
mod panic_hook;
mod project_modal;
mod sample_probe;
mod settings;
mod status_bar;
mod theme;
mod tiles;
mod toast;
mod tools;
mod tray;
pub mod view;
mod vtable;
mod worker;

use std::path::PathBuf;

pub use view::{
    CSpan, CfgBlock, CfgEdge, CfgEdgeKind, CfgLayout, CfgNode, ExportRow, FunctionRow,
    FunctionSnapshot, HexRow, ImageTab, ImportRow, ListingInsn, LoadState, LocalTypeKind,
    SCRATCH_IMAGE_ID, SearchHit, TypeRow, ViewState, ViewStatus, XrefRow, layout_cfg,
    parse_import_ref, rva_of,
};

/// РћС‚РєСЂС‹С‚СЊ РѕРґРЅРѕ РѕРєРЅРѕ. `path` вЂ” `.vectre` РёР»Рё PE/minidump; Р±РµР· РїСѓС‚Рё вЂ” РїСѓСЃС‚РѕР№ РІРёРґ.
///
/// РўРµСЃС‚С‹ СЌС‚РѕС‚ РІС…РѕРґ РЅРµ Р·РѕРІСѓС‚: GPU Рё HWND РЅРµ РЅСѓР¶РЅС‹ РґР»СЏ `ViewState`.
pub fn run(path: Option<PathBuf>) -> anyhow::Result<()> {
    panic_hook::install();
    event_loop::run(path)
}
