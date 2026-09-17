//! GUI VectRE: одно окно, библиотека, Functions текущего образа, вкладки.
//!
//! salsa не на UI-потоке: запросы идут в [`worker`], вид держит снимок.
//! Overlay ищется по RVA (`addr - image_base`). Не eframe.
//!
//! `unsafe` only in `chrome/win32.rs` (DWM FFI) and `event_loop` `WM_CLOSE`.
//! Not `WM_NCHITTEST`.

#![deny(unsafe_code)]

mod app;
mod chrome;
mod confirm;
mod console;
mod diag;
mod event_loop;
mod gpu;
mod logs;
mod modal;
mod nav;
mod settings;
mod status_bar;
mod theme;
pub mod view;
mod worker;

use std::path::PathBuf;

pub use view::{
    CSpan, CfgBlock, CfgEdge, CfgLayout, CfgNode, FunctionRow, FunctionSnapshot, HexRow, ImageTab,
    ListingInsn, LoadState, SCRATCH_IMAGE_ID, SearchHit, ViewState, XrefRow, layout_cfg,
    parse_import_ref, rva_of,
};

/// Открыть одно окно. `path` — `.vectre` или PE/minidump; без пути — пустой вид.
///
/// Тесты этот вход не зовут: GPU и HWND не нужны для `ViewState`.
pub fn run(path: Option<PathBuf>) -> anyhow::Result<()> {
    event_loop::run(path)
}
