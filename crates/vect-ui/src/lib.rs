//! GUI VectRE: одно окно, библиотека, Functions текущего образа, вкладки.
//!
//! salsa не на UI-потоке: запросы идут в [`worker`], вид держит снимок.
//! Overlay ищется по RVA (`addr - image_base`). Не eframe.
//!
//! `unsafe` only in `chrome/win32.rs` (message box FFI),
//! `panic_hook` (`set_var` for `RUST_BACKTRACE` at process start) and
//! `single_instance/win32.rs` (mutex / named pipe FFI, MG-7).
//! Not `WM_NCHITTEST`.

#![deny(unsafe_code)]
// Крейт — приложение: его доки читают разработчики (`cargo doc --document-private-items`),
// ссылки на приватные элементы в них намеренны.
#![allow(rustdoc::private_intra_doc_links)]

mod analysis;
mod app;
mod c_view;
mod catalog_rows;
mod chrome;
mod chunk_build;
mod classes_window;
mod confirm;
mod console;
mod console_mcp;
mod data_items;
mod debug_pane;
mod diagnostics_window;
mod dialogs;
mod event_loop;
mod export;
mod graph;
#[cfg(any(test, feature = "test-harness"))]
pub mod harness;
mod heaps_window;
mod hex_menu;
mod hex_pane;
mod i18n;
pub mod launch;
mod line_build;
pub mod listing_doc;
mod listing_look;
mod listing_pane;
pub(crate) mod listing_source;
mod logs;
mod mcp_host;
mod name_menu;
mod nav;
mod navmap;
mod notice;
mod overlay;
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
#[cfg(feature = "test-harness")]
pub mod shots;
pub mod single_instance;
#[cfg(any(test, feature = "test-harness"))]
mod snapshot_fixture;
mod sound;
mod splitter;
mod status_bar;
mod strings_window;
mod theme;
mod toast;
mod tools;
mod vftables_window;
pub mod view;
mod vtable;
mod watcher;
mod windows;
mod worker;

/// Синтетический PE тестов поиска `vect-db` (F14: слот экспорта с двумя
/// именами для проверок GUI).
#[cfg(test)]
#[path = "../../vect-db/tests/helpers/pe_fixture.rs"]
mod pe_fixture;

/// Минидамп-фикстура `vect-image` (F22: модуль дампа для строк типов в
/// окне «Диагностики»).
#[cfg(test)]
#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump_fixture;

use std::path::PathBuf;

#[cfg(test)]
pub use view::SCRATCH_IMAGE_ID;
pub use view::{
    CSpan, CSymbol, CSymbolTarget, CfgBlock, CfgEdge, CfgEdgeKind, CfgLayout, CfgNode, ExportRow,
    FunctionRow, FunctionSnapshot, ImageTab, ImportRow, ListingInsn, LoadState, LocalTypeKind,
    SCRATCH_ID_BASE, SearchHit, TypeRow, ViewState, ViewStatus, XrefRow, is_scratch, layout_cfg,
    layout_cfg_with_conditionals, parse_import_ref, rva_of, scratch_image_id,
};

/// Открыть одно окно. `path` — `.vectre` или PE/minidump; без пути — пустой вид.
///
/// Тесты этот вход не зовут: GPU и HWND не нужны для `ViewState`.
///
/// Several paths open several samples at once (each its own tab), the same
/// as dropping them onto the window.
///
/// `instance` — the single-instance listener of this process (MG-7,
/// [`launch::start`]): paths of later launches open here as tabs and raise
/// the window; `None` — a `--new-instance` window, nothing is listened to.
pub fn run(paths: Vec<PathBuf>, instance: Option<single_instance::Listener>) -> anyhow::Result<()> {
    panic_hook::install();
    // APPDIR: прежний `%LOCALAPPDATA%\VectRE` переезжает в каталог
    // приложения до сторожа (крошки) и настроек; тост — `App::new`.
    let _ = vect_perf::app_dir::migrate_legacy();
    event_loop::run(paths, instance)
}
