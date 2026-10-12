//! Settings: the `.app` config format, the typed model, the file store,
//! and the Settings modal body (language, nav visibility, path dirs).
//!
//! File is [`store::FILE_NAME`] (`VectRE.app`) in the app dir
//! (`vect_perf::app_dir`; portable: next to the executable).
//! No `[proxy]`.

pub mod format;
pub mod model;
pub mod store;
pub mod view;
pub mod windows;

pub use model::Settings;
pub use view::SettingsTab;
