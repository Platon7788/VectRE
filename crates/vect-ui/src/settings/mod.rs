//! Settings: the `.app` config format, the typed model, and the file store.
//!
//! File is [`store::FILE_NAME`] (`VectRE.app`) next to the executable.
//! No `[proxy]`. Settings UI is a later task.

pub mod format;
pub mod model;
pub mod store;

pub use model::Settings;
