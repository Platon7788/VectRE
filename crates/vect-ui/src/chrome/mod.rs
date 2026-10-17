//! Borderless window chrome: custom titlebar and resize zones.
//!
//! - [`titlebar`] paints the top bar (wordmark + window buttons + drag zone)
//!   and issues `ChromeAction`s; the window (`event_loop`) turns them into
//!   `egui_host::Frame` commands.
//! - [`resize`] is the edge/corner grab zones.
//! - [`win32`] is the owner-less message box for a console-less release
//!   build. DWM shadow, dark mode and round corners belong to the host
//!   (`egui_host::ChromeConfig`, HOST-1).
//!
//! Nothing here subclasses the HWND or intercepts `WM_NCHITTEST`.

pub mod resize;
pub mod titlebar;
pub mod win32;

pub use resize::{ResizeDir, show as show_resize};
pub use titlebar::{ChromeAction, show as show_titlebar};
