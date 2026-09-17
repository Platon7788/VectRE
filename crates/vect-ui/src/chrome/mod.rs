//! Borderless window chrome: custom titlebar + Win32 DWM tweaks.
//!
//! - [`titlebar`] paints the top bar (wordmark + window buttons + drag zone)
//!   and issues `ChromeAction`s for the event loop to apply on `winit::Window`.
//! - [`win32`] is a thin Win32 layer that adds a native DWM shadow behind
//!   the borderless window, enables the immersive-dark-mode attribute so
//!   any residual system-rendered chrome (task-switcher preview, snap layout
//!   flyout) uses a dark palette, and asks DWM for round corners
//!   (`DWMWA_WINDOW_CORNER_PREFERENCE` / `DWMWCP_ROUND`).
//!
//! Nothing here subclasses the HWND or intercepts `WM_NCHITTEST`.

pub mod resize;
pub mod titlebar;
pub mod win32;

pub use resize::{ResizeDir, show as show_resize};
pub use titlebar::{ChromeAction, show as show_titlebar};
