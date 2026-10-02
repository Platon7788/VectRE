//! Windows-only chrome shims:
//!
//! - Extend the DWM frame into the client area so the borderless window still
//!   has the system's drop shadow.
//! - Force `DWMWA_USE_IMMERSIVE_DARK_MODE` so any system-drawn overlay (task
//!   switcher previews, snap-layout flyout) uses a dark palette.
//! - Ask DWM for round corners (`DWMWA_WINDOW_CORNER_PREFERENCE` /
//!   `DWMWCP_ROUND`). Win10 returns an error and stays rectangular — not fatal.
//!
//! All are one-time calls made from the shell's `resumed` hook after the
//! window has been created. Nothing here subclasses the window or intercepts
//! `WM_NCHITTEST` — winit's `drag_window` and `drag_resize_window` cover the
//! interactive parts we need. Main window stays opaque: no Mica here.

#![cfg(windows)]
#![allow(unsafe_code)]

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use winit::window::Window;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows_sys::Win32::UI::Controls::MARGINS;
use windows_sys::core::BOOL;

/// Ask DWM for a native shadow behind the borderless window, force the
/// immersive dark-mode attribute, and request round corners. Failures are
/// logged but not fatal — a missing shadow or square corners is a visual
/// regression, not a broken window.
pub fn apply(window: &Window) {
    let Some(hwnd) = hwnd_from_window(window) else {
        tracing::warn!("chrome::win32: raw handle is not Win32; skipping DWM tweaks");
        return;
    };

    // MARGINS { -1, -1, -1, -1 } = "extend the frame across the whole
    // client area" — the sentinel DWM interprets as "sheet-of-glass mode".
    // A borderless window with no extended frame gets no shadow.
    let margins =
        MARGINS { cxLeftWidth: -1, cxRightWidth: -1, cyTopHeight: -1, cyBottomHeight: -1 };
    // SAFETY: `hwnd` is a valid live window handle borrowed from `window`,
    // and `margins` outlives the FFI call.
    let hr = unsafe { DwmExtendFrameIntoClientArea(hwnd, &margins) };
    if hr < 0 {
        tracing::warn!(hr, "DwmExtendFrameIntoClientArea failed");
    }

    let dark: BOOL = 1;
    // SAFETY: The pointer/size pair points at a valid `BOOL` for the whole
    // FFI call; the attribute id is `DWMWA_USE_IMMERSIVE_DARK_MODE`.
    let hr = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            std::ptr::from_ref(&dark).cast(),
            std::mem::size_of::<BOOL>() as u32,
        )
    };
    if hr < 0 {
        tracing::warn!(hr, "DwmSetWindowAttribute(DarkMode) failed");
    }

    // Architecture §8.3: round corners on top of E-NxT's shadow + dark.
    // `DWMWA_WINDOW_CORNER_PREFERENCE = 33`, `DWMWCP_ROUND = 2`.
    let corner = DWMWCP_ROUND;
    // SAFETY: The pointer/size pair points at a live `DWM_WINDOW_CORNER_PREFERENCE`
    // (`i32`) for the whole FFI call.
    let hr = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            std::ptr::from_ref(&corner).cast(),
            std::mem::size_of_val(&corner) as u32,
        )
    };
    if hr < 0 {
        tracing::warn!(hr, "DwmSetWindowAttribute(CornerPreference) failed");
    }
}

fn hwnd_from_window(window: &Window) -> Option<HWND> {
    let handle = window.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get() as HWND),
        _ => None,
    }
}

/// Last-resort error UI when the process has no console (release
/// `windows_subsystem = "windows"`). Debug builds keep a console and
/// skip this — `eprintln!` / tracing stay visible there. Gated like both
/// callers (`event_loop::report_fatal`, `panic_hook::show_windows_box`).
#[cfg(not(debug_assertions))]
pub(crate) fn fatal_message_box(message: &str) {
    message_box(message, true);
}

/// Message box without an owner window: errors and the `--help` text of a
/// launch (MG-7, `launch::report`) on release builds, which have no console.
#[cfg(not(debug_assertions))]
pub(crate) fn message_box(message: &str, error: bool) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MB_TASKMODAL, MB_TOPMOST,
        MessageBoxW,
    };

    let title: Vec<u16> = "VectRE".encode_utf16().chain(std::iter::once(0)).collect();
    let body: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    let icon = if error { MB_ICONERROR } else { MB_ICONINFORMATION };
    // SAFETY: both buffers are NUL-terminated UTF-16 and live for the call;
    // a null HWND is the documented "no owner" form.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | icon | MB_SETFOREGROUND | MB_TASKMODAL | MB_TOPMOST,
        );
    }
}
