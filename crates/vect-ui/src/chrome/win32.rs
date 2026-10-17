//! Окно сообщения Windows без окна-владельца — последний способ сказать
//! об ошибке, когда у процесса нет консоли (release,
//! `windows_subsystem = "windows"`). Тень, тёмный режим и скругление окна
//! DWM (раньше — здесь же) ставит хост (`egui_host::ChromeConfig`, HOST-1).

#![cfg(windows)]
#![allow(unsafe_code)]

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
