//! MCP-1 (остаток 7e, дизайн 2026-10-05 §3.2 м2): пробный `mimalloc` для
//! замеров `agent_load` (GUI-хост) и `headless_load` (`vectre-mcp`).
//!
//! MEM-2 измерил фрагментацию кучи процесса (`HeapSummary`): GUI-хост после
//! 8 агентов — 33 % закоммиченного свободно внутри кучи, `vectre-mcp` —
//! 20 %; порог дизайна — 15 %. Проба: тот же сценарий с `mimalloc` под той
//! же обёрткой учёта (`prof-alloc` у GUI). Живые байты считает обёртка
//! [`Counting`] (у `mimalloc` нет `HeapSummary`), закоммиченное аллокатором
//! — статистика `mimalloc` (`mi_stats_get_json`, `committed.current`).
//! Решение и числа — checkpoint «MCP-1». Только фича `mimalloc-trial`:
//! сборки пользователя её не видят.

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicU64, Ordering};

/// Живые байты, выделенные через [`Counting`].
static LIVE: AtomicU64 = AtomicU64::new(0);

/// Обёртка аллокатора `A`, считающая живые байты (размер из `Layout`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Counting<A>(pub A);

// SAFETY: каждый метод передаёт вызов `A` с теми же аргументами и лишь
// считает размер; контракт `GlobalAlloc` держит `A`.
#[allow(unsafe_code)]
unsafe impl<A: GlobalAlloc> GlobalAlloc for Counting<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: контракт вызывающего передаётся `A` как есть.
        let p = unsafe { self.0.alloc(layout) };
        if !p.is_null() {
            LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: см. `alloc`.
        let p = unsafe { self.0.alloc_zeroed(layout) };
        if !p.is_null() {
            LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: см. `alloc`.
        unsafe { self.0.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: см. `alloc`.
        let p = unsafe { self.0.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE.fetch_add(new_size as u64, Ordering::Relaxed);
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }
}

/// Пробный аллокатор: `mimalloc` со счётом живых байт.
pub type TrialAlloc = Counting<mimalloc::MiMalloc>;

/// Значение для `#[global_allocator]` (или внутрь `prof-alloc`).
pub const TRIAL_ALLOC: TrialAlloc = Counting(mimalloc::MiMalloc);

/// `(живые байты, закоммичено mimalloc)`; второе — `0`, если статистика
/// `mimalloc` его не дала.
#[must_use]
pub fn heap_bytes() -> (u64, u64) {
    (LIVE.load(Ordering::Relaxed), committed().unwrap_or(0))
}

/// `committed.current` из `mi_stats_get_json`.
#[allow(unsafe_code)]
fn committed() -> Option<u64> {
    let mut buf = vec![0u8; 64 << 10];
    // SAFETY: буфер живой, размер — его длина; функция пишет в него строку
    // с нулём в конце и возвращает его же (или NULL при нехватке места).
    let p = unsafe {
        libmimalloc_sys::mi_stats_get_json(buf.len(), buf.as_mut_ptr().cast::<std::ffi::c_char>())
    };
    if p.is_null() {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0)?;
    let json = std::str::from_utf8(&buf[..end]).ok()?;
    let at = json.find("\"committed\"")?;
    let tail = &json[at..];
    let cur = tail.find("\"current\"")?;
    let digits: String = tail[cur + 9..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}
