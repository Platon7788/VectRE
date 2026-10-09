//! Живые байты кучи процесса — для замеров (MEM-2, сценарий INV-2):
//! частные байты (`PrivateUsage`) держат и освобождённые страницы кучи, а
//! «сколько памяти держат данные» — это выделенное в куче процесса сейчас.
//!
//! Windows: `HeapSummary` кучи процесса (`cbAllocated`) — туда выделяет
//! `std::alloc::System`, и под учётом `prof-alloc` (GUI) тоже. Без фичи
//! `measure` и вне Windows — `None`.

/// Байты, выделенные в куче процесса сейчас (`HEAP_SUMMARY::cbAllocated`)
/// и закоммиченные ею (`cbCommitted`).
#[must_use]
pub fn heap_bytes() -> Option<(u64, u64)> {
    // MCP-1 (7e): под пробным `mimalloc` куча процесса пуста — живые байты
    // считает обёртка, закоммиченное — статистика `mimalloc`.
    #[cfg(feature = "mimalloc-trial")]
    return Some(crate::trial_alloc::heap_bytes());
    #[cfg(not(feature = "mimalloc-trial"))]
    imp::heap_bytes()
}

#[cfg(all(windows, feature = "measure"))]
#[allow(unsafe_code)]
// MCP-1 (7e): под пробным `mimalloc` куча процесса не спрашивается.
#[cfg_attr(feature = "mimalloc-trial", allow(dead_code))]
mod imp {
    use windows_sys::Win32::System::Memory::{GetProcessHeap, HEAP_SUMMARY, HeapSummary};

    pub(super) fn heap_bytes() -> Option<(u64, u64)> {
        let mut s = HEAP_SUMMARY { cb: size_of::<HEAP_SUMMARY>() as u32, ..Default::default() };
        // SAFETY: куча процесса живёт, пока жив процесс; `s` — живая
        // структура с верным `cb`, функция пишет не больше неё.
        let ok = unsafe { HeapSummary(GetProcessHeap(), 0, &raw mut s) };
        (ok != 0).then_some((s.cbAllocated as u64, s.cbCommitted as u64))
    }
}

#[cfg(not(all(windows, feature = "measure")))]
mod imp {
    pub(super) fn heap_bytes() -> Option<(u64, u64)> {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_heap_grows_by_what_is_allocated() {
        if super::heap_bytes().is_none() {
            return;
        }
        crate::test_process::isolated(
            "live_heap::tests::the_heap_grows_by_what_is_allocated",
            "VECT_LIVE_HEAP_ORACLE_CHILD",
            || {
                let (before, _) = super::heap_bytes().expect("heap summary");
                let block = std::hint::black_box(vec![1u8; 64 << 20]);
                let (during, _) = super::heap_bytes().expect("heap summary");
                assert!(during >= before + (60 << 20), "{before} -> {during}");
                drop(std::hint::black_box(block));
                let (after, _) = super::heap_bytes().expect("heap summary");
                assert!(during >= after + (60 << 20), "drop: {during} -> {after}");
            },
        );
    }
}
