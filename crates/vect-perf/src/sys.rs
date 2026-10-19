//! Счётчики ОС для замера фазы: CPU потока и процесса, частные байты
//! процесса и их пик. Windows — Win32 (как замер RV-F4 / PR-6,
//! `vect-ui/src/app/cpu_cost.rs`); без фичи `measure` и вне Windows — `None`
//! (отчёт пишет `-`, а не ноль).
//!
//! Каждый вызов — один системный вызов без выделений; зовутся они на
//! границах фазы и из семплера пика раз в [`crate::meter::PEAK_SAMPLE`], не
//! на функцию.

use std::time::Duration;

/// Открытый дескриптор потока — для CPU потоков пула, в том числе уже
/// вышедших (дескриптор держит объект потока, `GetThreadTimes` отвечает и
/// после выхода).
pub(crate) struct ThreadHandle(imp::Raw);

impl ThreadHandle {
    /// Дескриптор текущего потока; `None` — ОС не дала (или замера нет).
    pub(crate) fn current() -> Option<Self> {
        imp::open_current_thread().map(Self)
    }

    /// Ядро + пользователь потока.
    pub(crate) fn cpu(&self) -> Option<Duration> {
        imp::thread_cpu(&self.0)
    }
}

impl Drop for ThreadHandle {
    fn drop(&mut self) {
        imp::close(&self.0);
    }
}

/// CPU текущего потока (ядро + пользователь).
pub(crate) fn current_thread_cpu() -> Option<Duration> {
    imp::current_thread_cpu()
}

/// CPU процесса — все потоки, и вышедшие.
pub(crate) fn process_cpu() -> Option<Duration> {
    imp::process_cpu()
}

/// Частные байты процесса сейчас (commit charge, `PrivateUsage`) и их пик
/// за жизнь процесса (`PeakPagefileUsage` — у Windows это тот же счётчик).
pub(crate) fn private_bytes() -> Option<(u64, u64)> {
    imp::private_bytes()
}

/// Свободное для текущего пользователя место на томе `path` и размер тома
/// (CAS-1: предел и запас кэша анализа).
pub(crate) fn disk_space(path: &std::path::Path) -> Option<(u64, u64)> {
    imp::disk_space(path)
}

#[cfg(all(windows, feature = "measure"))]
#[allow(unsafe_code)]
mod imp {
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, GetProcessTimes, GetThreadTimes,
        OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
    };

    /// Дескриптор потока. `HANDLE` — указатель, поэтому обёртка: объект ядра
    /// с правом запроса можно спрашивать с любого потока.
    pub(crate) struct Raw(HANDLE);

    // SAFETY: дескриптор объекта ядра — не память процесса; `GetThreadTimes`
    // и `CloseHandle` по нему потокобезопасны.
    unsafe impl Send for Raw {}
    // SAFETY: как у `Send` — через `&Raw` только запрос времени.
    unsafe impl Sync for Raw {}

    const ZERO: FILETIME = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };

    fn dur(t: FILETIME) -> Duration {
        // FILETIME — интервалы по 100 нс.
        let ticks = (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
        Duration::from_nanos(ticks.saturating_mul(100))
    }

    fn times(h: HANDLE, thread: bool) -> Option<Duration> {
        let (mut c, mut e, mut k, mut u) = (ZERO, ZERO, ZERO, ZERO);
        // SAFETY: `h` — живой дескриптор (псевдо- или открытый с правом
        // запроса); четыре выходных FILETIME — живые локальные.
        let ok = unsafe {
            if thread {
                GetThreadTimes(h, &mut c, &mut e, &mut k, &mut u)
            } else {
                GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u)
            }
        };
        (ok != 0).then(|| dur(k) + dur(u))
    }

    pub(crate) fn open_current_thread() -> Option<Raw> {
        // SAFETY: без указателей; нулевой дескриптор — отказ, проверен ниже.
        let h = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, GetCurrentThreadId()) };
        (!h.is_null()).then_some(Raw(h))
    }

    pub(crate) fn thread_cpu(h: &Raw) -> Option<Duration> {
        times(h.0, true)
    }

    pub(crate) fn close(h: &Raw) {
        // SAFETY: дескриптор наш (`open_current_thread`), закрывается один
        // раз — из `Drop` владельца.
        unsafe { CloseHandle(h.0) };
    }

    pub(crate) fn current_thread_cpu() -> Option<Duration> {
        // SAFETY: псевдо-дескриптор текущего потока, закрывать не нужно.
        times(unsafe { GetCurrentThread() }, true)
    }

    pub(crate) fn process_cpu() -> Option<Duration> {
        // SAFETY: псевдо-дескриптор текущего процесса.
        times(unsafe { GetCurrentProcess() }, false)
    }

    pub(crate) fn private_bytes() -> Option<(u64, u64)> {
        let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
            cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            ..Default::default()
        };
        // SAFETY: `pmc` — живая структура `_EX` с верным `cb`; функция
        // принимает её по указателю на базовую (так её и документирует
        // Win32), пишет не больше `cb` байт.
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&raw mut pmc).cast::<PROCESS_MEMORY_COUNTERS>(),
                pmc.cb,
            )
        };
        (ok != 0).then_some((pmc.PrivateUsage as u64, pmc.PeakPagefileUsage as u64))
    }

    pub(crate) fn disk_space(path: &std::path::Path) -> Option<(u64, u64)> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let (mut avail, mut total) = (0u64, 0u64);
        // SAFETY: `wide` — строка с нулём в конце, живёт до конца вызова;
        // два выходных указателя — на локальные `u64`, третий — null (API
        // его допускает).
        let ok = unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, std::ptr::null_mut())
        };
        (ok != 0).then_some((avail, total))
    }
}

#[cfg(not(all(windows, feature = "measure")))]
mod imp {
    use std::time::Duration;

    pub(crate) struct Raw;

    pub(crate) fn open_current_thread() -> Option<Raw> {
        None
    }

    pub(crate) fn thread_cpu(_: &Raw) -> Option<Duration> {
        None
    }

    pub(crate) fn close(_: &Raw) {}

    pub(crate) fn current_thread_cpu() -> Option<Duration> {
        None
    }

    pub(crate) fn process_cpu() -> Option<Duration> {
        None
    }

    pub(crate) fn private_bytes() -> Option<(u64, u64)> {
        None
    }

    pub(crate) fn disk_space(_: &std::path::Path) -> Option<(u64, u64)> {
        None
    }
}

#[cfg(all(test, windows, feature = "measure"))]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_busy_thread_and_the_process_show_cpu() {
        let before = current_thread_cpu().expect("thread cpu");
        let t = std::time::Instant::now();
        let mut x = 0u64;
        while t.elapsed() < Duration::from_millis(60) {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
        }
        let after = current_thread_cpu().expect("thread cpu");
        // 60 мс вращения: хоть сколько-то CPU (тик Windows — 15,6 мс).
        assert!(after > before, "{before:?} → {after:?}");
        assert!(process_cpu().expect("process cpu") >= after);
        let h = ThreadHandle::current().expect("handle");
        assert!(h.cpu().expect("handle cpu") >= after);
    }

    #[test]
    fn private_bytes_grow_with_a_committed_block_and_the_peak_is_not_below() {
        const NAME: &str =
            "sys::tests::private_bytes_grow_with_a_committed_block_and_the_peak_is_not_below";
        const CHILD: &str = "VECT_PRIVATE_BYTES_ORACLE_CHILD";
        crate::test_process::isolated(NAME, CHILD, committed_block_oracle);
    }

    fn committed_block_oracle() {
        let (before, _) = private_bytes().expect("counters");
        with_committed_block(64 << 20, || {
            let (during, peak) = private_bytes().expect("counters");
            assert!(during >= before + (48 << 20), "{before} → {during}");
            assert!(peak >= during);
        });
    }

    /// Vec может повторно занять уже committed-страницы кучи, поэтому для
    /// проверки прироста commit нужен новый регион ОС, независимо от аллокатора.
    #[allow(unsafe_code)]
    pub(crate) fn with_committed_block(bytes: usize, oracle: impl FnOnce()) {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        };
        struct Committed(std::ptr::NonNull<std::ffi::c_void>);
        impl Drop for Committed {
            fn drop(&mut self) {
                // SAFETY: указатель — начало нашего живого региона VirtualAlloc;
                // единственный владелец освобождает весь регион, размер MEM_RELEASE — 0.
                // Без assert в Drop: cleanup не создаёт второй panic при отказе oracle.
                let _ = unsafe { VirtualFree(self.0.as_ptr(), 0, MEM_RELEASE) };
            }
        }
        assert!(bytes > 0);
        // SAFETY: адрес выбирает ОС; резервируем и commit-им новый регион bytes
        // с правом записи. Нулевой результат проверяется до любого обращения.
        let ptr = unsafe {
            VirtualAlloc(std::ptr::null(), bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
        };
        let block = Committed(std::ptr::NonNull::new(ptr).expect("dedicated OS commit"));
        // SAFETY: регион выше доступен для записи на все bytes байт; владелец
        // жив до измерения, иных ссылок или пользователей этого региона нет.
        unsafe { std::ptr::write_bytes(block.0.as_ptr().cast::<u8>(), 1, bytes) };
        oracle();
        drop(block);
    }
}
