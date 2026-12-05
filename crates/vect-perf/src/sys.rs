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

/// Куда ведёт имя DOS (`D:`) в таблице имён системы (`\Device\HarddiskVolume3`);
/// сам том не трогается — отключённый сетевой диск не ждёт.
pub(crate) fn dos_device(name: &str) -> Option<String> {
    imp::dos_device(name)
}

/// Windows считает диск `D:` диском этой машины, а не сетевым.
pub(crate) fn is_own_disk(drive: &str) -> bool {
    imp::is_own_disk(drive)
}

/// См. [`crate::LocalTime::now`].
pub(crate) fn local_time() -> Option<crate::LocalTime> {
    imp::local_time()
}

/// См. [`crate::own_libraries_only`].
pub(crate) fn own_libraries_only() {
    imp::own_libraries_only();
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

    pub(crate) fn local_time() -> Option<crate::LocalTime> {
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;

        let mut t = windows_sys::Win32::Foundation::SYSTEMTIME::default();
        // SAFETY: единственный указатель — на живую локальную структуру.
        unsafe { GetLocalTime(&mut t) };
        Some(crate::LocalTime {
            year: t.wYear,
            month: t.wMonth,
            day: t.wDay,
            hour: t.wHour,
            minute: t.wMinute,
            second: t.wSecond,
        })
    }

    pub(crate) fn own_libraries_only() {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, SetDefaultDllDirectories,
        };
        // SAFETY: без указателей; флаг — один из названных в документации.
        let ok = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) };
        assert!(ok != 0, "Windows did not restrict the DLL search");
    }

    /// Windows загрузила библиотеку `name` по имени.
    #[cfg(test)]
    pub(crate) fn loads(name: &str) -> bool {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: строка кончается нулём; тест грузит копию системной библиотеки.
        let module = unsafe { LoadLibraryW(name.as_ptr()) };
        // SAFETY: дескриптор только что загруженной библиотеки.
        !module.is_null() && unsafe { FreeLibrary(module) } != 0
    }

    pub(crate) fn is_own_disk(drive: &str) -> bool {
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

        let root: Vec<u16> = drive.encode_utf16().chain([u16::from(b'\\'), 0]).collect();
        // SAFETY: строка кончается нулём и живёт до конца вызова.
        let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
        // Съёмный, постоянный, CD, в памяти; 4 — сетевой.
        matches!(kind, 2 | 3 | 5 | 6)
    }

    pub(crate) fn dos_device(name: &str) -> Option<String> {
        use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut target = [0u16; 1024];
        // SAFETY: `name` кончается нулём; `target` — буфер названной длины.
        let len =
            unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        // Первая строка — нынешнее назначение, дальше прежние.
        let first = target.get(..len as usize)?.split(|&c| c == 0).next()?;
        (!first.is_empty()).then(|| String::from_utf16_lossy(first))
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

    pub(crate) fn local_time() -> Option<crate::LocalTime> {
        None
    }

    pub(crate) fn disk_space(_: &std::path::Path) -> Option<(u64, u64)> {
        None
    }

    pub(crate) fn own_libraries_only() {}

    pub(crate) fn dos_device(_: &str) -> Option<String> {
        None
    }

    pub(crate) fn is_own_disk(_: &str) -> bool {
        false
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

    /// В текущей папке лежит библиотека с нужным именем: её прислали с образцом.
    #[test]
    fn a_library_in_the_current_folder_is_not_loaded_by_name() {
        const NAME: &str = "sys::tests::a_library_in_the_current_folder_is_not_loaded_by_name";
        crate::test_process::isolated(NAME, "VECT_PLANTED_LIBRARY_CHILD", || {
            let dir = std::env::temp_dir().join(format!("vect-planted-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("folder");
            let system = std::env::var_os("SystemRoot").expect("SystemRoot");
            let real = std::path::Path::new(&system).join("System32/version.dll");
            std::fs::copy(real, dir.join("vectre-planted.dll")).expect("a harmless library");
            std::env::set_current_dir(&dir).expect("current folder");
            let before = imp::loads("vectre-planted.dll");
            crate::own_libraries_only();
            let after = imp::loads("vectre-planted.dll");
            let system = imp::loads("d3dcompiler_47.dll");
            std::env::set_current_dir(std::env::temp_dir()).expect("leave the folder");
            std::fs::remove_dir_all(&dir).expect("cleanup");
            assert!(before, "Windows looks in the current folder unless told otherwise");
            assert!(!after, "the library beside the sample was loaded");
            assert!(system, "the system's own libraries still load");
        });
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
