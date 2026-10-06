//! ОС для сторожа: объём RAM, Job Object с пределом памяти процесса (C6 —
//! защита машины), время создания процесса (живая ли крошка). Windows —
//! Win32; без фичи `measure` и вне Windows — отказ/`None`.

/// Физическая память машины, байт.
#[must_use]
pub fn physical_ram() -> Option<u64> {
    imp::physical_ram()
}

/// Поставить процесс в Job Object с пределом частной памяти `hard` байт
/// (`JOB_OBJECT_LIMIT_PROCESS_MEMORY`): выделение сверх него не проходит —
/// процесс падает, машина не исчерпывает commit. Дочерние процессы (браузер,
/// проводник, внешние инструменты) из задания выходят молча
/// (`SILENT_BREAKAWAY_OK`) — предел только наш. Повторный вызов двигает
/// предел того же задания.
///
/// # Errors
/// Текст отказа ОС (нет прав, политика, процесс уже в задании, которое
/// не допускает вложенного).
pub fn limit_process_memory(hard: u64) -> Result<(), String> {
    imp::limit_process_memory(hard)
}

/// Предел уже поставленного задания — новый потолок настройки; задания нет
/// — ничего.
pub(super) fn update_job_limit(hard: u64) {
    imp::update_job_limit(hard);
}

/// Время создания процесса `pid` (FILETIME, 100 нс) — `None`, если его нет
/// (или вне Windows / без фичи `measure`). Живой процесс отличается от
/// мёртвого с тем же pid по этому времени (крошки сторожа, файл
/// обнаружения GUI-хоста MCP).
#[must_use]
pub fn process_created(pid: u32) -> Option<u64> {
    imp::process_created(pid)
}

#[cfg(all(windows, feature = "measure"))]
#[allow(unsafe_code)]
mod imp {
    use std::sync::{Mutex, PoisonError};

    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Дескриптор задания процесса (держится до выхода: закрытый дескриптор
    /// без `KILL_ON_JOB_CLOSE` предел не снимает, но двигать его нечем).
    struct Job(HANDLE);
    // SAFETY: дескриптор объекта ядра; `SetInformationJobObject` по нему
    // потокобезопасен, доступ — под замком.
    unsafe impl Send for Job {}

    static JOB: Mutex<Option<Job>> = Mutex::new(None);

    pub(super) fn physical_ram() -> Option<u64> {
        let mut st =
            MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: живая структура с верным `dwLength`.
        let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
        (ok != 0).then_some(st.ullTotalPhys)
    }

    fn set_limit(job: HANDLE, hard: u64) -> Result<(), String> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_BREAKAWAY_OK
            | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        info.ProcessMemoryLimit = usize::try_from(hard).unwrap_or(usize::MAX);
        // SAFETY: `job` — живой дескриптор задания; структура — живая
        // локальная нужного класса и размера.
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!("SetInformationJobObject: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn limit_process_memory(hard: u64) -> Result<(), String> {
        let mut slot = JOB.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(job) = slot.as_ref() {
            return set_limit(job.0, hard);
        }
        // SAFETY: безымянное задание без атрибутов безопасности.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(format!("CreateJobObjectW: {}", std::io::Error::last_os_error()));
        }
        let assigned = set_limit(job, hard).and_then(|()| {
            // SAFETY: живые дескрипторы задания и (псевдо-) процесса.
            let ok = unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) };
            if ok == 0 {
                Err(format!("AssignProcessToJobObject: {}", std::io::Error::last_os_error()))
            } else {
                Ok(())
            }
        });
        match assigned {
            Ok(()) => {
                *slot = Some(Job(job));
                Ok(())
            }
            Err(e) => {
                // SAFETY: дескриптор наш, закрывается один раз.
                unsafe { CloseHandle(job) };
                Err(e)
            }
        }
    }

    pub(super) fn update_job_limit(hard: u64) {
        if let Some(job) = JOB.lock().unwrap_or_else(PoisonError::into_inner).as_ref()
            && let Err(err) = set_limit(job.0, hard)
        {
            tracing::warn!(%err, "Job Object memory limit not moved");
        }
    }

    pub(super) fn process_created(pid: u32) -> Option<u64> {
        // SAFETY: без указателей; нулевой дескриптор — процесса нет.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (z, z, z, z);
        // SAFETY: живой дескриптор с правом запроса; выходные — локальные.
        let ok = unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) };
        // SAFETY: дескриптор наш, закрывается один раз.
        unsafe { CloseHandle(h) };
        (ok != 0).then(|| (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
    }
}

#[cfg(not(all(windows, feature = "measure")))]
mod imp {
    pub(super) fn physical_ram() -> Option<u64> {
        None
    }

    pub(super) fn limit_process_memory(_: u64) -> Result<(), String> {
        Err("Job Object: not supported on this platform/build".into())
    }

    pub(super) fn update_job_limit(_: u64) {}

    pub(super) fn process_created(_: u32) -> Option<u64> {
        None
    }
}
