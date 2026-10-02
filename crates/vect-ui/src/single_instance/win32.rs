//! Windows: именованный мьютекс `Local\<ключ>` (сессия пользователя) и
//! именованный канал `\\.\pipe\<ключ>.<сессия>` (имена каналов — на всю
//! машину, поэтому сессия в имени).
//!
//! Оба объекта — с дескриптором безопасности «владелец и единственный
//! допущенный — SID текущего пользователя» (`O:<sid>D:P(A;;GA;;;<sid>)`):
//! другой пользователь (даже в той же сессии, `runas`) не откроет ни
//! мьютекс, ни канал. Канал — `PIPE_REJECT_REMOTE_CLIENTS` (только эта
//! машина), первый экземпляр канала — `FILE_FLAG_FIRST_PIPE_INSTANCE` (имя не
//! перехвачено заранее). Клиент открывает канал с уровнем олицетворения
//! `SecurityIdentification` и проверяет, что владелец канала — тот же SID:
//! пути не уходят чужому процессу, `AllowSetForegroundWindow` — тоже.
//!
//! Ввод-вывод — `std::fs::File` над дескриптором канала; `unsafe` — только
//! вызовы Win32 ниже, каждый с SAFETY.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
};
use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

use super::{InstanceName, MAX_MESSAGE, POLL, ReadSome, cancelled};

/// Экземпляров канала одновременно: принятый + ждущий следующего, с запасом.
const MAX_INSTANCES: u32 = 4;

/// SID пользователя процесса строкой (`S-1-5-21-…`) — метка имени.
pub(super) fn user_tag() -> io::Result<String> {
    user_sid().map(str::to_owned)
}

fn user_sid() -> io::Result<&'static str> {
    static SID: OnceLock<Result<String, (io::ErrorKind, String)>> = OnceLock::new();
    SID.get_or_init(|| query_user_sid().map_err(|e| (e.kind(), e.to_string())))
        .as_deref()
        .map_err(|(kind, msg)| io::Error::new(*kind, msg.clone()))
}

fn query_user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: псевдодескриптор текущего процесса; `token` — место для
    // выходного дескриптора, живёт весь вызов.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: успешный `OpenProcessToken` вернул собственный дескриптор.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut len = 0u32;
    // SAFETY: запрос размера: пустой буфер нулевой длины, `len` — выход.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenUser, std::ptr::null_mut(), 0, &mut len)
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64` — выравнивание `TOKEN_USER` (указатель внутри).
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: буфер не короче `len` байт и выровнен под `TOKEN_USER`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: система записала в начало буфера `TOKEN_USER`; SID, на который
    // он указывает, лежит в том же буфере и живёт, пока жив `buf`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    sid_to_string(sid)
}

fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` — действительный SID вызывающего; `text` — выход,
    // освобождается `LocalFree` ниже.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: система вернула строку, завершённую нулём.
    let s = unsafe { wide_to_string(text) };
    // SAFETY: строка выделена `LocalAlloc` системой и больше не читается.
    unsafe { LocalFree(text as HLOCAL) };
    Ok(s)
}

/// # Safety
/// `p` — строка UTF-16, завершённая нулём.
unsafe fn wide_to_string(p: *const u16) -> String {
    let mut len = 0;
    // SAFETY: по контракту функции строка завершена нулём.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` элементов до нуля прочитаны выше.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Дескриптор безопасности «только текущий пользователь».
struct UserOnly(PSECURITY_DESCRIPTOR);

// SAFETY: дескриптор — неизменяемый блок `LocalAlloc`, читается системой.
unsafe impl Send for UserOnly {}

impl UserOnly {
    fn new() -> io::Result<Self> {
        let sid = user_sid()?;
        let sddl = wide(&format!("O:{sid}D:P(A;;GA;;;{sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` завершена нулём и живёт весь вызов; `sd` — выход,
        // освобождается в `Drop`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for UserOnly {
    fn drop(&mut self) {
        // SAFETY: блок выделен системой в `new` и больше не используется.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

fn session_id() -> io::Result<u32> {
    let mut session = 0u32;
    // SAFETY: `session` — выход на время вызова.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(session)
}

fn pipe_name(name: &InstanceName) -> io::Result<String> {
    Ok(format!(r"\\.\pipe\{}.{}", name.key(), session_id()?))
}

/// Замок: открытый дескриптор именованного мьютекса. Объект живёт, пока
/// открыт хоть один дескриптор; ядро закрывает их и при падении процесса.
pub(super) struct Lock {
    _mutex: OwnedHandle,
}

pub(super) fn try_lock(name: &InstanceName) -> io::Result<Option<Lock>> {
    let sd = UserOnly::new()?;
    let sa = sd.attributes();
    let wname = wide(&format!(r"Local\{}", name.key()));
    // SAFETY: `sa` и `wname` живут весь вызов; без начального владения.
    let handle = unsafe { CreateMutexW(&sa, 0, wname.as_ptr()) };
    // До любого другого вызова: `ERROR_ALREADY_EXISTS` при успехе.
    let err = io::Error::last_os_error();
    if handle.is_null() {
        return Err(err);
    }
    // SAFETY: успешный `CreateMutexW` вернул собственный дескриптор.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    if err.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
        return Ok(None);
    }
    Ok(Some(Lock { _mutex: handle }))
}

fn create_instance(pipe: &[u16], sd: &UserOnly, first: bool) -> io::Result<OwnedHandle> {
    let sa = sd.attributes();
    let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: имя завершено нулём, `sa` живёт весь вызов.
    let handle = unsafe {
        CreateNamedPipeW(
            pipe.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_INSTANCES,
            MAX_MESSAGE as u32,
            MAX_MESSAGE as u32,
            0,
            &sa,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: успешный `CreateNamedPipeW` вернул собственный дескриптор.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Канал первого: всегда есть один неподключённый экземпляр.
pub(super) struct Server {
    pipe: Vec<u16>,
    sd: UserOnly,
    pending: OwnedHandle,
}

impl Server {
    pub(super) fn bind(name: &InstanceName) -> io::Result<Self> {
        let pipe = wide(&pipe_name(name)?);
        let sd = UserOnly::new()?;
        let pending = create_instance(&pipe, &sd, true)?;
        Ok(Self { pipe, sd, pending })
    }

    /// Ждать клиента; следующий экземпляр создаётся до разбора принятого —
    /// окна «канала нет» между клиентами нет.
    pub(super) fn accept(&mut self) -> io::Result<Conn> {
        // SAFETY: `pending` — наш экземпляр канала в синхронном режиме, без
        // OVERLAPPED.
        let ok = unsafe { ConnectNamedPipe(self.pending.as_raw_handle(), std::ptr::null_mut()) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error().map(|c| c as u32) {
                // Клиент подключился до вызова — норма; ушёл до вызова —
                // чтение увидит конец.
                Some(ERROR_PIPE_CONNECTED | ERROR_NO_DATA) => {}
                _ => return Err(err),
            }
        }
        let next = create_instance(&self.pipe, &self.sd, false)?;
        let conn = std::mem::replace(&mut self.pending, next);
        Ok(Conn(File::from(conn)))
    }
}

/// Разбудить приём своим подключением (остановка слушателя).
pub(super) fn wake(name: &InstanceName) {
    if let Ok(pipe) = pipe_name(name) {
        drop(open_pipe(&pipe));
    }
}

fn open_pipe(pipe: &str) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(pipe)
}

/// Подключиться к первому. `None` — канала нет или все экземпляры заняты
/// (повторить).
pub(super) fn connect(name: &InstanceName) -> io::Result<Option<ClientConn>> {
    let file = match open_pipe(&pipe_name(name)?) {
        Ok(f) => f,
        Err(e)
            if matches!(
                e.raw_os_error().map(|c| c as u32),
                Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    check_owner(&file)?;
    Ok(Some(ClientConn(Conn(file))))
}

/// Владелец канала — этот же пользователь (дескриптор первого ставит его
/// явно); иначе канал создан чужим процессом.
fn check_owner(file: &File) -> io::Result<()> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: дескриптор открыт с GENERIC_READ (в нём READ_CONTROL);
    // `owner` указывает внутрь `sd`, который освобождается ниже.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let owner_sid = sid_to_string(owner);
    // SAFETY: блок выделен системой; `owner` после этого не читается.
    unsafe { LocalFree(sd as HLOCAL) };
    if owner_sid? != user_sid()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the VectRE instance channel belongs to another user",
        ));
    }
    Ok(())
}

/// Принятое подключение (сторона первого).
pub(super) struct Conn(File);

impl Conn {
    pub(super) fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)
    }
}

impl ReadSome for Conn {
    /// Синхронный канал не знает сроков: `PeekNamedPipe` до появления
    /// данных, затем `read` ровно того, что есть.
    fn read_some(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<usize> {
        loop {
            let mut avail = 0u32;
            // SAFETY: дескриптор канала жив; буфер не нужен — только счёт.
            let ok = unsafe {
                PeekNamedPipe(
                    self.0.as_raw_handle(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut avail,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                return match err.raw_os_error().map(|c| c as u32) {
                    Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA) => Ok(0),
                    _ => Err(err),
                };
            }
            if avail > 0 {
                let n = buf.len().min(avail as usize);
                return self.0.read(&mut buf[..n]);
            }
            if cancelled(cancel) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            std::thread::sleep(POLL);
        }
    }
}

/// Подключение второго.
pub(super) struct ClientConn(Conn);

impl ClientConn {
    pub(super) fn server_pid(&self) -> Option<u32> {
        let mut pid = 0u32;
        // SAFETY: дескриптор канала жив; `pid` — выход.
        let ok = unsafe { GetNamedPipeServerProcessId(self.0.0.as_raw_handle(), &mut pid) };
        (ok != 0).then_some(pid)
    }

    /// Право вывести окно вперёд — первому: у процесса, запущенного
    /// пользователем, оно есть, у фонового первого — нет.
    pub(super) fn allow_foreground(&self) {
        if let Some(pid) = self.server_pid() {
            // SAFETY: простой вызов с идентификатором процесса.
            if unsafe { AllowSetForegroundWindow(pid) } == 0 {
                tracing::debug!("AllowSetForegroundWindow({pid}): {}", io::Error::last_os_error());
            }
        }
    }

    pub(super) fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)
    }
}

impl ReadSome for ClientConn {
    fn read_some(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<usize> {
        self.0.read_some(buf, deadline, cancel)
    }
}
