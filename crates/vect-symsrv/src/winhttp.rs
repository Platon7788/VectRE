//! `GET` через WinHTTP системы: её прокси (`AUTOMATIC_PROXY`), её хранилище
//! сертификатов, её перенаправления. Ответ читается в память до потолка.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetTimeouts,
};

use crate::Server;

/// Без имени пользователя и проекта: только что это за клиент.
const AGENT: &str = "VectRE-symbols/1";
const RESOLVE_MS: i32 = 10_000;
const CONNECT_MS: i32 = 10_000;
const SEND_MS: i32 = 20_000;
const RECEIVE_MS: i32 = 60_000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Ручка WinHTTP, закрываемая при выходе из области.
struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void, what: &str) -> Result<Self, String> {
        if raw.is_null() { Err(format!("{what}: {}", last_error())) } else { Ok(Self(raw)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: ручка получена от WinHTTP и закрывается один раз.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

fn check(ok: i32, what: &str) -> Result<(), String> {
    if ok == 0 { Err(format!("{what}: {}", last_error())) } else { Ok(()) }
}

/// Тело ответа на `GET path` к `server`; не 200 — ошибка со статусом.
pub(crate) fn get(server: &Server, path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let agent = wide(AGENT);
    let host = wide(&server.host);
    let verb = wide("GET");
    let object = wide(path);
    // SAFETY: строки живут до конца функции и оканчиваются нулём; ручки
    // закрывает `Handle` в обратном порядке создания.
    unsafe {
        let session = Handle::new(
            WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0),
            "WinHttpOpen",
        )?;
        check(
            WinHttpSetTimeouts(session.0, RESOLVE_MS, CONNECT_MS, SEND_MS, RECEIVE_MS),
            "WinHttpSetTimeouts",
        )?;
        let connect =
            Handle::new(WinHttpConnect(session.0, host.as_ptr(), server.port, 0), "connect")?;
        let flags = if server.secure { WINHTTP_FLAG_SECURE } else { 0 };
        let request = Handle::new(
            WinHttpOpenRequest(
                connect.0,
                verb.as_ptr(),
                object.as_ptr(),
                null(),
                null(),
                null(),
                flags,
            ),
            "request",
        )?;
        check(WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0), "send")?;
        check(WinHttpReceiveResponse(request.0, null_mut()), "response")?;
        let mut status = 0u32;
        let mut len = 4u32;
        check(
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&raw mut status).cast(),
                &raw mut len,
                null_mut(),
            ),
            "status",
        )?;
        if status != 200 {
            return Err(format!("HTTP {status}"));
        }
        let mut body = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            let want = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            check(
                WinHttpReadData(request.0, chunk.as_mut_ptr().cast(), want, &raw mut read),
                "read",
            )?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() as u64 > cap {
                return Err(format!("larger than {cap} bytes"));
            }
        }
        Ok(body)
    }
}
