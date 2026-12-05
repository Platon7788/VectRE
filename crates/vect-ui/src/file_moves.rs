//! Файл проекта меняет место: переименование без замены и корзина Windows.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

/// Сколько ждать оболочку: писатель проекта стоит всё это время. Корзина —
/// переименование на том же томе; запас — на раскрутку диска.
const SHELL_WAIT: Duration = Duration::from_secs(15);

/// Переименовать файл `from` в `to`, **не заменяя** существующий `to`
/// (RV-H 12): занято — [`std::io::ErrorKind::AlreadyExists`], оба файла
/// как были. Проверка и переименование — одна операция ФС, без окна между
/// «`to` свободен» и записью (`std::fs::rename` на Windows —
/// `MoveFileExW` с `MOVEFILE_REPLACE_EXISTING`, на Unix — `rename(2)`:
/// оба молча заменяют цель).
///
/// Windows — `MoveFileExW` без `MOVEFILE_REPLACE_EXISTING`; Unix — жёсткая
/// ссылка (`link(2)` не заменяет цель) и удаление старого имени.
///
/// # Errors
/// Цель существует, нет исходного файла, нет прав, другой том.
pub(crate) fn rename_no_clobber(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32::move_no_replace(from, to)
    }
    #[cfg(not(windows))]
    {
        std::fs::hard_link(from, to)?;
        if let Err(e) = std::fs::remove_file(from) {
            // Старое имя осталось — снять новое, чтобы не было двух.
            let _ = std::fs::remove_file(to);
            return Err(e);
        }
        Ok(())
    }
}

/// Отправить файл в корзину Windows, откуда его можно вернуть. Не вышло — отказ
/// с причиной, и файл на месте: **безвозвратного удаления не бывает**.
///
/// Обычный путь (`IFileOperation` с `FOF_ALLOWUNDO`) этого не обещает: файл
/// больше корзины он удаляет насовсем и отвечает успехом, с
/// `FOF_WANTNUKEWARNING` — спрашивает пользователя (проверено на Windows 11
/// 26300, 2026-12-03). [`RecycleItem`] — сам шаг «в корзину», без замены
/// удалением: корзина выключена, мала или её нет — ошибка.
///
/// Чужой процесс, держащий файл с правом на удаление (так открывает redb),
/// корзине не мешает: он пишет дальше в тот же файл, уже в корзине.
///
/// В тестах — `bin_double`: корзина владельца не трогается.
///
/// [`RecycleItem`]: https://learn.microsoft.com/windows/win32/api/shobjidl_core/nf-shobjidl_core-itransfersource-recycleitem
///
/// # Errors
/// Почему файл не ушёл в корзину.
pub(crate) fn recycle(path: &Path) -> Result<(), String> {
    recycle_within(path, SHELL_WAIT)
}

fn recycle_within(path: &Path, wait: Duration) -> Result<(), String> {
    #[cfg(test)]
    let bin = bin_double::recycle;
    #[cfg(not(test))]
    let bin = windows_bin;
    let (tx, rx) = mpsc::channel();
    let file = path.to_path_buf();
    // Свой поток: оболочка может не ответить, а апартамента COM у писателя нет.
    std::thread::Builder::new()
        .name("vect-ui-recycle".to_owned())
        .spawn(move || tx.send(bin(&file)))
        .map_err(|e| e.to_string())?;
    match rx.recv_timeout(wait) {
        Ok(done) => done?,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return Err(format!(
                "Windows did not answer in {} s; the file may still go to the Recycle Bin",
                wait.as_secs()
            ));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err("the Recycle Bin call panicked".to_owned());
        }
    }
    // Среди кодов успеха есть «пропущено» и «отложено»: решает сам файл.
    match path.try_exists() {
        Ok(false) => Ok(()),
        _ => Err("Windows reported success, but the file is still there".to_owned()),
    }
}

/// Звать с потока без апартамента COM.
#[cfg(windows)]
fn windows_bin(path: &Path) -> Result<(), String> {
    // Разбор имён оболочки не понимает `/` и `\\?\`.
    let full = std::path::absolute(path).map_err(|e| e.to_string())?;
    win32::recycle(&vect_project::strip_verbatim_disk(full))
}

#[cfg(not(windows))]
fn windows_bin(_: &Path) -> Result<(), String> {
    Err("there is no Recycle Bin on this system".to_owned())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win32 {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        BHID_Transfer, COPYENGINE_E_RECYCLE_BIN_NOT_FOUND, COPYENGINE_E_RECYCLE_FORCE_NUKE,
        COPYENGINE_E_RECYCLE_PATH_TOO_LONG, COPYENGINE_E_RECYCLE_SIZE_TOO_BIG,
        COPYENGINE_E_SHARING_VIOLATION_SRC, IShellItem, ITransferSource,
        SHCreateItemFromParsingName,
    };
    use windows::core::HSTRING;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    pub fn move_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
        // `std::path::absolute` + `\\?\` не нужен: пути проектов — обычные
        // полные пути; длинный путь вернёт ошибку ОС, а не заменит файл.
        let wide = |p: &Path| -> Vec<u16> {
            p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
        };
        let (f, t) = (wide(from), wide(to));
        // SAFETY: `f` и `t` — UTF-16 строки с завершающим нулём, живые на время
        // вызова; `MoveFileExW` их только читает.
        let ok = unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Файл `path` — в корзину его тома; только с потока без апартамента COM.
    pub fn recycle(path: &Path) -> Result<(), String> {
        // SAFETY: обычные вызовы COM; объекты (и объект ошибки) живут в замыканиях
        // и уходят до `CoUninitialize`, который парен удавшемуся `CoInitializeEx`.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
                .ok()
                .map_err(|e| e.to_string())?;
            let done = (|| {
                let name = HSTRING::from(path);
                let item: IShellItem = SHCreateItemFromParsingName(&name, None)?;
                let folder: ITransferSource =
                    item.GetParent()?.BindToHandler(None, &BHID_Transfer)?;
                folder.RecycleItem(&item, None::<&IShellItem>, 0).map(drop)
            })()
            .or_else(refusal);
            CoUninitialize();
            done
        }
    }

    /// Почему корзина не взяла файл. Код успеха — вызов удался, но не назвал
    /// элемент корзины: ушёл ли файл, проверит вызывающий.
    fn refusal(e: windows::core::Error) -> Result<(), String> {
        let why = match e.code() {
            code if code.is_ok() => return Ok(()),
            COPYENGINE_E_RECYCLE_BIN_NOT_FOUND => {
                "there is no Recycle Bin for this location (a network share, a removable or \
                 substituted drive)"
            }
            COPYENGINE_E_RECYCLE_FORCE_NUKE => "the Recycle Bin is turned off for this drive",
            COPYENGINE_E_RECYCLE_SIZE_TOO_BIG => {
                "the file is larger than the Recycle Bin of this drive may hold"
            }
            COPYENGINE_E_RECYCLE_PATH_TOO_LONG => "its path is too long for the Recycle Bin",
            COPYENGINE_E_SHARING_VIOLATION_SRC => "another program holds the file",
            code => {
                return Err(format!(
                    "the Recycle Bin did not take it: {} ({:#010x})",
                    e.message(),
                    code.0
                ));
            }
        };
        Err(why.to_owned())
    }
}

/// Корзина тестов: файл уходит с диска, байты остаются здесь.
#[cfg(test)]
pub(crate) mod bin_double {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    #[derive(Clone, PartialEq)]
    pub enum Entry {
        /// Файл в корзине.
        Taken(Vec<u8>),
        /// Корзина этот файл не возьмёт.
        Refuses,
        /// «Успех», а файл на месте.
        OnlySaysSo,
        /// Оболочка не отвечает.
        Hangs,
    }

    static BIN: Mutex<Option<HashMap<PathBuf, Entry>>> = Mutex::new(None);

    fn with<T>(f: impl FnOnce(&mut HashMap<PathBuf, Entry>) -> T) -> T {
        f(BIN.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert_default())
    }

    pub fn recycle(path: &Path) -> Result<(), String> {
        match with(|bin| bin.get(path).cloned()) {
            Some(Entry::Refuses) => return Err("no Recycle Bin here".to_owned()),
            Some(Entry::OnlySaysSo) => return Ok(()),
            Some(Entry::Hangs) => std::thread::sleep(std::time::Duration::from_secs(5)),
            Some(Entry::Taken(_)) | None => {}
        }
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
        with(|bin| bin.insert(path.to_path_buf(), Entry::Taken(bytes)));
        Ok(())
    }

    /// Как корзина поведёт себя с файлом `path`.
    pub fn expect(path: &Path, entry: Entry) {
        with(|bin| bin.insert(path.to_path_buf(), entry));
    }

    /// Вернуть файл из корзины на место, как это сделал бы пользователь.
    pub fn restore(path: &Path) {
        let Some(Entry::Taken(bytes)) = with(|bin| bin.remove(path)) else {
            panic!("{} is not in the bin", path.display());
        };
        std::fs::write(path, bytes).expect("restore");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RV-H 12: переименование не заменяет существующую цель.
    #[test]
    fn rename_no_clobber_refuses_an_existing_target_and_keeps_both_files() {
        let dir = std::env::temp_dir().join(format!("vect-ui-noclobber-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (a, b, c) = (dir.join("a.vectre"), dir.join("b.vectre"), dir.join("c.vectre"));
        std::fs::write(&a, b"A").expect("a");
        std::fs::write(&b, b"B").expect("b");
        let err = rename_no_clobber(&a, &b).expect_err("b exists");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(std::fs::read(&a).expect("a kept"), b"A");
        assert_eq!(std::fs::read(&b).expect("b kept"), b"B");
        rename_no_clobber(&a, &c).expect("free target");
        assert!(!a.exists());
        assert_eq!(std::fs::read(&c).expect("c"), b"A");
        assert!(rename_no_clobber(&a, &dir.join("d.vectre")).is_err(), "no source");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// «Успех» без дела — отказ; оболочка не отвечает — отказ в срок.
    #[test]
    fn only_a_file_that_left_its_path_is_recycled() {
        use super::bin_double::{Entry, expect};
        let dir = vect_perf::app_dir::for_tests();
        let file = dir.join("said.vectre");
        std::fs::write(&file, b"kept").expect("file");
        expect(&file, Entry::OnlySaysSo);
        assert!(recycle(&file).is_err_and(|e| e.contains("still there")));
        assert!(file.is_file());

        let hung = dir.join("hung.vectre");
        std::fs::write(&hung, b"kept").expect("file");
        expect(&hung, Entry::Hangs);
        let err = recycle_within(&hung, Duration::from_millis(50)).expect_err("in time");
        assert!(err.contains("did not answer"), "{err}");
        assert!(hung.is_file(), "the shell is still at it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Настоящая корзина: отказ — с причиной, и файл на месте. Путь от 260
    /// знаков она не берёт, поэтому тест ничего в ней не оставляет.
    #[cfg(windows)]
    #[test]
    fn what_the_recycle_bin_refuses_stays_on_the_disk() {
        let root = vect_perf::app_dir::for_tests();
        let dir = root.join("d".repeat(130)).join("e".repeat(130));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("kept.vectre");
        std::fs::write(&file, b"kept").expect("file");
        let err = windows_bin(&file).expect_err("refused");
        assert!(err.contains("path is too long"), "{err}");
        assert_eq!(std::fs::read(&file).expect("still there"), b"kept");
        let _ = std::fs::remove_dir_all(&root);
    }
}
