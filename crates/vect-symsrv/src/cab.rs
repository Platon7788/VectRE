//! Сжатый PDB (`.pd_`, CAB) — системным `%SystemRoot%\System32\expand.exe`
//! в свою пустую папку во временном каталоге, файлом с ожидаемым именем.
//! Принимается ровно один файл; время распаковки ограничено.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(60);

/// Распаковать CAB `cab`, в котором должен лежать один файл `name`.
pub(crate) fn unpack(cab: &[u8], name: &str) -> Result<Vec<u8>, String> {
    if !cab.starts_with(b"MSCF") {
        return Err("not a cabinet".into());
    }
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let expand = root.join("System32").join("expand.exe");
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "vectre-cab-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = (|| {
        let packed = dir.join("in.cab");
        let out = dir.join("out");
        std::fs::create_dir(&out).map_err(|e| e.to_string())?;
        std::fs::write(&packed, cab).map_err(|e| e.to_string())?;
        // Путь файла назначения, не папка: с `-F` и папкой expand называет
        // распакованное именем архива (`in.cab`). Ключ PDB потом сверяет
        // вызывающий — файл другой сборки не пройдёт.
        let mut child = Command::new(&expand)
            .arg(&packed)
            .arg(out.join(name))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("expand.exe: {e}"))?;
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                if !status.success() {
                    return Err(format!("expand.exe: {status}"));
                }
                break;
            }
            if started.elapsed() > TIMEOUT {
                let _ = child.kill();
                return Err("expand.exe took longer than 60 s".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let files: Vec<_> = std::fs::read_dir(&out)
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        match files.as_slice() {
            [one] if one.file_name().to_string_lossy().eq_ignore_ascii_case(name) => {
                std::fs::read(one.path()).map_err(|e| e.to_string())
            }
            _ => Err(format!("the cabinet does not hold exactly {name}")),
        }
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}
