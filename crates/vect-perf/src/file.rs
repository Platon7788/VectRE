//! Файл журнала с ротацией по размеру: `name.log`, по достижении предела —
//! переименован в `name.1.log` (прежний `.1` удаляется), запись идёт в
//! новый `name.log`. На диске не больше двух пределов.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct RotatingFile {
    path: PathBuf,
    rotated: PathBuf,
    cap: u64,
    file: Option<File>,
    len: u64,
}

impl RotatingFile {
    /// Файл `dir/stem.log` с пределом `cap` байт (каталог создаётся).
    ///
    /// # Errors
    /// Каталог не создаётся или файл не открывается на дозапись.
    pub fn open(dir: &Path, stem: &str, cap: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{stem}.log"));
        let rotated = dir.join(format!("{stem}.1.log"));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let len = file.metadata()?.len();
        Ok(Self { path, rotated, cap: cap.max(1), file: Some(file), len })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Дописать строки (каждая — с `\n`); переполнение — ротация до записи.
    ///
    /// # Errors
    /// Ошибка записи или ротации.
    pub fn append(&mut self, lines: &[&str]) -> std::io::Result<()> {
        let mut chunk = String::new();
        for l in lines {
            chunk.push_str(l);
            chunk.push('\n');
        }
        let n = chunk.len() as u64;
        if self.len > 0 && self.len + n > self.cap {
            self.rotate()?;
        }
        let file = match &mut self.file {
            Some(f) => f,
            None => {
                self.file.insert(OpenOptions::new().create(true).append(true).open(&self.path)?)
            }
        };
        file.write_all(chunk.as_bytes())?;
        file.flush()?;
        self.len += n;
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        // Windows не переименовывает открытый файл поверх — закрыть сначала.
        self.file = None;
        match std::fs::remove_file(&self.rotated) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        std::fs::rename(&self.path, &self.rotated)?;
        self.file = Some(OpenOptions::new().create(true).append(true).open(&self.path)?);
        self.len = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_rotates_at_the_cap_and_keeps_one_previous_file() {
        let dir = std::env::temp_dir().join(format!("vect-perf-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut f = RotatingFile::open(&dir, "perf", 20).expect("open");
        f.append(&["aaaaaaaaa"]).expect("write"); // 10 байт
        f.append(&["bbbbbbbbb"]).expect("write"); // 20 — ровно предел
        f.append(&["ccccccccc"]).expect("write"); // ротация
        let cur = std::fs::read_to_string(dir.join("perf.log")).unwrap();
        let old = std::fs::read_to_string(dir.join("perf.1.log")).unwrap();
        assert_eq!(cur, "ccccccccc\n");
        assert_eq!(old, "aaaaaaaaa\nbbbbbbbbb\n");
        f.append(&["ddddddddd", "eeeeeeeee"]).expect("write"); // ротация: `ccc` в `.1`
        f.append(&["fffffffff"]).expect("write"); // ротация: прежний `.1` ушёл
        assert_eq!(
            std::fs::read_to_string(dir.join("perf.1.log")).unwrap(),
            "ddddddddd\neeeeeeeee\n"
        );
        assert_eq!(std::fs::read_to_string(dir.join("perf.log")).unwrap(), "fffffffff\n");
        // Повторное открытие продолжает файл и знает его длину.
        drop(f);
        let mut f = RotatingFile::open(&dir, "perf", 20).expect("reopen");
        f.append(&["ggggggggg"]).expect("write");
        f.append(&["hhhhhhhhh"]).expect("write");
        assert_eq!(
            std::fs::read_to_string(dir.join("perf.1.log")).unwrap(),
            "fffffffff\nggggggggg\n"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
