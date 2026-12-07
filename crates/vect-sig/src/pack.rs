//! Чтение пакета обменного формата `vectre-sigpack/2`
//! (описание `VECTRE-SIGPACK-V2.md` при корпусе): `manifest.json` и `records.jsonl.zst`
//! (у FID — ещё `relations.jsonl.zst`).
//!
//! Записи читаются строго: неизвестное поле, неверный хэш, длина байт не по
//! `size`, sha256 распакованного JSONL или число записей не как в
//! манифесте — пакет отвергнут с причиной (ничего не теряется молча).

mod json;

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use vect_perf::recorded_path::{open_own, plain_file_name, read_own_text};

use crate::record::{Family, Record};
use crate::table::PackInfo;

/// Почему пакет не прочитан.
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("{0}: zstd: {1}")]
    Zstd(PathBuf, String),
    #[error("manifest {0}: {1}")]
    Manifest(PathBuf, String),
    #[error("{file} line {line}: {why}")]
    Record { file: PathBuf, line: u64, why: String },
    #[error("{0}: {1}")]
    Content(PathBuf, String),
}

/// Пакет на диске: что сказал манифест.
#[derive(Debug, Clone)]
pub struct Pack {
    pub dir: PathBuf,
    pub info: PackInfo,
    records_file: PathBuf,
    relations: Option<Relations>,
}

#[derive(Debug, Clone)]
struct Relations {
    file: PathBuf,
    sha256: String,
    superior: u64,
    inferior: u64,
}

/// Связи FID пакета: ключи `RelationsTable` по видам.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackRelations {
    pub superior: Vec<u64>,
    pub inferior: Vec<u64>,
}

fn s<'a>(v: &'a serde_json::Value, path: &[&str]) -> Option<&'a serde_json::Value> {
    path.iter().try_fold(v, |v, k| v.get(k))
}

fn str_at(v: &serde_json::Value, path: &[&str]) -> Option<String> {
    s(v, path).and_then(serde_json::Value::as_str).map(str::to_owned)
}

/// Приоритет пакета по происхождению (дизайн sigdb §5.6): свои сборки >
/// извлечения > импорт; пользовательские (SIG-1) — выше всех.
#[must_use]
pub fn priority_of(provenance: &str) -> u32 {
    match provenance {
        "user" => 400,
        "built" => 300,
        "extracted" => 200,
        "imported" => 100,
        _ => 50,
    }
}

impl Pack {
    /// Прочитать `manifest.json` пакета в `dir`.
    ///
    /// # Errors
    /// Нет файла, не JSON, не `vectre-sigpack/2`, нет обязательного поля.
    pub fn open(dir: &Path) -> Result<Self, PackError> {
        let path = dir.join("manifest.json");
        let text = read_own_text(&path).map_err(|e| PackError::Io(path, e))?;
        Self::parse(dir, &text)
    }

    /// Пакет в `dir` по тексту его манифеста.
    pub(crate) fn parse(dir: &Path, text: &str) -> Result<Self, PackError> {
        let path = dir.join("manifest.json");
        let bad = |why: &str| PackError::Manifest(path.clone(), why.to_owned());
        let m: serde_json::Value = serde_json::from_str(text).map_err(|e| bad(&e.to_string()))?;
        if str_at(&m, &["schema"]).as_deref() != Some("vectre-sigpack/2") {
            return Err(bad("schema is not vectre-sigpack/2"));
        }
        let family_name = str_at(&m, &["family"]).ok_or_else(|| bad("no family"))?;
        let family = Family::parse(&family_name).ok_or_else(|| bad("unknown family"))?;
        let want_schema = format!("{family_name}/2");
        if str_at(&m, &["record_schema"]).as_deref() != Some(want_schema.as_str()) {
            return Err(bad("record_schema does not match the family"));
        }
        let req = |p: &[&str]| str_at(&m, p).ok_or_else(|| bad(&format!("no {}", p.join("."))));
        let bits = s(&m, &["target", "bits"])
            .and_then(serde_json::Value::as_u64)
            .and_then(|b| u32::try_from(b).ok())
            .ok_or_else(|| bad("no target.bits"))?;
        let records = s(&m, &["content", "records"])
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| bad("no content.records"))?;
        let provenance = req(&["provenance", "kind"])?;
        // Из архитектуры складывается имя файла сегмента.
        let arch = req(&["target", "arch"])?;
        if plain_file_name(&arch).is_none() {
            return Err(bad(&format!("target.arch {arch:?} is not a plain name")));
        }
        let info = PackInfo {
            id: req(&["pack_id"])?,
            family,
            arch,
            bits,
            endian: req(&["target", "endian"])?,
            os: req(&["target", "os"])?,
            binfmt: req(&["target", "binfmt"])?,
            library: req(&["library", "name"])?,
            library_version: str_at(&m, &["library", "version"]),
            license: req(&["license", "spdx"])?,
            redistributable: s(&m, &["license", "redistributable"])
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| bad("no license.redistributable"))?,
            priority: priority_of(&provenance),
            provenance,
            records,
            sha256: req(&["content", "sha256"])?,
        };
        // Имя выбрал автор пакета: `join` с полным путём увёл бы из `dir`.
        let file_in_pack = |name: String| match plain_file_name(&name) {
            Some(name) => Ok(dir.join(name)),
            None => Err(bad(&format!("{name:?} is not a file name in the pack's folder"))),
        };
        let records_file = file_in_pack(req(&["content", "file"])?)?;
        let relations = match s(&m, &["content", "relations"]) {
            None | Some(serde_json::Value::Null) => None,
            Some(r) => Some(Relations {
                file: file_in_pack(str_at(r, &["file"]).ok_or_else(|| bad("no relations.file"))?)?,
                sha256: str_at(r, &["sha256"]).ok_or_else(|| bad("no relations.sha256"))?,
                superior: r.get("superior").and_then(serde_json::Value::as_u64).unwrap_or(0),
                inferior: r.get("inferior").and_then(serde_json::Value::as_u64).unwrap_or(0),
            }),
        };
        Ok(Self { dir: dir.to_path_buf(), info, records_file, relations })
    }

    /// Записи пакета с номером пакета `ordinal`, в порядке файла.
    ///
    /// # Errors
    /// Ввод-вывод, zstd, строка не по схеме семейства, sha256 или число
    /// записей не как в манифесте.
    pub fn records(&self, ordinal: u32) -> Result<Vec<Record>, PackError> {
        let mut out = Vec::with_capacity(usize::try_from(self.info.records).unwrap_or(0));
        let family = self.info.family;
        let file = &self.records_file;
        let (lines, sha) = for_each_line(file, |line, n| {
            let rec = json::parse(family, ordinal, line).map_err(|why| PackError::Record {
                file: file.clone(),
                line: n,
                why,
            })?;
            out.push(rec);
            Ok(())
        })?;
        self.check(file, &sha, &self.info.sha256, lines, self.info.records)?;
        Ok(out)
    }

    /// Связи FID пакета (пусто — у пакета их нет).
    ///
    /// # Errors
    /// Как у [`Pack::records`].
    pub fn relations(&self) -> Result<PackRelations, PackError> {
        let Some(r) = &self.relations else { return Ok(PackRelations::default()) };
        let mut out = PackRelations::default();
        let (lines, sha) = for_each_line(&r.file, |line, n| {
            let (kind, key) = json::relation(line).map_err(|why| PackError::Record {
                file: r.file.clone(),
                line: n,
                why,
            })?;
            if kind {
                out.superior.push(key)
            } else {
                out.inferior.push(key)
            }
            Ok(())
        })?;
        self.check(&r.file, &sha, &r.sha256, lines, r.superior + r.inferior)?;
        if (out.superior.len() as u64, out.inferior.len() as u64) != (r.superior, r.inferior) {
            return Err(PackError::Content(r.file.clone(), "relation counts by kind".into()));
        }
        Ok(out)
    }

    fn check(
        &self,
        file: &Path,
        sha: &str,
        want_sha: &str,
        lines: u64,
        want_lines: u64,
    ) -> Result<(), PackError> {
        if !sha.eq_ignore_ascii_case(want_sha) {
            return Err(PackError::Content(
                file.to_path_buf(),
                format!("sha256 {sha} != {want_sha}"),
            ));
        }
        if lines != want_lines {
            return Err(PackError::Content(
                file.to_path_buf(),
                format!("{lines} lines, {want_lines} in manifest"),
            ));
        }
        Ok(())
    }
}

/// Каждая строка распакованного JSONL (`.zst` из одного и более кадров) в
/// `f` с номером строки от 1; ответ — число строк и sha256 распакованного.
fn for_each_line(
    path: &Path,
    mut f: impl FnMut(&str, u64) -> Result<(), PackError>,
) -> Result<(u64, String), PackError> {
    let io = |e| PackError::Io(path.to_path_buf(), e);
    // Пакет могли прислать: вместо файла — ссылка на сервер.
    let file = open_own(path, std::fs::OpenOptions::new().read(true)).map_err(io)?;
    let mut src = BufReader::with_capacity(1 << 20, file);
    let mut sha = Sha256::new();
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    while !src.fill_buf().map_err(io)?.is_empty() {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut src)
            .map_err(|e| PackError::Zstd(path.to_path_buf(), e.to_string()))?;
        loop {
            let got = dec.read(&mut buf).map_err(io)?;
            if got == 0 {
                break;
            }
            sha.update(&buf[..got]);
            let from = carry.len();
            carry.extend_from_slice(&buf[..got]);
            let (mut start, mut scan) = (0, from);
            while let Some(at) = carry[scan..].iter().position(|&b| b == b'\n') {
                let end = scan + at;
                n += 1;
                let line = std::str::from_utf8(&carry[start..end]).map_err(|e| {
                    PackError::Record { file: path.to_path_buf(), line: n, why: e.to_string() }
                })?;
                f(line, n)?;
                start = end + 1;
                scan = start;
            }
            carry.drain(..start);
        }
    }
    if !carry.is_empty() {
        return Err(PackError::Content(path.to_path_buf(), "last line without \\n".into()));
    }
    let digest = sha.finalize();
    Ok((n, digest.iter().map(|b| format!("{b:02x}")).collect()))
}

#[cfg(test)]
pub(crate) mod tests;
