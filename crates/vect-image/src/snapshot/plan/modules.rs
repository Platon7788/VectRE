//! Модули папки: файл, заголовок (rdex `PeInspect`), база, размер,
//! пересечения; куски памяти по секциям модуля.

use std::io::Read as _;
use std::path::Path;

use rdex::facts::Permission;

use super::super::SkippedModule;
use super::super::diag::{Code, Diags};
use super::super::manifest::{self, ModuleEntry};
use super::super::memory::Piece;
use super::{HEAD_BYTES, HeadMemory, ModuleCand, inside, inspect, shown, space_end};
use crate::cancel::Cancel;
use crate::pe::{ImageError, Section};
use crate::section_table::{self, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};

/// Пропущен ли модуль дампером: нет файла или статус не `ok`.
fn dumper_skip(m: &ModuleEntry) -> Option<String> {
    let status = m.status.as_deref().unwrap_or("ok");
    if m.file.is_some() && status == "ok" {
        return None;
    }
    Some(m.skip_reason.clone().unwrap_or_else(|| format!("status {status}, no file")))
}

fn name_of(m: &ModuleEntry) -> String {
    m.name.clone().or_else(|| m.file.clone()).unwrap_or_else(|| "?".into())
}

/// Модули, пропущенные дампером, — для паспорта.
pub(super) fn skipped(entries: &[(&ModuleEntry, bool)]) -> Vec<SkippedModule> {
    entries
        .iter()
        .filter_map(|(m, _)| Some(SkippedModule { name: name_of(m), reason: dumper_skip(m)? }))
        .collect()
}

/// Модули, которые можно отобразить: файл в папке, заголовок PE, база.
pub(super) fn collect(
    folder: &Path,
    entries: &[(&ModuleEntry, bool)],
    main_base: Option<u64>,
    cancel: &Cancel,
    diags: &mut Diags,
) -> Result<Vec<ModuleCand>, ImageError> {
    let mut out = Vec::new();
    for &(m, is_main) in entries {
        cancel.check()?;
        let name = name_of(m);
        if let Some(why) = dumper_skip(m) {
            diags.push(Code::ModuleSkipped, format!("{name}: {why}"));
            continue;
        }
        let file = m.file.clone().unwrap_or_default();
        if m.layout.as_deref().is_some_and(|l| l != "memory") {
            diags.push(
                Code::FileLayout,
                format!("{name}: layout {:?}", m.layout.as_deref().unwrap_or("")),
            );
            continue;
        }
        let Some(path) = inside(folder, &file) else {
            diags.push(Code::UnsafePath, format!("{name}: {file:?}"));
            continue;
        };
        let (len, head) = match read_head(&path) {
            Ok(x) => x,
            Err(e) => {
                diags.push(Code::FileMissing, format!("{}: {e}", shown(&file)));
                continue;
            }
        };
        if len == 0 {
            diags.push(Code::SizeMismatch, format!("{}: empty file", shown(&file)));
            continue;
        }
        let Some(pe) = inspect(&head) else {
            diags.push(Code::NotAPe, shown(&file).to_owned());
            continue;
        };
        let manifest_base = match manifest::address(m.base.as_ref()) {
            Some(Ok(b)) => Some(b),
            Some(Err(bad)) => {
                diags.push(Code::BadAddress, format!("{name}: base {bad}"));
                None
            }
            None => None,
        };
        // v1: дампер переписал `ImageBase` заголовка на адрес загрузки.
        // Главный модуль сверяется с `image_base_main`.
        let header_base = pe.preferred_base;
        let base = manifest_base.or(if is_main { main_base } else { None }).unwrap_or(header_base);
        if base != header_base {
            diags.push(
                Code::BaseConflict,
                format!("{name}: manifest {base:#x}, header {header_base:#x}"),
            );
        }
        let size = m.size.unwrap_or(len);
        let declared = m.size.or(m.bytes);
        if declared.is_some_and(|d| d != len) {
            diags.push(
                Code::SizeMismatch,
                format!("{}: file {len}, manifest {}", shown(&file), declared.unwrap_or(0)),
            );
        }
        out.push(ModuleCand {
            name,
            file,
            path,
            base,
            size,
            len: size.min(len),
            base_from_manifest: manifest_base.is_some(),
            is_main,
            head,
        });
    }
    Ok(out)
}

/// Длина файла и его первые [`HEAD_BYTES`] байт.
fn read_head(path: &Path) -> std::io::Result<(u64, Vec<u8>)> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let mut head = Vec::with_capacity(usize::try_from(len.min(HEAD_BYTES)).unwrap_or(0));
    (&mut f).take(HEAD_BYTES).read_to_end(&mut head)?;
    Ok((len, head))
}

/// Разрядность по заголовку модуля.
pub(super) fn head_bits(head: &[u8]) -> Option<u32> {
    match inspect(head)?.bits() {
        b @ (32 | 64) => Some(b),
        _ => None,
    }
}

/// Проверки, которым нужна разрядность процесса: модуль за адресным
/// пространством — прочь; разрядность модуля; пересечения модулей — хвост
/// раньше начавшегося обрезается по базе следующего, модуль на той же базе
/// — прочь.
pub(super) fn check(mods: &mut Vec<ModuleCand>, bits: u32, diags: &mut Diags) {
    mods.retain(|m| {
        let fits = u128::from(m.base) + u128::from(m.len) <= space_end(bits);
        if !fits {
            diags.push(Code::OutOfSpace, format!("{} at {:#x}+{:#x}", m.name, m.base, m.len));
        }
        fits
    });
    for m in mods.iter() {
        if head_bits(&m.head).is_some_and(|b| b != bits) {
            diags.push(Code::ModuleBitness, format!("{} in a {bits}-bit process", m.name));
        }
    }
    mods.sort_by_key(|m| m.base);
    let mut kept: Vec<ModuleCand> = Vec::with_capacity(mods.len());
    for m in mods.drain(..) {
        if let Some(prev) = kept.last_mut() {
            if prev.base == m.base {
                diags.push(
                    Code::ModuleOverlap,
                    format!("{} at the base of {} ({:#x})", m.name, prev.name, m.base),
                );
                continue;
            }
            if prev.base + prev.len > m.base {
                diags.push(
                    Code::ModuleOverlap,
                    format!(
                        "{} by {:#x} into {}",
                        prev.name,
                        prev.base + prev.len - m.base,
                        m.name
                    ),
                );
                prev.len = m.base - prev.base;
            }
        }
        kept.push(m);
    }
    *mods = kept;
}

/// Куски памяти модулей: заголовки и зазоры — чтение, секции — по своим
/// `Characteristics` (запись, исполнение), всё в пределах отображённого.
/// Секции образа — по тем же кускам, с именем файла модуля; без права
/// записи — «только чтение».
pub(super) fn pieces(mods: &[ModuleCand]) -> (Vec<Piece>, Vec<Section>, Vec<(u64, u64)>) {
    let mut pieces = Vec::new();
    let mut sections = Vec::new();
    let mut read_only = Vec::new();
    for m in mods {
        let end = m.base + m.len;
        let head = HeadMemory { base: m.base, bytes: &m.head };
        let spans: Vec<(u64, u64, u32)> = section_table::sections(&head, m.base)
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.start, s.end, s.characteristics))
            .collect();
        let spans = section_table::disjoint(spans);
        let mut cuts: Vec<(u64, u64, u32)> = Vec::new();
        let mut at = m.base;
        for (s, e, c) in spans {
            let (s, e) = (s.max(at), e.min(end));
            if s >= e {
                continue;
            }
            if at < s {
                cuts.push((at, s, 0));
            }
            cuts.push((s, e, c));
            at = e;
        }
        if at < end {
            cuts.push((at, end, 0));
        }
        let name = shown(&m.name).to_owned();
        for (s, e, c) in cuts {
            let mut perms = Permission::READ;
            if c & IMAGE_SCN_MEM_WRITE != 0 {
                perms |= Permission::WRITE;
            } else {
                read_only.push((s, e));
            }
            let exec = c & IMAGE_SCN_MEM_EXECUTE != 0;
            if exec {
                perms |= Permission::EXEC;
            }
            pieces.push(Piece::new(s, e - s, m.path.clone(), s - m.base, perms));
            sections.push(Section { name: name.clone(), start: s, end: e, executable: exec });
        }
    }
    (pieces, sections, read_only)
}
