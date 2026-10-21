//! Открыть файл сырого региона: проверки, кусок памяти, секция, паспорт.

use std::path::Path;
use std::sync::Arc;

use rdex::facts::{AddressWidth, Permission, Piece, PieceMemory};

use super::{BitsFrom, RawRegion, RegionInfo, RegionSpec, raw_region, region_dump_folder};
use crate::minidump::{DumpImage, DumpMeta};
use crate::pe::{ImageError, Section};
use crate::snapshot::Opened;
use crate::snapshot::diag::{Code, Diags, refusal};

/// Имя единственной секции региона (в «Сегментах» и префиксе листинга).
const SECTION_NAME: &str = "region";

fn refuse(code: Code, detail: impl std::fmt::Display) -> ImageError {
    ImageError::NotARegion(refusal(code, detail))
}

/// Вход `Image::open_path`: `None` — файл не сырой регион (PE, минидамп,
/// папка дампа); сырой без параметров — отказ `RGN0030`.
pub(crate) fn open(path: &Path) -> Option<Result<Opened, ImageError>> {
    match raw_region(path) {
        RawRegion::NotRaw => None,
        RawRegion::NeedsAnswer => Some(Err(ImageError::RegionNeedsParams(refusal(
            Code::RegionNeedsParams,
            format!(
                "{}; give them: CLI --base 0x<hex> --bits 32|64 (--data for a data region), \
                 MCP open with base, bits (and code: false for data), GUI asks",
                path.display()
            ),
        )))),
        RawRegion::Region(spec) => Some(open_spec(path, &spec)),
    }
}

/// Образ региона по параметрам `spec`.
pub(crate) fn open_spec(path: &Path, spec: &RegionSpec) -> Result<Opened, ImageError> {
    let p = spec.params;
    let shown = path.display();
    if !matches!(p.bits, 32 | 64) {
        return Err(refuse(Code::RegionBitness, format!("{shown}: {} bits", p.bits)));
    }
    let file_len = std::fs::metadata(path)
        .map_err(|e| refuse(Code::FileMissing, format!("{shown}: {e}")))?
        .len();
    if file_len == 0 {
        return Err(refuse(Code::RegionEmpty, shown));
    }
    let mut diags = Diags::default();
    let named_size = spec.name.as_ref().map(|n| n.size);
    let mapped = match named_size {
        Some(size) if size != file_len => {
            diags.push(
                Code::RegionSize,
                format!("{shown}: file {file_len:#x} bytes, name {size:#x}"),
            );
            // Байты за размером из имени — не байты этого региона; имя с
            // нулевым размером ничего не говорит — файл целиком.
            if size == 0 { file_len } else { file_len.min(size) }
        }
        _ => file_len,
    };
    let space = 1u128 << p.bits;
    if u128::from(p.base) + u128::from(mapped) > space {
        return Err(refuse(
            Code::RegionOutOfSpace,
            format!("{shown}: {:#x} + {mapped:#x} past {}-bit space", p.base, p.bits),
        ));
    }
    if let Some(name) = spec.name.as_ref().filter(|n| spec.answered && n.base != p.base) {
        diags.push(Code::RegionBaseDiffers, format!("given {:#x}, name {:#x}", p.base, name.base));
    }
    if spec.bits_from == BitsFrom::Assumed {
        diags.push(Code::RegionBitsAssumed, shown.to_string());
    }
    let dump_folder = region_dump_folder(path);
    if let Some(folder) = &dump_folder {
        diags.push(Code::RegionInFolder, folder.display().to_string());
    }
    let named_perms = spec.name.as_ref().map(|n| (n, super::name::protection(&n.protection)));
    if let Some((n, None)) = &named_perms {
        diags.push(Code::UnknownProtection, n.protection.clone());
    }
    // Права: из имени, иначе R (+W у данных: запись не исключить); код —
    // с исполнением, данные — без, что бы ни сказало имя (выбор сильнее).
    let mut perms = match named_perms {
        Some((_, Some(perms))) => perms,
        _ if p.code => Permission::READ,
        _ => Permission::READ | Permission::WRITE,
    };
    perms.set(Permission::EXEC, p.code);
    let end = p.base + mapped;
    let read_only =
        if perms.contains(Permission::WRITE) { Vec::new() } else { vec![(p.base, end)] };
    // Память — кусок файла через rdex (`PieceMemory`: отображение файла на
    // локальном диске, окна — на сетевом); открытие байтов не читает.
    let width = if p.bits == 32 { AddressWidth::Bits32 } else { AddressWidth::Bits64 };
    let memory = PieceMemory::map(vec![Piece::new(p.base, mapped, path, 0, perms)], width)
        .map_err(|e| ImageError::NotARegion(format!("{shown}: {e}")))?;
    let entry = p.code.then_some(p.base);
    let dump = DumpImage::from_pieces(Arc::new(memory), p.bits, p.base, end, entry, read_only, 0);
    let sections =
        vec![Section { name: SECTION_NAME.to_owned(), start: p.base, end, executable: p.code }];
    let info = RegionInfo {
        file: path.to_path_buf(),
        params: p,
        from_name: !spec.answered,
        bits_from: spec.bits_from,
        protection: spec.name.as_ref().map(|n| n.protection.clone()),
        named_size,
        file_len,
        mapped,
        dump_folder,
    };
    let meta = DumpMeta { region: Some(Box::new(info)), ..DumpMeta::default() };
    Ok(Opened {
        dump,
        sections,
        modules: Vec::new(),
        meta,
        diagnostics: diags.lines(),
        seeds: Vec::new(),
    })
}
