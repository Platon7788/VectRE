//! Маленькая папка дампа регионов (RGN-1) для тестов App и снимков: модуль
//! — 32-битный образ корпуса в раскладке памяти (как пишет дампер), регионы
//! — строки (`RW`), код (`RX`) и отображённая секция (`R`), манифесты v1.

use std::path::{Path, PathBuf};

use serde_json::json;

/// Базы регионов папки.
pub const REGION_RW: u64 = 0x00A0_0000;
pub const REGION_RX: u64 = 0x00A1_0000;
pub const REGION_R: u64 = 0x00A2_0000;

fn region_name(base: u64, len: u64, prot: &str) -> String {
    format!("region_{base:016X}_{len:08X}_{prot}.bin")
}

/// Записать папку `dir` (создаётся заново) с модулем из PE `module`.
/// Ответ — путь к `dump_manifest.json`.
///
/// # Errors
/// Модуль не открылся или запись не удалась.
pub fn write(dir: &Path, module: &Path) -> std::io::Result<PathBuf> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir)?;
    let image = vect_image::Image::open_path(module).map_err(std::io::Error::other)?;
    let pe = image.pe().ok_or_else(|| std::io::Error::other("not a PE"))?;
    let len = pe.image().len();
    let bytes = pe.image().get(0..len).ok_or_else(|| std::io::Error::other("no bytes"))?;
    let name = module.file_name().and_then(|s| s.to_str()).unwrap_or("app.exe").to_owned();
    std::fs::write(dir.join(&name), &bytes)?;

    let mut rw = vec![0u8; 0x1000];
    for (i, s) in
        ["decrypted: hello from a region", "http://example.invalid/config"].iter().enumerate()
    {
        rw[0x100 * (i + 1)..][..s.len()].copy_from_slice(s.as_bytes());
    }
    let mut rx = vec![0xCCu8; 0x1000];
    // push ebp; mov ebp, esp; xor eax, eax; pop ebp; ret
    rx[..8].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x5D, 0xC3, 0x90]);
    let r = vec![0x5Au8; 0x1000];
    let regions = [
        (REGION_RW, "RW", "DataMemoryWritable", "may contain decrypted strings", rw),
        (REGION_RX, "RX", "UnpackedCodeCandidate", "may contain unpacked code", rx),
        (REGION_R, "R", "MappedSection", "file/section mapping", r),
    ];
    let mut list = Vec::new();
    for (base, prot, category, hint, data) in &regions {
        let file = region_name(*base, data.len() as u64, prot);
        std::fs::write(dir.join(&file), data)?;
        list.push(json!({
            "base": format!("{base:#018x}"), "size": data.len(), "protection": prot,
            "category": category, "file": file, "non_resident_bytes": 0, "hints": [hint]
        }));
    }
    let write_json = |file: &str, v: serde_json::Value| {
        std::fs::write(
            dir.join(file),
            serde_json::to_vec_pretty(&v).map_err(std::io::Error::other)?,
        )
    };
    write_json(
        "regions_manifest.json",
        json!({"schema_version": 1, "process_name": name, "bitness": image.bits(), "regions": list}),
    )?;
    let manifest = dir.join(vect_image::MANIFEST_NAME);
    write_json(
        vect_image::MANIFEST_NAME,
        json!({
            "schema_version": 1, "dump_status": "ok",
            "process": {"pid": 4242, "name": name, "bitness": image.bits()},
            "image_base_main": format!("{:#x}", image.base()),
            "main": {"file": name, "bytes": len, "status": "ok", "warnings": 0},
            "sidecars": [{"name": "ntdll.dll", "file": null, "bytes": 0, "status": "skipped",
                          "warnings": 0, "skip_reason": "WOW64 64-bit module omitted (32-bit view)"}],
            "loose_regions_manifest": "regions_manifest.json"
        }),
    )?;
    Ok(manifest)
}
