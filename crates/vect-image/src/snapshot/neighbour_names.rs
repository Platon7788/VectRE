//! Export tables whose names are not all UTF-8.
//!
//! rdex refuses a whole export directory for one name that is not UTF-8
//! (`PeExportsError::NameNotUtf8`): `DSETUP.dll` of the owner's dump exports
//! nineteen functions, and the first name is 61 bytes of noise. Refusing the
//! module drops the eighteen readable names with it.
//!
//! [`lossy_exports`] reads such a table again, under the same bounds rdex
//! applies to the untrusted table (`rdex::pe_exports`): a directory of at
//! least 40 bytes; an ordinal `Base` and a last ordinal within 16 bits;
//! `NumberOfNames` at most [`MAX_EXPORT_ENTRIES`]; every table inside the
//! module; a name ending inside the module within [`MAX_EXPORT_NAME_LENGTH`]
//! bytes, or the table is refused; a name pointer past the module or an
//! ordinal index past `NumberOfFunctions` drops that name; an entry inside
//! the directory is a forwarder (left out: only addresses are wanted here).
//! A UTF-8 name is kept as it is; in one that is not, ASCII stays and every
//! other byte reads `\xNN`, so the name is readable and distinct and no byte
//! of it is lost.

use rdex::facts::{MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH, MemoryTrait, mapped_data_directory};

/// One exported address: RVA, ordinal, names in table order (empty when
/// none names it).
pub(super) type LossyExport = (u32, u16, Vec<String>);

/// `IMAGE_EXPORT_DIRECTORY`.
const DIRECTORY_SIZE: u32 = 40;

/// The exported addresses of the module at `base` (`size` bytes), names
/// decoded byte by byte; a sentence when the table breaks a bound.
pub(super) fn lossy_exports(
    memory: &dyn MemoryTrait,
    base: u64,
    size: u64,
) -> Result<Vec<LossyExport>, String> {
    let directory = mapped_data_directory(memory, base, 0).map_err(|e| format!("{e:#}"))?;
    let Some((dir_rva, dir_size)) = directory.filter(|&(rva, _)| rva != 0) else {
        return Ok(Vec::new());
    };
    if dir_size < DIRECTORY_SIZE {
        return Err(format!("export directory of {dir_size} bytes, below {DIRECTORY_SIZE}"));
    }
    let read = |rva: u32, len: u64| -> Result<Vec<u8>, String> {
        let end = u64::from(rva).checked_add(len).filter(|&e| e <= size);
        let Some(_) = end else {
            return Err(format!("a table at RVA {rva:#x} (+{len:#x}) runs past the module"));
        };
        let mut b = vec![0u8; usize::try_from(len).map_err(|e| e.to_string())?];
        memory.read(base + u64::from(rva), &mut b).map_err(|e| format!("RVA {rva:#x}: {e}"))?;
        Ok(b)
    };
    let d = read(dir_rva, u64::from(DIRECTORY_SIZE))?;
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let ordinal_base = u32_at(&d, 16);
    let functions = u32_at(&d, 20);
    let names = u32_at(&d, 24);
    let (functions_rva, names_rva, ordinals_rva) = (u32_at(&d, 28), u32_at(&d, 32), u32_at(&d, 36));
    let last = ordinal_base.checked_add(functions.saturating_sub(1));
    if ordinal_base > 0xFFFF || last.is_none_or(|l| l > 0xFFFF) {
        return Err(format!("ordinals from {ordinal_base} for {functions} entries pass 16 bits"));
    }
    if names > MAX_EXPORT_ENTRIES {
        return Err(format!("{names} names, above {MAX_EXPORT_ENTRIES}"));
    }
    let table = |rva: u32, count: u32, width: u64| -> Result<Vec<u8>, String> {
        if count == 0 { Ok(Vec::new()) } else { read(rva, u64::from(count) * width) }
    };
    let addresses = table(functions_rva, functions, 4)?;
    let name_rvas = table(names_rva, names, 4)?;
    let ordinals = table(ordinals_rva, names, 2)?;
    let mut out: Vec<LossyExport> = (0..functions)
        .map(|i| (u32_at(&addresses, i as usize * 4), (ordinal_base + i) as u16, Vec::new()))
        .collect();
    for i in 0..names as usize {
        let rva = u32_at(&name_rvas, i * 4);
        let index = usize::from(u16::from_le_bytes([ordinals[i * 2], ordinals[i * 2 + 1]]));
        if u64::from(rva) >= size || index >= out.len() {
            continue;
        }
        let name = name_at(memory, base, size, rva)?;
        out[index].2.push(name);
    }
    let forwarder = |rva: u32| rva >= dir_rva && rva - dir_rva < dir_size;
    Ok(out.into_iter().filter(|&(rva, _, _)| !forwarder(rva)).collect())
}

/// The name at `rva`: up to its terminator, which must lie inside the
/// module within [`MAX_EXPORT_NAME_LENGTH`] bytes.
fn name_at(memory: &dyn MemoryTrait, base: u64, size: u64, rva: u32) -> Result<String, String> {
    let room = size.saturating_sub(u64::from(rva)).min(MAX_EXPORT_NAME_LENGTH as u64 + 1);
    let mut bytes = vec![0u8; usize::try_from(room).map_err(|e| e.to_string())?];
    // A page the dump did not capture ends the read early: read what is
    // there, a chunk at a time.
    let mut got = 0usize;
    while got < bytes.len() {
        let n = (bytes.len() - got).min(256);
        if memory.read(base + u64::from(rva) + got as u64, &mut bytes[got..got + n]).is_err() {
            break;
        }
        if bytes[got..got + n].contains(&0) {
            got += n;
            break;
        }
        got += n;
    }
    let Some(end) = bytes[..got].iter().position(|&b| b == 0) else {
        return Err(format!(
            "the name at RVA {rva:#x} has no end within {MAX_EXPORT_NAME_LENGTH} bytes in the module"
        ));
    };
    Ok(readable(&bytes[..end]))
}

/// `bytes` as text: as it is when it is UTF-8; otherwise printable ASCII as
/// it is (a backslash doubled) and every other byte `\xNN`.
pub(super) fn readable(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        match b {
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7E => s.push(char::from(b)),
            _ => {
                let _ = write!(s, "\\x{b:02X}");
            }
        }
    }
    s
}
