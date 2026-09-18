//! Дамп, сохранённый как PE, часто несёт битую цепочку base relocations.
//! Анализ идёт по предпочитаемой базе, релокации ему не нужны — а
//! загрузчик rdex разбирает цепочку всегда и отказывает на первом битом
//! блоке. Здесь — хирургия заголовка: копия файла с обнулённой директорией
//! релокаций, чтобы открыть образ и назвать причину в диагностике.

/// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
const DIR_BASERELOC: usize = 5;

/// Копия `file` с обнулённой записью директории релокаций, или `None`, если
/// заголовки не дотягиваются до неё (тогда и чинить нечего).
pub(crate) fn without_relocation_directory(file: &[u8]) -> Option<Vec<u8>> {
    let e_lfanew = read32(file, 0x3C)? as usize;
    if file.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = e_lfanew.checked_add(24)?;
    let magic = u16::from_le_bytes([*file.get(opt)?, *file.get(opt + 1)?]);
    let (n_dirs_off, dirs_off) = match magic {
        0x010B => (0x5C, 0x60),
        0x020B => (0x6C, 0x70),
        _ => return None,
    };
    let n_dirs = read32(file, opt.checked_add(n_dirs_off)?)? as usize;
    if n_dirs <= DIR_BASERELOC {
        return None;
    }
    let entry = opt.checked_add(dirs_off)?.checked_add(DIR_BASERELOC * 8)?;
    file.get(entry..entry + 8)?;
    let mut copy = file.to_vec();
    copy[entry..entry + 8].fill(0);
    Some(copy)
}

fn read32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_or_foreign_bytes_yield_nothing() {
        assert_eq!(without_relocation_directory(b"MZ"), None);
        let mut junk = vec![0u8; 0x200];
        junk[0x3C] = 0x80;
        assert_eq!(without_relocation_directory(&junk), None, "no PE signature");
    }
}
