//! Дамп, сохранённый как PE, часто несёт битую цепочку base relocations.
//! Анализ идёт по предпочитаемой базе, релокации ему не нужны — а
//! загрузчик rdex разбирает цепочку всегда и отказывает на первом битом
//! блоке. Здесь — хирургия заголовка: копия файла с обнулённой директорией
//! релокаций, чтобы открыть образ и назвать причину в диагностике.
//!
//! И второе: [`PointerRelocations`] — где в образе лежат абсолютные адреса
//! (листингу — указатели в данных, даже если цель ещё ничем не названа).

/// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
pub(crate) const DIR_BASERELOC: usize = 5;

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

/// Слоты-указатели по base relocations в данных: адреса мест вне
/// исполняемых секций модуля, которые загрузчик правит на дельту базы
/// (`HIGHLOW` у PE32, `DIR64` у PE32+) — там лежит абсолютный адрес
/// образа, что бы ни было в байтах. Факт о байтах файла: цепочка — правилом
/// загрузчика ([`pointer_sites`]), таблица секций модуля — rdex.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PointerRelocations {
    /// Адреса слотов, по возрастанию, без повторов.
    pub sites: Vec<u64>,
    /// Модули (или образ), чью цепочку прочитать не удалось, — по строке на
    /// отказ, текст rdex как есть.
    pub refused: Vec<String>,
}

/// `IMAGE_REL_BASED_HIGHLOW` / `IMAGE_REL_BASED_DIR64`.
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;
/// Заголовок блока `IMAGE_BASE_RELOCATION`.
const BLOCK_HEADER: usize = 8;

/// Слоты ширины `bits` из директории релокаций `dir` (её байты) модуля с
/// базой `base` — в `out`.
///
/// Обход — правилом загрузчика (`LdrRelocateImageWithBias`): блок за
/// блоком, `(SizeOfBlock - 8) / 2` записей, следующий блок — через
/// прочитанное, счётчик — через объявленное. Блок меньше заголовка или
/// длиннее остатка директории — отказ (загрузчик отказывает так же), но то,
/// что прочитано до него, остаётся в `out`.
///
/// Временная копия обхода rdex (`pe_relocations::relocation_blocks_of`).
/// Просьба R17.1 (`docs/handoff/2026-09-23-remu64-requests.md`) закрыта
/// блоком 10 фасада: `rdex::facts::relocation_blocks_of_typed` +
/// `RelocationSource`. Переход ещё не сделан (RV-B сверил покрытие, не
/// менял поведение): у rdex свои послабления с `LoadNote` и свой текст
/// отказа — переход сверяется по `relocs_test` и листингу отдельным шагом.
pub(crate) fn pointer_sites(
    base: u64,
    dir: &[u8],
    bits: u32,
    out: &mut Vec<u64>,
) -> Result<(), String> {
    let want = if bits == 64 { REL_DIR64 } else { REL_HIGHLOW };
    let mut at = 0usize;
    let mut remaining = dir.len();
    let mut blocks = 0usize;
    while remaining != 0 {
        if remaining < BLOCK_HEADER || at + BLOCK_HEADER > dir.len() {
            return Err(format!(
                "{remaining} byte(s) left after relocation block {blocks}, less than a block header"
            ));
        }
        let page = read32(dir, at).unwrap_or(0);
        let size = read32(dir, at + 4).unwrap_or(0) as usize;
        if size < BLOCK_HEADER || size > remaining {
            return Err(format!(
                "relocation block {blocks} (page {page:#x}) declares SizeOfBlock {size:#x} with \
                 {remaining:#x} byte(s) of the directory left"
            ));
        }
        if blocks >= MAX_BLOCKS {
            return Err(format!("more than {MAX_BLOCKS} relocation blocks"));
        }
        let count = (size - BLOCK_HEADER) / 2;
        let entries = dir.get(at + BLOCK_HEADER..at + BLOCK_HEADER + 2 * count).unwrap_or(&[]);
        let page = base.saturating_add(u64::from(page));
        out.extend(entries.as_chunks::<2>().0.iter().filter_map(|&e| {
            let raw = u16::from_le_bytes(e);
            (raw >> 12 == want).then(|| page.saturating_add(u64::from(raw & 0xFFF)))
        }));
        at += BLOCK_HEADER + 2 * count;
        remaining -= size;
        blocks += 1;
    }
    Ok(())
}

/// Потолок числа блоков — как у rdex (`MAX_RELOCATION_BLOCKS`): блок
/// покрывает страницу, больше блоков — таблица образа больше адресного
/// пространства.
const MAX_BLOCKS: usize = 1 << 20;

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

    fn block(page: u32, entries: &[(u16, u16)]) -> Vec<u8> {
        let mut b = page.to_le_bytes().to_vec();
        b.extend(((8 + 2 * entries.len()) as u32).to_le_bytes());
        for &(t, off) in entries {
            b.extend(((t << 12) | off).to_le_bytes());
        }
        b
    }

    #[test]
    fn pointer_sites_take_the_image_width_and_skip_padding_and_other_kinds() {
        // Второй блок — нечётной длины (10 байт, как у `Engine.dll`):
        // загрузчик его принимает.
        let mut dir = block(0x2000, &[(REL_HIGHLOW, 0x10), (0, 0), (REL_DIR64, 0x18)]);
        dir.extend(block(0x3000, &[(REL_HIGHLOW, 0xFFC)]));
        let mut sites = Vec::new();
        pointer_sites(0x1000_0000, &dir, 32, &mut sites).expect("a good chain");
        assert_eq!(sites, vec![0x1000_2010, 0x1000_3FFC]);
        let mut wide = Vec::new();
        pointer_sites(0x1_4000_0000, &dir, 64, &mut wide).expect("a good chain");
        assert_eq!(wide, vec![0x1_4000_2018]);
    }

    #[test]
    fn a_broken_block_is_refused_but_what_came_before_it_is_kept() {
        let mut dir = block(0x2000, &[(REL_HIGHLOW, 0x10)]);
        dir.extend(0x3000u32.to_le_bytes());
        dir.extend(4u32.to_le_bytes()); // SizeOfBlock меньше заголовка
        let mut sites = Vec::new();
        let err = pointer_sites(0x1000_0000, &dir, 32, &mut sites).expect_err("refused");
        assert!(err.contains("SizeOfBlock"), "{err}");
        assert_eq!(sites, vec![0x1000_2010]);
        let mut none = Vec::new();
        assert!(pointer_sites(0, &dir[..5], 32, &mut none).is_err(), "a torn header");
        assert!(pointer_sites(0, &[], 32, &mut none).is_ok(), "no directory, no sites");
    }
}
