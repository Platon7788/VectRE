//! Дамп, сохранённый как PE, часто несёт битую цепочку base relocations.
//! Анализ идёт по предпочитаемой базе, релокации ему не нужны — а
//! загрузчик rdex разбирает цепочку всегда и отказывает на первом битом
//! блоке. Здесь — хирургия заголовка: копия файла с обнулённой директорией
//! релокаций, чтобы открыть образ и назвать причину в диагностике.
//!
//! И второе: [`PointerRelocations`] — где в образе лежат абсолютные адреса
//! (листингу — указатели в данных, даже если цель ещё ничем не названа):
//! цепочку обходит rdex, отсюда — только выбор слотов из её записей.

use rdex::facts::{
    IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHADJ, IMAGE_REL_BASED_HIGHLOW, LoadNote, PeImage,
    RelocationBlock, RelocationWalkError, relocation_blocks_typed,
};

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
    /// Что сказал обход цепочки каждого модуля (или образа), с его именем
    /// впереди: заметки rdex (`PE1001`, `PE1015`, срез обхода у потолка
    /// `PE0134`, … — все, с кодом, без выбора по коду) и отказ — по строке,
    /// текст rdex как есть. У PE (`image: …`) те же строки — в
    /// `Image::diagnostics` (F12b); у модуля дампа
    /// (`relocation directory of <модуль> at <база>: …`) — в
    /// `vect_db::image_diagnostics` (F26): модули дампа обходятся лениво.
    pub refused: Vec<String>,
}

/// Слоты-указатели модуля по его base relocations — в `out`; что не так с
/// цепочкой — строками в ответе (пусто — всё прочитано).
///
/// Цепочку обходит rdex (`relocation_blocks_of_typed`, R17.1, блок 10
/// фасада) — правилом загрузчика (`LdrRelocateImageWithBias`, сверено с
/// хостом в `rdex/tests/loader_parity_oracle.rs`): блок меньше заголовка,
/// длиннее остатка директории, хвост короче заголовка, больше
/// `MAX_RELOCATION_BLOCKS` блоков, директория вне образа — отказ, текстом
/// rdex; блоки до отказа остаются (дамп, сохранённый как PE, часто несёт
/// битую цепочку, а начало её — те же блоки загрузчика). Нечётный
/// `SizeOfBlock` (`PE1001`, `Engine.dll`) загрузчик принимает — и мы.
///
/// Из записей берётся слот ширины образа (`HIGHLOW` у PE32, `DIR64` у
/// PE32+; прочие виды — не слот указателя этой ширины) — со своими двумя
/// правилами, строже прежней копии обхода:
/// - запись за `HIGHADJ` — не релокация, а младшие 16 бит его слагаемого
///   (PE/COFF: «this base relocation occupies two slots»; загрузчик её
///   съедает, `apply_relocations` rdex — тоже): её вид — мусор, и
///   `HIGHLOW` там — не слот;
/// - слот, не лежащий целиком в `SizeOfImage` модуля, — не слот этого
///   модуля (загрузчик упал бы на записи, `apply_relocations` отказывает):
///   у дампа он лёг бы на чужой модуль. Такие отброшены и названы числом.
///
/// F12 (rdex 12): `PeImage` больше не `RelocationSource` — цепочку над ним
/// обходит `relocation_blocks_typed`. Блок может перечислять меньше
/// `(SizeOfBlock - 8) / 2` записей, когда записи лежат в заполнении нулями
/// (заметка `PE1015`): каждая пропущенная — `(ABSOLUTE, 0)`, no-op
/// загрузчика, так что слоты те же.
pub(crate) fn pointer_sites(base: u64, pe: &PeImage, bits: u32, out: &mut Vec<u64>) -> Vec<String> {
    sites_of_blocks(base, relocation_blocks_typed(pe), pe.image().len() as u64, bits, out)
}

/// Слоты из обхода цепочки (`walk`) модуля размером `size` байт: общая
/// часть [`pointer_sites`] и тестов над голой директорией.
fn sites_of_blocks(
    base: u64,
    walk: Result<(Vec<RelocationBlock>, Vec<LoadNote>), RelocationWalkError>,
    size: u64,
    bits: u32,
    out: &mut Vec<u64>,
) -> Vec<String> {
    // F12b: заметки обхода (`PE1001`, `PE1015`, … — всё, что rdex принял
    // по правилу загрузчика) — каждая строкой, с кодом (`Display` rdex:
    // `PE1015: …`), без выбора по коду; прежде `Ok` их отбрасывал. У отказа
    // — заметки о блоках до него, затем его текст.
    let (blocks, notes, refusal) = match walk {
        Ok((blocks, notes)) => (blocks, notes, None),
        Err(refused) => (refused.blocks, refused.notes, Some(refused.reason)),
    };
    let mut problems: Vec<String> = notes.iter().map(ToString::to_string).collect();
    problems.extend(refusal);
    let (want, width) =
        if bits == 64 { (IMAGE_REL_BASED_DIR64, 8) } else { (IMAGE_REL_BASED_HIGHLOW, 4) };
    let mut outside = 0usize;
    for block in &blocks {
        let mut entries = block.entries.iter();
        while let Some(&(kind, offset)) = entries.next() {
            if kind == IMAGE_REL_BASED_HIGHADJ {
                entries.next();
                continue;
            }
            if kind != want {
                continue;
            }
            let rva = u64::from(block.page_rva) + u64::from(offset);
            if rva + width > size {
                outside += 1;
                continue;
            }
            out.push(base.saturating_add(rva));
        }
    }
    if outside != 0 {
        problems.push(format!(
            "{outside} relocation site(s) outside the image's {size:#x} bytes dropped"
        ));
    }
    problems
}

fn read32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdex::facts::{RelocationSource, relocation_blocks_of_typed};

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

    /// Образ `size` байт с директорией `dir` на RVA 0x100 (директория —
    /// только её байты; обход читает только их).
    struct Module {
        bytes: Vec<u8>,
        dir: Option<(u32, u32)>,
    }

    impl Module {
        fn new(dir: &[u8], size: usize) -> Self {
            let mut bytes = vec![0u8; size.max(0x100 + dir.len())];
            bytes[0x100..0x100 + dir.len()].copy_from_slice(dir);
            let dir = (!dir.is_empty()).then_some((0x100, dir.len() as u32));
            Self { bytes, dir }
        }
    }

    impl RelocationSource for Module {
        fn image_bytes(&self) -> &[u8] {
            &self.bytes
        }
        fn relocation_directory(&self) -> Option<(u32, u32)> {
            self.dir
        }
    }

    fn sites(base: u64, dir: &[u8], size: usize, bits: u32) -> (Vec<u64>, Vec<String>) {
        let mut out = Vec::new();
        let module = Module::new(dir, size);
        let size = module.bytes.len() as u64;
        let problems =
            sites_of_blocks(base, relocation_blocks_of_typed(&module), size, bits, &mut out);
        (out, problems)
    }

    #[test]
    fn pointer_sites_take_the_image_width_and_skip_padding_and_other_kinds() {
        // Второй блок — нечётной длины (10 байт, как у `Engine.dll`):
        // загрузчик его принимает.
        let mut dir = block(
            0x2000,
            &[(IMAGE_REL_BASED_HIGHLOW, 0x10), (0, 0), (IMAGE_REL_BASED_DIR64, 0x18)],
        );
        dir.extend(block(0x3000, &[(IMAGE_REL_BASED_HIGHLOW, 0xFFC)]));
        // Оба блока нечётной длины — у каждого заметка `PE1001` (F12b: заметки
        // обхода — строками ответа, с кодом).
        let (kept, said) = sites(0x1000_0000, &dir, 0x4000, 32);
        assert_eq!(kept, vec![0x1000_2010, 0x1000_3FFC]);
        assert_eq!(codes(&said), ["PE1001", "PE1001"], "{said:?}");
        let (kept, said) = sites(0x1_4000_0000, &dir, 0x4000, 64);
        assert_eq!(kept, vec![0x1_4000_2018]);
        assert_eq!(codes(&said), ["PE1001", "PE1001"], "{said:?}");
    }

    /// Код заметки в начале строки (`PE1001: …`), иначе вся строка.
    fn codes(said: &[String]) -> Vec<&str> {
        said.iter().map(|s| s.split_once(": ").map_or(s.as_str(), |(c, _)| c)).collect()
    }

    #[test]
    fn a_broken_block_is_refused_but_what_came_before_it_is_kept() {
        let mut dir = block(0x2000, &[(IMAGE_REL_BASED_HIGHLOW, 0x10)]);
        dir.extend(0x3000u32.to_le_bytes());
        dir.extend(4u32.to_le_bytes()); // SizeOfBlock меньше заголовка
        let (kept, problems) = sites(0x1000_0000, &dir, 0x4000, 32);
        assert_eq!(kept, vec![0x1000_2010]);
        // Заметка о блоке до отказа (`PE1001`: 0xA байт), затем отказ.
        assert!(
            matches!(&problems[..], [n, p] if n.starts_with("PE1001: ") && p.contains("SizeOfBlock 0x4")),
            "{problems:?}"
        );
        let (_, torn) = sites(0, &dir[..5], 0x4000, 32);
        assert!(matches!(&torn[..], [p] if p.contains("byte(s) left")), "a torn header: {torn:?}");
        assert_eq!(sites(0, &[], 0x4000, 32), (vec![], vec![]), "no directory, no sites");
    }

    /// RV-F2 (R17.1): запись за `HIGHADJ` — младшие 16 бит его слагаемого,
    /// не релокация, даже если её старшие биты читаются как `HIGHLOW`.
    #[test]
    fn the_entry_after_highadj_is_its_parameter_not_a_site() {
        let dir = block(
            0x2000,
            &[
                (IMAGE_REL_BASED_HIGHADJ, 0x40),
                (IMAGE_REL_BASED_HIGHLOW, 0x234), // слагаемое 0x3234
                (IMAGE_REL_BASED_HIGHLOW, 0x50),
            ],
        );
        let (kept, said) = sites(0x1000_0000, &dir, 0x4000, 32);
        assert_eq!(kept, vec![0x1000_2050]);
        assert_eq!(codes(&said), ["PE1001"], "0xE bytes: {said:?}");
    }

    /// F26 (R26.1): ленивый обход, вставший у потолка записей, кончает
    /// заметки `LoadNote::RelocationSitesCapped` — `PE0134`, не из
    /// `LoadNote::CODES` (там только поблажки загрузчика). Строки идут по
    /// `code()`/`Display`, без выбора, так что срез доходит строкой с кодом,
    /// последней, а слоты — те, что обход оставил.
    #[test]
    fn a_walk_cut_at_its_ceiling_is_a_pe0134_line() {
        let cut = LoadNote::RelocationSitesCapped { limit: 1, kept: 1, omitted: 6 };
        assert!(!LoadNote::CODES.contains(&cut.code()), "PE0134 is no leniency");
        let blocks = vec![RelocationBlock {
            page_rva: 0x2000,
            size_of_block: 8 + 2 * 7,
            entries: vec![(IMAGE_REL_BASED_DIR64, 0x10)],
        }];
        let unaligned =
            LoadNote::UnalignedRelocationBlock { page_rva: 0x2000, size_of_block: 0x16 };
        let mut out = Vec::new();
        let said = sites_of_blocks(
            0x1_4000_0000,
            Ok((blocks, vec![unaligned, cut])),
            0x4000,
            64,
            &mut out,
        );
        assert_eq!(out, [0x1_4000_2010]);
        assert_eq!(codes(&said), ["PE1001", "PE0134"], "{said:?}");
    }

    /// RV-F2 (R17.1): слот, не лежащий целиком в `SizeOfImage`, — не слот
    /// модуля (у дампа он лёг бы на соседа); отброшен и назван.
    #[test]
    fn a_site_past_the_image_is_dropped_and_named() {
        let dir = block(0x3000, &[(IMAGE_REL_BASED_DIR64, 0xFF8), (IMAGE_REL_BASED_DIR64, 0xFFC)]);
        let (kept, problems) = sites(0x1_4000_0000, &dir, 0x4000, 64);
        assert_eq!(kept, vec![0x1_4000_3FF8]);
        assert_eq!(problems, vec!["1 relocation site(s) outside the image's 0x4000 bytes dropped"]);
        // Страница целиком за образом — тоже.
        let far = block(0x8000, &[(IMAGE_REL_BASED_HIGHLOW, 0)]);
        assert_eq!(sites(0x1000_0000, &far, 0x4000, 32).0, Vec::<u64>::new());
    }
}
