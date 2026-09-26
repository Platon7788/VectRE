//! Общее для целей фаззинга: структурные генераторы входов из
//! [`Unstructured`] и сверки, которые цели зовут после разбора.
//!
//! Генераторы строят то, до чего байтовые мутации доходят редко: модуль PE
//! в раскладке памяти (заголовки, три секции, цепочка релокаций) и minidump
//! с тысячами регионов — перекрытых, нулевых, у потолка адресного
//! пространства, с объявленными счётчиками больше, чем записей (BD-9).
//! Сам формат дампа — тот же построитель, что у тестов `vect-image`
//! (`tests/common/minidump.rs`, через `#[path]`), не копия.

use libfuzzer_sys::arbitrary::{Result, Unstructured};
use vect_image::Image;

#[path = "../../tests/common/minidump.rs"]
pub mod minidump;

use minidump::{put16, put32, put64};

/// Размер модуля, который строит [`mapped_module`].
pub const MODULE_SIZE: u32 = 0x4000;

/// Адреса, на которых ломается арифметика: ноль, страницы, база x64, потолок.
const INTERESTING_ADDRS: &[u64] = &[
    0,
    0x1000,
    0x7FFE_0000,
    0x1000_0000,
    0x1_4000_0000,
    0x7FFF_FFFF_0000,
    u64::MAX - 0x3FFF,
    u64::MAX - 0xFFF,
    u64::MAX,
];

/// Редкое решение: `n` из 256. Исчерпанный вход (`arbitrary` отдаёт нули)
/// — «нет», чтобы хвост без данных не включал порчу каждый раз.
fn rare(u: &mut Unstructured, n: u8) -> Result<bool> {
    Ok(u.arbitrary::<u8>()? > u8::MAX - n)
}

/// Адрес: из крайних, выровненный на страницу или произвольный.
pub fn address(u: &mut Unstructured) -> Result<u64> {
    Ok(match u.int_in_range(0u8..=3)? {
        0 => *u.choose(INTERESTING_ADDRS)?,
        1 => u.arbitrary::<u64>()? & !0xFFF,
        2 => u.arbitrary::<u32>()?.into(),
        _ => u.arbitrary()?,
    })
}

/// Модуль PE (`MODULE_SIZE` байт, раскладка памяти: RVA == смещение) с
/// базой `base`: заголовки, `.text` (исполняемая), `.rdata`, `.reloc` с
/// цепочкой — из правильных блоков или сырыми байтами, — и несколько
/// испорченных байт заголовков. PE32 или PE32+ — по входу.
pub fn mapped_module(u: &mut Unstructured, base: u64) -> Result<Vec<u8>> {
    let wide: bool = u.arbitrary()?;
    let mut m = vec![0u8; MODULE_SIZE as usize];
    m[0..2].copy_from_slice(b"MZ");
    put32(&mut m, 0x3C, 0x80);
    m[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    put16(&mut m, coff, if wide { 0x8664 } else { 0x014C });
    put16(&mut m, coff + 2, 3);
    let opt_size: u16 = if wide { 0xF0 } else { 0xE0 };
    put16(&mut m, coff + 16, opt_size);
    put16(&mut m, coff + 18, 0x2022);
    let opt = coff + 20;
    put16(&mut m, opt, if wide { 0x20B } else { 0x10B });
    put32(&mut m, opt + 16, 0x1000);
    if wide {
        put64(&mut m, opt + 24, base);
    } else {
        put32(&mut m, opt + 28, base as u32);
    }
    put32(&mut m, opt + 32, 0x1000);
    put32(&mut m, opt + 36, 0x200);
    put32(&mut m, opt + 56, MODULE_SIZE);
    put32(&mut m, opt + 60, 0x400);
    let (count_at, dirs) = if wide { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
    put32(&mut m, count_at, 16);

    let relocs = relocation_chain(u, wide)?;
    put32(&mut m, dirs + 5 * 8, 0x3000);
    put32(&mut m, dirs + 5 * 8 + 4, relocs.len() as u32);
    m[0x3000..0x3000 + relocs.len()].copy_from_slice(&relocs);

    let sections = opt + usize::from(opt_size);
    for (i, (name, rva, chars)) in [
        (b".text\0\0\0", 0x1000u32, 0x6000_0020u32),
        (b".rdata\0\0", 0x2000, 0x4000_0040),
        (b".reloc\0\0", 0x3000, 0x4200_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let s = sections + i * 40;
        m[s..s + 8].copy_from_slice(name);
        put32(&mut m, s + 8, 0x1000);
        put32(&mut m, s + 12, rva);
        put32(&mut m, s + 16, 0x1000);
        put32(&mut m, s + 20, rva);
        put32(&mut m, s + 36, chars);
    }
    // Код и данные: что дал вход (указатели в `.rdata` — на что угодно).
    for (at, len) in [(0x1000usize, 0x1000usize), (0x2000, 0x1000)] {
        let take = u.int_in_range(0..=len)?;
        let bytes = u.bytes(take.min(u.len()))?;
        m[at..at + bytes.len()].copy_from_slice(bytes);
    }
    // Порча заголовков: поле, сдвинутое на байт, — там, где разбор верит.
    for _ in 0..u.int_in_range(0u8..=4)? {
        let at = u.int_in_range(0usize..=0x3FF)?;
        m[at] = u.arbitrary()?;
    }
    Ok(m)
}

/// Цепочка base relocations (≤ 0x1000 байт): правильные блоки с записями
/// любых видов или сырые байты.
fn relocation_chain(u: &mut Unstructured, wide: bool) -> Result<Vec<u8>> {
    if rare(u, 64)? {
        let n = u.int_in_range(0usize..=0x1000)?;
        return Ok(u.bytes(n.min(u.len()))?.to_vec());
    }
    let mut out = Vec::new();
    for _ in 0..u.int_in_range(0u8..=6)? {
        let page: u32 = if u.ratio(3u8, 4)? {
            u32::from(u.int_in_range(0u8..=5)?) * 0x1000
        } else {
            u.arbitrary()?
        };
        let count = u.int_in_range(0usize..=64)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let kind: u16 = match u.int_in_range(0u8..=5)? {
                0 => 0,
                1..=3 => {
                    if wide {
                        10
                    } else {
                        3
                    }
                }
                4 => 4,
                _ => u.int_in_range(0u16..=15)?,
            };
            entries.push((kind << 12) | u.int_in_range(0u16..=0xFFF)?);
        }
        let declared = if rare(u, 32)? { u.arbitrary()? } else { (8 + 2 * entries.len()) as u32 };
        if out.len() + 8 + 2 * entries.len() > 0x1000 {
            break;
        }
        out.extend(page.to_le_bytes());
        out.extend(declared.to_le_bytes());
        for e in entries {
            out.extend(e.to_le_bytes());
        }
    }
    Ok(out)
}

/// Потолок байт данных регионов одного дампа: регионов — тысячи, данных —
/// немного (память фаззера — не предмет проверки).
const DUMP_DATA_MAX: usize = 1 << 20;

/// Minidump из входа: модули PE (заголовки в захваченной памяти — целиком
/// или обрезанные), серия регионов по шаблону (до 20 000: база, шаг —
/// нулевой шаг и шаг меньше размера дают перекрытия, — размер, нулевые
/// размеры), отдельные регионы у крайних адресов, `MemoryInfoListStream`
/// по части регионов и, иногда, объявленные счётчики списков больше записей.
pub fn many_regions_dump(u: &mut Unstructured) -> Result<Vec<u8>> {
    let mut data: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut modules: Vec<(u64, u32, String)> = Vec::new();
    let mut budget = DUMP_DATA_MAX;

    for i in 0..u.int_in_range(0u8..=4)? {
        let base = address(u)?;
        let mut image = mapped_module(u, base)?;
        // Захвачено не всё: обрезанный модуль — дамп без страниц `.reloc`.
        let captured = if rare(u, 64)? { u.int_in_range(0..=image.len())? } else { image.len() };
        image.truncate(captured.min(budget));
        budget -= image.len();
        let size = match u.int_in_range(0u8..=5)? {
            0 => 0,
            1 => u.arbitrary()?,
            _ => MODULE_SIZE,
        };
        modules.push((base, size, format!(r"C:\m{i}.dll")));
        data.push((base, image));
    }

    // Серия: `count` регионов по `size` байт с шагом `stride`.
    let count = match u.int_in_range(0u8..=3)? {
        0 => 0,
        1 => u.int_in_range(1usize..=64)?,
        2 => u.int_in_range(64usize..=2_000)?,
        _ => u.int_in_range(2_000usize..=20_000)?,
    };
    let start = address(u)?;
    let size = u.int_in_range(0usize..=64)?;
    // Шаг: вплотную, с зазором, по странице, любой — и изредка меньше
    // размера (перекрытия: rdex отказывает таким дампам по имени, и
    // чаще — значило бы редко доходить до листинга).
    let stride: u64 = if rare(u, 16)? {
        u.int_in_range(0..=size as u64)?
    } else {
        match u.int_in_range(0u8..=3)? {
            0 => size as u64,
            1 => size as u64 + u.int_in_range(1u64..=0x40)?,
            2 => 0x1000,
            _ => u.arbitrary()?,
        }
    };
    let fill: u8 = u.arbitrary()?;
    for k in 0..count {
        if size > budget {
            break;
        }
        budget -= size;
        data.push((start.wrapping_add(stride.wrapping_mul(k as u64)), vec![fill; size]));
    }
    // И отдельные регионы — где угодно, в том числе поверх модулей.
    for _ in 0..u.int_in_range(0u8..=8)? {
        let at = address(u)?;
        let len = u.int_in_range(0usize..=0x2000)?.min(budget);
        budget -= len;
        let mut bytes = vec![0u8; len];
        let given = u.bytes(len.min(u.len()))?;
        bytes[..given.len()].copy_from_slice(given);
        data.push((at, bytes));
    }

    let mut info = Vec::new();
    if u.arbitrary()? {
        for (at, bytes) in data.iter().take(u.int_in_range(0usize..=256)?) {
            let protect = *u.choose(&[0x02u32, 0x04, 0x20, 0x40, 0x01, 0])?;
            info.push((*at, bytes.len() as u64, protect));
        }
    }

    let ranges: Vec<(u64, &[u8])> = data.iter().map(|(a, b)| (*a, b.as_slice())).collect();
    let module_refs: Vec<(u64, u32, &str)> =
        modules.iter().map(|(b, s, n)| (*b, *s, n.as_str())).collect();
    let mut dump = minidump::minidump_with_info(&ranges, &module_refs, &info);
    // Объявленные счётчики: `NumberOfMemoryRanges` и `NumberOfModules`
    // больше (или меньше) записанных.
    // Записи каталога потоков: 32 + 12 — MemoryList, 32 + 24 — ModuleList.
    for entry in [32usize + 12, 32 + 24] {
        if rare(u, 16)? {
            let rva = u32::from_le_bytes(dump[entry + 8..entry + 12].try_into().unwrap());
            put32(&mut dump, rva as usize, u.arbitrary()?);
        }
    }
    Ok(dump)
}

/// Сверки после открытия: всё, что читает листинг и навигатор, — и
/// инварианты, которые обещает документация.
pub fn exercise_layout(image: &Image) {
    let sections = image.listing_sections();
    for w in sections.windows(2) {
        assert!(w[0].start <= w[1].start, "listing_sections not sorted: {w:?}");
    }
    for s in &sections {
        assert!(s.start < s.end, "empty listing section {s:?}");
    }

    let relocs = image.pointer_relocations(&vect_image::Cancel::none()).expect("not cancelled");
    for w in relocs.sites.windows(2) {
        assert!(w[0] < w[1], "pointer sites not sorted and unique: {w:?}");
    }
    for &site in relocs.sites.iter().take(4096) {
        let _ = image.bytes_at(site, 8);
    }

    // `module_at` против линейного поиска: из содержащих адрес — с
    // наибольшей базой, при равных базах — первый по списку.
    let modules = image.modules();
    let mut probes: Vec<u64> = Vec::new();
    for m in modules.iter().take(64) {
        let end = m.base.saturating_add(m.size);
        probes.extend([m.base, m.base.wrapping_sub(1), end.wrapping_sub(1), end]);
    }
    for s in sections.iter().take(256) {
        probes.extend([s.start, s.end.wrapping_sub(1), s.end]);
    }
    for addr in probes {
        let want = modules
            .iter()
            .enumerate()
            .filter(|(_, m)| m.size != 0 && m.base <= addr && addr - m.base < m.size)
            .min_by(|(i, a), (j, b)| b.base.cmp(&a.base).then(i.cmp(j)))
            .map(|(_, m)| m);
        let got = image.module_at(addr);
        assert_eq!(
            got.map(|m| (m.base, m.size, &m.name)),
            want.map(|m| (m.base, m.size, &m.name)),
            "module_at({addr:#x})"
        );
        let _ = image.bytes_at(addr, 16);
        let _ = image.is_executable(addr);
    }
}
