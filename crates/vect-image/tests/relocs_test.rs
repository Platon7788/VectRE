mod pe_fixture;

use vect_image::Image;

#[test]
fn a_malformed_relocation_chain_does_not_close_the_image_but_is_named() {
    // Дамп, сохранённый как PE, часто несёт битую цепочку релокаций. Анализ
    // идёт по предпочитаемой базе — релокации не нужны, а образ нужен.
    // Свежие rdex могут принимать формы фиктивной цепочки без ошибки —
    // тогда «relocation table ignored» diagnostic не пишется. Инвариант,
    // за который мы держимся, — образ открывается по preferred-base и
    // читается; если rdex всё-таки отверг цепочку, diagnostic об этом
    // должен быть, но его отсутствие само по себе не регрессия.
    let file = pe_fixture::x64().with_reloc_dir(pe_fixture::PDATA_RVA, 16).build();
    let image = Image::open(&file).expect("the image opens without its relocation table");
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
    assert!(image.bytes_at(image.base() + u64::from(pe_fixture::TEXT_RVA), 1).is_some());
    for d in image.diagnostics() {
        if d.starts_with("relocation table ignored: ") {
            assert!(d.contains("malformed"), "{d}");
        }
    }
}

#[test]
fn an_image_with_a_good_or_absent_relocation_table_has_nothing_to_say() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.diagnostics().is_empty());
}

/// FID-1: места релокаций в коде — дополнение слотов в данных: у x86-образа
/// корпуса они есть (`push offset`, `call [__imp_X]`), все — в исполняемых
/// секциях, и ни одно не совпадает со слотом данных.
#[test]
fn code_relocations_are_the_executable_complement_of_pointer_relocations() {
    use vect_image::Cancel;
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/lua-x86-O2.exe");
    let Ok(file) = std::fs::read(&path) else { return };
    let image = Image::open(&file).expect("corpus image opens");
    let code = image.code_relocations(&Cancel::none()).expect("not cancelled");
    let data = image.pointer_relocations(&Cancel::none()).expect("not cancelled");
    assert!(code.refused.is_empty() && data.refused.is_empty());
    assert!(code.sites.len() > 100, "x86 code carries absolute addresses: {}", code.sites.len());
    assert!(code.sites.windows(2).all(|w| w[0] < w[1]), "sorted, no repeats");
    assert!(code.sites.iter().all(|&a| image.is_executable(a)), "every code site is in code");
    assert!(code.sites.iter().all(|a| data.sites.binary_search(a).is_err()), "disjoint");
}

/// F12 (rdex 12): блок релокаций, чьи записи уходят в заполнение нулями
/// секции, rdex обходит, не перечисляя записи в нулях (`(ABSOLUTE, 0)`,
/// no-op загрузчика), а считает их заметкой `PE1015`. Слоты указателей те
/// же: два `DIR64` из сырых данных — и всё.
#[test]
fn relocation_entries_in_zero_fill_are_counted_and_the_sites_are_unchanged() {
    use vect_image::Cancel;
    // Директория — в `.edata` с 0x100: 0x100 байт сырых данных, дальше нули.
    let dir_rva = pe_fixture::EDATA_RVA + 0x100;
    let mut file = pe_fixture::x64().with_reloc_dir(dir_rva, 0x400).build();
    let at = 0x400 + 2 * 0x200 + 0x100; // сырые данные `.edata` + 0x100
    pe_fixture::write32(&mut file, at, pe_fixture::PDATA_RVA); // VirtualAddress
    pe_fixture::write32(&mut file, at + 4, 0x400); // SizeOfBlock: 508 записей
    pe_fixture::write16(&mut file, at + 8, (0xA << 12) | 0x10); // DIR64
    pe_fixture::write16(&mut file, at + 10, (0xA << 12) | 0x18); // DIR64

    let pe = rdex::facts::PeImage::load(&file).expect("the chain is the loader's");
    let (blocks, notes) = rdex::facts::relocation_blocks_typed(&pe).expect("not refused");
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].entries.len() < (0x400 - 8) / 2, "zero-fill entries are not listed");
    assert!(notes.iter().any(|n| n.code() == "PE1015"), "{notes:?}");

    let image = Image::open(&file).expect("valid fixture");
    let sites = image.pointer_relocations(&Cancel::none()).expect("not cancelled");
    let base = image.base() + u64::from(pe_fixture::PDATA_RVA);
    assert_eq!(sites.sites, vec![base + 0x10, base + 0x18]);
    // F12b: заметка не теряется — ни в ответе обхода, ни в диагностике образа.
    let note = notes.iter().find(|n| n.code() == "PE1015").expect("noted").to_string();
    assert_eq!(sites.refused, vec![format!("image: {note}")]);
    assert_eq!(image.diagnostics(), [format!("relocation directory: {note}")]);
}

/// F12b: каждая заметка обхода цепочки — строкой `Image::diagnostics`, с
/// кодом, без выбора по коду. Фикстура — по образцу rdex
/// (`entries_left_out_mid_block_are_placed_by_their_note`): блок идёт из
/// сырых данных `.pdata` через её заполнение нулями в сырые данные `.edata`
/// (записи пропущены **в середине** блока — `PE1015`), а перед ним — блок
/// с нечётным `SizeOfBlock` (`PE1001`, как у `Engine.dll`). Слоты — те же,
/// что у загрузчика: по одному `DIR64` из каждого блока.
#[test]
fn every_relocation_walk_note_reaches_the_image_diagnostics_with_its_code() {
    use vect_image::Cancel;
    const DIR64: u16 = 0xA;
    let first = 0xA; // SizeOfBlock блока A: одна запись и два байта сверх
    let second = 0x1100; // блок B: до 0x310A — в сырые данные `.edata`
    let mut file = pe_fixture::x64().with_reloc_dir(pe_fixture::PDATA_RVA, first + second).build();
    let pdata_raw = 0x400 + 0x200; // сырые данные `.pdata` (RVA 0x2000)
    let edata_raw = pdata_raw + 0x200; // сырые данные `.edata` (RVA 0x3000)
    // Блок A: страница `.text`, `DIR64` на +0x20; загрузчик считает
    // (0xA - 8) / 2 = 1 запись и сдвигает указатель на 8 + 2 = 10 байт.
    pe_fixture::write32(&mut file, pdata_raw, pe_fixture::TEXT_RVA);
    pe_fixture::write32(&mut file, pdata_raw + 4, first);
    pe_fixture::write16(&mut file, pdata_raw + 8, (DIR64 << 12) | 0x20);
    // Блок B с 0x200A: его записи в `.pdata` — нули (ABSOLUTE, их образ
    // держит), 0x2200..0x3000 — заполнение нулями (не перечислены), в
    // `.edata` — `DIR64` на +0x10 первой записью, дальше снова нули.
    let b = pdata_raw + first as usize;
    pe_fixture::write32(&mut file, b, pe_fixture::TEXT_RVA);
    pe_fixture::write32(&mut file, b + 4, second);
    pe_fixture::write16(&mut file, edata_raw, (DIR64 << 12) | 0x10);

    // Что говорит сам rdex — ровно это (и только это) ждём в диагностике.
    let pe = rdex::facts::PeImage::load(&file).expect("the chain is the loader's");
    let (blocks, notes) = rdex::facts::relocation_blocks_typed(&pe).expect("not refused");
    assert_eq!(blocks.len(), 2);
    let mut codes: Vec<&str> = notes.iter().map(|n| n.code()).collect();
    codes.sort_unstable();
    assert_eq!(codes, ["PE1001", "PE1015"], "{notes:?}");

    let image = Image::open(&file).expect("the image opens");
    let want: Vec<String> = notes.iter().map(|n| format!("relocation directory: {n}")).collect();
    assert_eq!(image.diagnostics(), &want[..], "every note, in rdex's order, nothing else");
    for (line, note) in image.diagnostics().iter().zip(&notes) {
        assert!(line.contains(&format!("{}: ", note.code())), "the code is visible: {line}");
    }
    let code = image.code_relocations(&Cancel::none()).expect("not cancelled");
    let text = image.base() + u64::from(pe_fixture::TEXT_RVA);
    assert_eq!(code.sites, vec![text + 0x10, text + 0x20]);
    assert_eq!(code.refused.len(), notes.len(), "{:?}", code.refused);
}

/// F12b: цепочка, которая декодирует больше записей, чем байтов в файле на
/// них хватит (половина файла — FUZZ-F1 rdex 8307e8fb): у строгой загрузки —
/// отказ `SitesPastFile`, у загрузки для анализа (F30) — обрез по потолку
/// (`PE0134`); заметки — строками `Image::diagnostics`, образ открывается. Как её получить: `.pdata` и `.edata` отображают одни и те же
/// 0x600 байт файла (с 0x400), и один блок идёт из сырых данных одной через
/// заполнение нулями в сырые данные другой — одни байты перечислены дважды.
#[test]
fn a_chain_past_the_file_is_cut_by_name_in_the_diagnostics() {
    use rdex::facts::LoadNote;
    use vect_image::Cancel;
    let mut file = pe_fixture::x64().with_reloc_dir(pe_fixture::PDATA_RVA, 0x1600).build();
    assert_eq!(file.len(), 0xA00, "the ceiling is 0x500 entries");
    let sections = 0x80 + 4 + 20 + 0x70 + 16 * 8;
    for header in [sections + 40, sections + 80] {
        pe_fixture::write32(&mut file, header + 16, 0x600); // SizeOfRawData
        pe_fixture::write32(&mut file, header + 20, 0x400); // PointerToRawData
    }
    // Записи — ABSOLUTE с ненулевым смещением: no-op, но байты — файла.
    for at in (0x400..0xA00).step_by(2) {
        pe_fixture::write16(&mut file, at, 1);
    }
    pe_fixture::write32(&mut file, 0x400, pe_fixture::TEXT_RVA);
    pe_fixture::write32(&mut file, 0x404, 0x1600);

    // Образ открывается загрузкой для анализа (`load_lenient`, F30): обход
    // цепочки на нём упирается в потолок записей и режет её (`PE0134`), а
    // не отвергает целиком — записи до обреза остаются.
    let (pe, _) = rdex::facts::PeImage::load_lenient(&file).expect("lenient load");
    let (_, notes) = rdex::facts::relocation_blocks_typed(&pe).expect("cut, not refused");
    assert!(
        notes.iter().any(|n| matches!(n, LoadNote::RelocationSitesCapped { limit: 0x500, .. })),
        "{notes:?}"
    );

    let image = Image::open(&file).expect("the image opens");
    // Заметки обхода (здесь — `PE1015` заполнения нулями и обрез `PE0134`).
    let said: Vec<String> = notes.iter().map(ToString::to_string).collect();
    assert!(said.len() > 1, "{said:?}");
    let want: Vec<String> = said.iter().map(|s| format!("relocation directory: {s}")).collect();
    assert_eq!(image.diagnostics(), &want[..]);
    let sites = image.pointer_relocations(&Cancel::none()).expect("not cancelled");
    let want: Vec<String> = said.iter().map(|s| format!("image: {s}")).collect();
    assert_eq!(sites.refused, want);
}
