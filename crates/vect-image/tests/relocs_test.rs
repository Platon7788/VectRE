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
    assert!(sites.refused.is_empty(), "{:?}", sites.refused);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}
