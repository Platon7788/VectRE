//! F24: модуль v1 с таблицей импорта, перестроенной дампером в `.idata2`
//! за исходным `SizeOfImage`. rdex держит этот хвост вне адресного
//! пространства (приложение дампера) и восстанавливает `SizeOfImage`;
//! импорты модуля всё равно читаются — из приложения и `SizeOfImage`
//! дампера (`snapshot/appendix.rs`), одной строкой диагностики.

use super::*;

const IDATA2: u32 = pe_fixture::SIZE_OF_IMAGE;

fn w16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn w32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Модуль в раскладке памяти с `.idata2` на одну страницу: дескриптор
/// `KERNEL32.dll`, два импорта по имени (`Sleep`, `ExitProcess`), IAT на
/// `IDATA2 + 0x100`; `SizeOfImage` и число секций — как пишет дампер.
fn module_with_idata2() -> Vec<u8> {
    let mut b = module(MAIN, vec![]);
    b.resize(IDATA2 as usize + 0x1000, 0);
    let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(b[pe + 6..pe + 8].try_into().unwrap());
    let opt_size = u16::from_le_bytes(b[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let opt = pe + 24;
    w16(&mut b, pe + 6, sections + 1);
    w32(&mut b, opt + 56, IDATA2 + 0x1000);
    // Директория импорта (индекс 1) — в `.idata2`.
    w32(&mut b, opt + 96 + 8, IDATA2);
    w32(&mut b, opt + 96 + 12, 40);
    let sh = opt + opt_size + usize::from(sections) * 40;
    b[sh..sh + 8].copy_from_slice(b".idata2\0");
    w32(&mut b, sh + 8, 0x1000);
    w32(&mut b, sh + 12, IDATA2);
    w32(&mut b, sh + 16, 0x1000);
    w32(&mut b, sh + 20, IDATA2);
    w32(&mut b, sh + 36, 0xC000_0040);
    let at = |rva: u32| rva as usize;
    let (name, int, iat) = (IDATA2 + 0x60, IDATA2 + 0x80, IDATA2 + 0x100);
    let (sleep, exit) = (IDATA2 + 0xA0, IDATA2 + 0xB0);
    w32(&mut b, at(IDATA2), int);
    w32(&mut b, at(IDATA2) + 12, name);
    w32(&mut b, at(IDATA2) + 16, iat);
    b[at(name)..at(name) + 13].copy_from_slice(b"KERNEL32.dll\0");
    for (i, hint) in [sleep, exit].into_iter().enumerate() {
        w32(&mut b, at(int) + 4 * i, hint);
        w32(&mut b, at(iat) + 4 * i, hint);
    }
    b[at(sleep) + 2..at(sleep) + 8].copy_from_slice(b"Sleep\0");
    b[at(exit) + 2..at(exit) + 14].copy_from_slice(b"ExitProcess\0");
    b
}

#[test]
fn imports_rebuilt_past_size_of_image_are_read_from_the_dumpers_appendix() {
    let dir = v1("idata2");
    write(&dir, "app.exe", &module_with_idata2());
    let mut m = v1_manifest();
    m["main"]["bytes"] = json!(IDATA2 + 0x1000);
    write_json(&dir, "dump_manifest.json", &m);
    let image = open(&dir).unwrap();
    let names: Vec<(Option<&str>, u64)> = image
        .imports_slice()
        .iter()
        .filter(|i| i.importer.as_deref() == Some("app.exe"))
        .map(|i| (i.name.as_deref(), i.iat_addr))
        .collect();
    let iat = MAIN + u64::from(IDATA2) + 0x100;
    assert_eq!(
        names,
        [(Some("Sleep"), iat), (Some("ExitProcess"), iat + 4)],
        "{:#?}",
        image.diagnostics()
    );
    let line = image
        .diagnostics()
        .iter()
        .find(|l| {
            l.starts_with("imports of 1 module(s) read from the dumper's rebuilt import table")
        })
        .expect("one line for the module");
    assert!(line.ends_with("app.exe"), "{line}");
    assert!(!image.diagnostics().iter().any(|l| l.starts_with("import directory of app.exe")));
    // Анализ байтов `.idata2` не видит: это приложение дампера, не память.
    assert_eq!(image.bytes_at(MAIN + u64::from(IDATA2), 1), None);
}
