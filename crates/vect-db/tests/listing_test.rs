//! `listing` — тот же обход блока, что у `vect_print::vir`: адреса, текст и
//! байты инструкций совпадают с тем, что печатает `vectre vir`, а байты —
//! из тех же страниц, что читают запросы.

use vect_analysis::CodeSource;
use vect_db::queries::{Function, cfg, disassembler};
use vect_db::{PageSource, listing, open};
use vect_lift::x86::X86Lifter;

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn the_listing_of_the_entry_function_matches_vir_addresses_and_text() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let entry = img.parsed(&db).entry_point().unwrap();
    let f = Function::new(&db, entry);
    let l = listing(&db, img, f);
    let cfg = cfg(&db, img, f);
    assert_eq!(l.blocks.len(), cfg.len());
    assert!(l.blocks.windows(2).all(|w| w[0].start < w[1].start), "blocks not sorted by start");
    assert!(l.blocks.iter().all(|b| !b.insns.is_empty()), "an empty block in the listing");

    // Входной блок: адреса и текст те же, что печатает `vectre vir` (ядро
    // одно — `Decoded::text`). Не `blocks[0]`: блоки листинга по адресу, а
    // у точки входа notepad64 есть блок ниже её самой.
    let first = l.blocks.iter().find(|b| b.start == entry).expect("the entry block is listed");
    let vir = vect_print::vir(
        "x",
        64,
        cfg.block(cfg.entry().unwrap()),
        &PageSource::new(&db, img),
        &disassembler(64),
        &X86Lifter::new(64),
    );
    for insn in &first.insns {
        assert!(
            vir.contains(&format!("{:#018x}  {}", insn.addr, insn.text)),
            "{:#x} {}",
            insn.addr,
            insn.text
        );
    }
    // Инструкции идут подряд: следующая начинается там, где кончилась эта.
    for w in first.insns.windows(2) {
        assert_eq!(w[0].addr + w[0].bytes.len() as u64, w[1].addr);
    }
    // Байты — те же страницы.
    let src = PageSource::new(&db, img);
    for insn in &first.insns {
        assert_eq!(src.bytes_at(insn.addr, insn.bytes.len()).unwrap(), &insn.bytes[..]);
    }
    // Преемники — начала блоков листинга.
    let starts: Vec<u64> = l.blocks.iter().map(|b| b.start).collect();
    for b in &l.blocks {
        for s in &b.succs {
            assert!(starts.contains(s), "successor {s:#x} is not a block start");
        }
    }
}
