use super::*;
use crate::line_build::{code_text, data_directive};
use crate::listing_doc::ListingDoc;
use crate::worker::ChunkProbe;
use egui_listing::TokenClass;
use vect_db::LayoutKind;

const BASE: u64 = 0x1000_0000;
const TEXT: u64 = BASE + 0x1000;
const RDATA: u64 = BASE + 0x2000;
mod frame;

const WIDE: &str = "CClientSocket::OnUserConnect";

/// PE32 x86: `.text` (RX) по RVA 0x1000 и `.rdata` (R) по 0x2000, по
/// странице каждая; вход — начало `.text`.
fn pe32(text: &[u8], rdata: &[u8]) -> Vec<u8> {
    pe32_with(text, rdata, 0x1000, None)
}

/// Секция образа-образца: имя, RVA, размер (виртуальный = сырой),
/// характеристики, байты.
type SampleSection<'a> = (&'a [u8], u32, u32, u32, &'a [u8]);

/// [`pe32`] с `.rdata` размером `rdata_size` и, если дана, таблицей
/// base relocations в секции `.reloc` сразу за `.rdata`.
fn pe32_with(text: &[u8], rdata: &[u8], rdata_size: u32, reloc: Option<&[u8]>) -> Vec<u8> {
    let reloc_rva = 0x2000 + rdata_size;
    let mut sections: Vec<SampleSection<'_>> = vec![
        (b".text", 0x1000, 0x1000, 0x6000_0020, text),
        (b".rdata", 0x2000, rdata_size, 0x4000_0040, rdata),
    ];
    if let Some(r) = reloc {
        sections.push((b".reloc", reloc_rva, 0x1000, 0x4200_0040, r));
    }
    let w16 = |f: &mut [u8], at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |f: &mut [u8], at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let image_end = sections.iter().map(|s| s.1 + s.2).max().unwrap_or(0x1000);
    let mut f = vec![0u8; 0x400 + (image_end - 0x1000) as usize];
    f[0..2].copy_from_slice(b"MZ");
    w32(&mut f, 0x3C, 0x80);
    f[0x80..0x84].copy_from_slice(b"PE\0\0");
    let fh = 0x84;
    w16(&mut f, fh, 0x014C);
    w16(&mut f, fh + 2, sections.len() as u16);
    w16(&mut f, fh + 16, 0xE0);
    w16(&mut f, fh + 18, 0x0102);
    let oh = fh + 20;
    w16(&mut f, oh, 0x010B);
    w32(&mut f, oh + 0x04, 0x1000);
    w32(&mut f, oh + 0x10, 0x1000);
    w32(&mut f, oh + 0x14, 0x1000);
    w32(&mut f, oh + 0x1C, BASE as u32);
    w32(&mut f, oh + 0x20, 0x1000);
    w32(&mut f, oh + 0x24, 0x200);
    w16(&mut f, oh + 0x28, 6);
    w16(&mut f, oh + 0x30, 6);
    w32(&mut f, oh + 0x38, image_end);
    w32(&mut f, oh + 0x3C, 0x400);
    w16(&mut f, oh + 0x44, 3);
    w32(&mut f, oh + 0x5C, 16);
    if let Some(r) = reloc {
        w32(&mut f, oh + 0x60 + 5 * 8, reloc_rva);
        w32(&mut f, oh + 0x60 + 5 * 8 + 4, r.len() as u32);
    }
    let sh = oh + 0xE0;
    for (i, (name, rva, size, chars, bytes)) in sections.into_iter().enumerate() {
        let at = sh + i * 40;
        let raw = 0x400 + (rva - 0x1000);
        f[at..at + name.len()].copy_from_slice(name);
        w32(&mut f, at + 8, size);
        w32(&mut f, at + 12, rva);
        w32(&mut f, at + 16, size);
        w32(&mut f, at + 20, raw);
        w32(&mut f, at + 36, chars);
        f[raw as usize..raw as usize + bytes.len()].copy_from_slice(bytes);
    }
    f
}

/// `main` со строкой в `.rdata`, строкой UTF-16 в `.text` за функцией,
/// кодом, похожим на ASCII, чтением `dword` из `.rdata` и `switch` на
/// три случая через таблицу в `.text`.
///
/// ```text
/// 00 push 10002000h        ; "Hello, world"
/// 05 push 10001100h        ; UTF-16 (вне функции)
/// 0A push 44434241h        ; 'hABCDhEFGHj',0 — ASCII-подобный код
/// 0F push 48474645h
/// 14 push 0
/// 16 mov eax,[10002010h]   ; dword_10002010
/// 1B mov eax,[esp+4]
/// 1F cmp eax,2
/// 22 ja 3A
/// 24 jmp [eax*4+10001080h]
/// 2B xor eax,eax / ret     ; case 0
/// 2E mov eax,1 / ret       ; case 1
/// 34 mov eax,2 / ret       ; case 2
/// 3A or eax,-1 / ret       ; default
/// 3E int3 × 42
/// 80 dd 1000102Bh, 1000102Eh, 10001034h
/// 100 du 'CClientSocket::OnUserConnect',0
/// ```
fn sample() -> std::path::PathBuf {
    let mut text = vec![0u8; 0x1000];
    let code: Vec<u8> = [
        &[0x68, 0x00, 0x20, 0x00, 0x10][..],
        &[0x68, 0x00, 0x11, 0x00, 0x10],
        &[0x68, 0x41, 0x42, 0x43, 0x44],
        &[0x68, 0x45, 0x46, 0x47, 0x48],
        &[0x6A, 0x00],
        &[0xA1, 0x10, 0x20, 0x00, 0x10],
        &[0x8B, 0x44, 0x24, 0x04],
        &[0x83, 0xF8, 0x02],
        &[0x77, 0x16],
        &[0xFF, 0x24, 0x85, 0x80, 0x10, 0x00, 0x10],
        &[0x31, 0xC0, 0xC3],
        &[0xB8, 0x01, 0, 0, 0, 0xC3],
        &[0xB8, 0x02, 0, 0, 0, 0xC3],
        &[0x83, 0xC8, 0xFF, 0xC3],
    ]
    .concat();
    assert_eq!(code.len(), 0x3E);
    text[..code.len()].copy_from_slice(&code);
    text[0x3E..0x80].fill(0xCC);
    for (i, t) in [0x1000_102Bu32, 0x1000_102E, 0x1000_1034].into_iter().enumerate() {
        text[0x80 + i * 4..0x84 + i * 4].copy_from_slice(&t.to_le_bytes());
    }
    for (i, c) in WIDE.bytes().enumerate() {
        text[0x100 + i * 2] = c;
    }
    let mut rdata = vec![0u8; 0x20];
    rdata[..12].copy_from_slice(b"Hello, world");
    rdata[0x10..0x14].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let path = std::env::temp_dir().join(format!(
        "vect-ui-chunk-data-{}-{:?}.dll",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, pe32(&text, &rdata)).expect("write the sample");
    path
}

fn at(lines: &[Line], addr: u64, kind: LineKind) -> &Line {
    lines
        .iter()
        .find(|l| l.address == Some(addr) && l.kind == kind)
        .unwrap_or_else(|| panic!("no {kind:?} line at {addr:#x}: {lines:#?}"))
}

fn comment(l: &Line) -> &str {
    l.comment.as_ref().map_or("", |c| c.text.as_str())
}

/// Каждый байт чанка — ровно в одной строке `Instruction`/`Data`, и
/// строки идут подряд без дыр и перекрытий.
fn assert_covers(lines: &[Line], start: u64, end: u64) {
    let mut next = start;
    for l in lines.iter().filter(|l| matches!(l.kind, LineKind::Instruction | LineKind::Data)) {
        assert_eq!(l.address, Some(next), "gap or overlap before {l:?}");
        next += l.bytes.len() as u64;
    }
    assert_eq!(next, end, "the chunk is covered to its end");
}

#[test]
fn a_utf16_string_outside_any_function_is_one_du_line_with_its_label() {
    let path = sample();
    let probe = ChunkProbe::open(&path);
    let funcs = probe.finish_discovery();
    assert_eq!(funcs, vec![TEXT], "one function; the string is not code: {funcs:x?}");
    let (lines, _) = probe.chunk(TEXT);
    assert_covers(&lines, TEXT, TEXT + 0x1000);

    let s = at(&lines, TEXT + 0x100, LineKind::Data);
    assert_eq!(data_directive(s), "du", "{s:?}");
    assert_eq!(s.label_token().map(|t| t.text.as_str()), Some("aCclientsocketO"));
    let lit = s.operands.iter().find(|t| t.class == TokenClass::String).expect("literal");
    assert_eq!(lit.text, format!("'{WIDE}'"));
    assert_eq!(s.bytes.len(), WIDE.len() * 2 + 2, "text and the terminator, one line");
    assert!(code_text(s).ends_with(",0"), "{}", code_text(s));
    assert!(comment(s).starts_with("DATA XREF: sub_10001000+5\u{2191}o"), "{}", comment(s));
    let _ = std::fs::remove_file(path);
}

#[test]
fn push_offset_of_a_string_shows_its_name_and_text() {
    let path = sample();
    let probe = ChunkProbe::open(&path);
    probe.finish_discovery();
    let (lines, _) = probe.chunk(TEXT);
    let p = at(&lines, TEXT, LineKind::Instruction);
    assert_eq!(code_text(p), "push aHelloWorld");
    assert_eq!(comment(p), "\"Hello, world\"");
    let p = at(&lines, TEXT + 5, LineKind::Instruction);
    assert_eq!(code_text(p), "push aCclientsocketO");
    assert_eq!(comment(p), format!("\"{WIDE}\""));
    let m = at(&lines, TEXT + 0x16, LineKind::Instruction);
    assert_eq!(code_text(m), "mov eax,[dword_10002010]");
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_jump_table_renders_as_offsets_of_labels() {
    let path = sample();
    let probe = ChunkProbe::open(&path);
    probe.finish_discovery();
    let (lines, _) = probe.chunk(TEXT);
    let jmp = at(&lines, TEXT + 0x24, LineKind::Instruction);
    assert_eq!(code_text(jmp), "jmp dword [eax*4+off_10001080]");
    for (i, case) in [0x2Bu64, 0x2E, 0x34].into_iter().enumerate() {
        let slot = at(&lines, TEXT + 0x80 + i as u64 * 4, LineKind::Data);
        assert_eq!(data_directive(slot), "dd");
        let target = format!("loc_{:X}", TEXT + case);
        assert!(code_text(slot).ends_with(&format!("offset {target}")), "{}", code_text(slot));
        let t = slot.operands.iter().find(|t| t.text == target).expect("target token");
        assert_eq!(t.class, TokenClass::Label);
        // Метка-определение есть: переход по ней встаёт на строку `loc_X:`.
        at(&lines, TEXT + case, LineKind::BlockLabel);
    }
    let first = at(&lines, TEXT + 0x80, LineKind::Data);
    assert_eq!(first.label_token().map(|t| t.text.as_str()), Some("off_10001080"));
    let pad = at(&lines, TEXT + 0x3E, LineKind::Data);
    assert_eq!(code_text(pad), "db 42h dup(0CCh)");
    let _ = std::fs::remove_file(path);
}

#[test]
fn code_inside_a_function_is_never_data_even_when_it_reads_as_a_string() {
    let path = sample();
    let probe = ChunkProbe::open(&path);
    // До discovery код не доказан: `hABCDhEFGHj`,0 — строка.
    let (linear, _) = probe.chunk(TEXT);
    assert_covers(&linear, TEXT, TEXT + 0x1000);
    let s = at(&linear, TEXT + 0x0A, LineKind::Data);
    assert_eq!(data_directive(s), "db");
    // UTF-16 — строка и до discovery: это факт о байтах.
    assert_eq!(data_directive(at(&linear, TEXT + 0x100, LineKind::Data)), "du");

    probe.finish_discovery();
    let (lines, _) = probe.chunk(TEXT);
    for (addr, text) in [(0x0A, "push 44434241h"), (0x0F, "push 48474645h"), (0x14, "push 0")] {
        let l = at(&lines, TEXT + addr, LineKind::Instruction);
        assert_eq!(code_text(l), text);
    }
    assert!(
        !lines
            .iter()
            .any(|l| l.kind == LineKind::Data && l.address.is_some_and(|a| a < TEXT + 0x3E)),
        "no data inside main's instructions"
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn referenced_data_gets_a_sized_label_and_its_xref() {
    let path = sample();
    let probe = ChunkProbe::open(&path);
    probe.finish_discovery();
    let (lines, _) = probe.chunk(RDATA);
    assert_covers(&lines, RDATA, RDATA + 0x1000);
    let s = at(&lines, RDATA, LineKind::Data);
    assert_eq!(code_text(s), "aHelloWorld     db 'Hello, world',0");
    let d = at(&lines, RDATA + 0x10, LineKind::Data);
    assert_eq!(code_text(d), "dword_10002010  dd 12345678h");
    assert!(comment(d).starts_with("DATA XREF: sub_10001000+16\u{2191}r"), "{}", comment(d));
    let zeros = at(&lines, RDATA + 0x14, LineKind::Data);
    assert_eq!(code_text(zeros), "db 0FECh dup(0)");
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_document_version_moves_when_discovery_changes_the_classification() {
    let path = sample();
    let probe = ChunkProbe::open(&path);
    let mut doc = ListingDoc::new(probe.sections(), "…".into());
    let (linear, arrows) = probe.chunk(TEXT);
    doc.insert_chunk(TEXT, linear.clone(), arrows);
    let before = doc.version();
    let line_before = doc.line_of_addr(TEXT + 0x0A).and_then(|i| doc.line(i)).expect("line");
    assert_eq!(line_before.kind, LineKind::Data);

    // Как `Msg::Functions` в app/messages.rs: чанки забыты и пересобраны.
    probe.finish_discovery();
    doc.clear_chunks();
    let (full, arrows) = probe.chunk(TEXT);
    assert_ne!(full, linear, "discovery changed what the chunk shows");
    doc.insert_chunk(TEXT, full, arrows);
    assert!(doc.version() > before);
    let line_after = doc.line_of_addr(TEXT + 0x0A).and_then(|i| doc.line(i)).expect("line");
    assert_eq!(line_after.kind, LineKind::Instruction);
    let _ = std::fs::remove_file(path);
}

/// Записать образец во временный файл с уникальным именем.
fn write_sample(tag: &str, file: Vec<u8>) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "vect-ui-chunk-{tag}-{}-{:?}.dll",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, file).expect("write the sample");
    path
}

/// Блок base relocations `HIGHLOW` страницы `page` со смещениями `offs`.
fn reloc_block(page: u32, offs: &[u16]) -> Vec<u8> {
    let mut b = page.to_le_bytes().to_vec();
    b.extend(((8 + 2 * offs.len()) as u32).to_le_bytes());
    for &o in offs {
        b.extend(((3u16 << 12) | o).to_le_bytes());
    }
    b
}

/// Строки листинга с адресом `addr`, кроме строк без комментария.
fn comments_at(lines: &[Line], addr: u64) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l.address == Some(addr))
        .filter_map(|l| l.comment.as_ref().map(|c| c.text.to_string()))
        .collect()
}

/// Пункты 1, 4, 5: слот по релокации в `.rdata` — указатель, даже когда
/// цель ничем не названа; цель получает строку-метку с тем же именем,
/// что у операнда, и IDA-список `DATA XREF` по строке на ссылку (не
/// больше предела «Листинг», у последней — ` ...`). Всё это — факты о байтах:
/// видно и до discovery.
#[test]
fn a_relocated_slot_points_at_unnamed_data_which_gets_the_same_label_and_its_xrefs() {
    let mut rdata = vec![0u8; 0x1000];
    for i in 0..9 {
        rdata[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&0x1000_2200u32.to_le_bytes());
    }
    rdata[0x200..0x204].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    let offs: Vec<u16> = (0..9).map(|i| 0x100 + i * 4).collect();
    let reloc = reloc_block(0x2000, &offs);
    let path = write_sample("reloc", pe32_with(&[0xC3], &rdata, 0x1000, Some(&reloc)));
    let probe = ChunkProbe::open(&path);
    let (lines, _) = probe.chunk(RDATA);
    assert_covers(&lines, RDATA, RDATA + 0x1000);

    for i in 0..9u64 {
        let p = at(&lines, RDATA + 0x100 + i * 4, LineKind::Data);
        assert_eq!(code_text(p), "dd offset unk_10002200", "slot {i}");
        let t = p.operands.iter().find(|t| t.text == "unk_10002200").expect("target");
        assert_eq!(t.link, Some(egui_listing::LinkTarget::Address(RDATA + 0x200)));
    }
    let target = at(&lines, RDATA + 0x200, LineKind::Data);
    assert_eq!(target.label_token().map(|t| t.text.as_str()), Some("unk_10002200"));
    let xrefs = comments_at(&lines, RDATA + 0x200);
    assert_eq!(xrefs.len(), usize::from(crate::listing_look::XREF_CAP_DEFAULT), "{xrefs:#?}");
    assert_eq!(xrefs[0], "DATA XREF: .rdata:10002100\u{2191}o");
    assert_eq!(xrefs[1], ".rdata:10002104\u{2191}o");
    assert!(xrefs[7].ends_with(" ..."), "nine refs, eight shown: {xrefs:#?}");
    // Продолжения — в колонке комментариев, за строкой элемента.
    let i = lines.iter().position(|l| std::ptr::eq(l, target)).expect("target line");
    assert!(
        lines[i + 1..i + 8].iter().all(|l| l.kind == LineKind::Comment
            && l.address == Some(RDATA + 0x200)
            && l.has_code())
    );
    let _ = std::fs::remove_file(path);
}

/// Пункт 2: строка, пересекающая границу чанков, — одна строка листинга
/// в чанке её начала; следующий чанк начинается за ней, байты покрыты
/// ровно по разу, и адрес внутри хвоста ведёт на её строку.
#[test]
fn a_string_across_a_chunk_boundary_is_one_line_and_the_next_chunk_starts_after_it() {
    let text = "A long string that crosses the chunk boundary";
    let mut rdata = vec![0u8; 0x2000];
    rdata[0xFF0..0xFF0 + text.len()].copy_from_slice(text.as_bytes());
    let path = write_sample("seam", pe32_with(&[0xC3], &rdata, 0x2000, None));
    let probe = ChunkProbe::open(&path);
    let start = RDATA + 0xFF0;
    let end = start + text.len() as u64 + 1;
    let (a, arrows_a) = probe.chunk(RDATA);
    let (b, arrows_b) = probe.chunk(RDATA + 0x1000);
    assert_covers(&a, RDATA, end);
    assert_covers(&b, end, RDATA + 0x2000);
    let s = at(&a, start, LineKind::Data);
    assert_eq!(code_text(s), format!("aALongStringTha db '{text}',0"));
    assert_eq!(s.bytes.len(), text.len() + 1);

    let mut doc = ListingDoc::new(probe.sections(), "…".into());
    doc.insert_chunk(RDATA, a, arrows_a);
    doc.insert_chunk(RDATA + 0x1000, b, arrows_b);
    let line = doc.line_of_addr(start).expect("the string line");
    assert_eq!(doc.line_of_addr(RDATA + 0x1005), Some(line), "the tail is the string");
    assert_eq!(doc.line_of_addr(end).and_then(|i| doc.line(i)).and_then(|l| l.address), Some(end));
    let _ = std::fs::remove_file(path);
}

/// Пункт 2, край секции (у дампа секция — захваченный регион): данные у
/// конца секции кончаются с ней. Печатные байты без NUL до конца секции —
/// не строка скана (STR-1: только с терминатором; строку без NUL найдёт
/// ссылка, STR-2), а байты `db` — и тоже не переходят в следующую секцию.
#[test]
fn a_string_at_the_end_of_a_section_stays_inside_it() {
    let mut rdata = vec![0u8; 0x1000];
    rdata[0xFF8..].copy_from_slice(b"ABCDEFGH");
    let reloc = reloc_block(0x2000, &[]);
    let path = write_sample("edge", pe32_with(&[0xC3], &rdata, 0x1000, Some(&reloc)));
    let probe = ChunkProbe::open(&path);
    let (lines, _) = probe.chunk(RDATA);
    assert_covers(&lines, RDATA, RDATA + 0x1000);
    let s = at(&lines, RDATA + 0xFF8, LineKind::Data);
    assert_eq!(
        code_text(s).split_whitespace().collect::<Vec<_>>(),
        ["db", "41h,", "42h,", "43h,", "44h,", "45h,", "46h,", "47h,", "48h"],
        "no terminator before the end of the section — bytes, not a string"
    );
    assert_eq!(s.address.map(|a| a + s.bytes.len() as u64), Some(RDATA + 0x1000));
    let (next, _) = probe.chunk(RDATA + 0x1000);
    assert_eq!(next.iter().find_map(|l| l.address), Some(RDATA + 0x1000), "{next:#?}");
    let _ = std::fs::remove_file(path);
}

/// Пункты 1 и 7: инструкция внутри функции, на которую указывает слот
/// данных, получает метку `loc_X:` — ту же, что в операнде слота; код
/// в промежутке, до которого discovery не дошла, после неё приглушён.
#[test]
fn a_data_pointer_into_a_function_labels_the_instruction_and_gap_code_is_dimmed() {
    let mut text = vec![0u8; 0x1000];
    let code: Vec<u8> = [&[0x31, 0xC0][..], &[0x90; 9], &[0x40], &[0xC3]].concat();
    text[..code.len()].copy_from_slice(&code);
    text[0x40..0x45].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x5D, 0xC3]);
    let mut rdata = vec![0u8; 0x1000];
    rdata[0x10..0x14].copy_from_slice(&0x1000_100Bu32.to_le_bytes());
    let reloc = reloc_block(0x2000, &[0x10]);
    let path = write_sample("valref", pe32_with(&text, &rdata, 0x1000, Some(&reloc)));
    let probe = ChunkProbe::open(&path);
    let (linear, _) = probe.chunk(TEXT);
    assert!(!at(&linear, TEXT + 0x40, LineKind::Instruction).dim, "nothing is proven yet");
    let funcs = probe.finish_discovery();
    assert_eq!(funcs, vec![TEXT], "the slot is not a function start: {funcs:x?}");
    let (lines, _) = probe.chunk(TEXT);
    assert_covers(&lines, TEXT, TEXT + 0x1000);
    let label = at(&lines, TEXT + 0x0B, LineKind::BlockLabel);
    assert_eq!(code_text(label), "loc_1000100B:");
    assert!(!at(&lines, TEXT + 0x0B, LineKind::Instruction).dim);
    let gap = at(&lines, TEXT + 0x40, LineKind::Instruction);
    assert_eq!(code_text(gap), "push ebp");
    assert!(gap.dim, "code outside every function is dimmed");
    let (data, _) = probe.chunk(RDATA);
    assert_eq!(code_text(at(&data, RDATA + 0x10, LineKind::Data)), "dd offset loc_1000100B");
    let _ = std::fs::remove_file(path);
}

/// Пункт 6 на настоящем образе (есть на каждой Windows):
/// `msvcp140.dll` x64 — vftable `off … dq offset sub_…` с именем класса,
/// указатель на COL перед ним, COL/TypeDescriptor заголовком и полями,
/// `UNWIND_INFO` по записи `.pdata`. Нет файла — пропуск через
/// `test_input` (в строгом режиме xtask — падение).
#[test]
fn msvc_rtti_vftables_and_unwind_info_render_as_named_structures() {
    let path = std::path::Path::new(r"C:\Windows\System32\msvcp140.dll");
    if !vect_image::test_input::present(path) {
        return;
    }
    let probe = ChunkProbe::open(path);
    let funcs = probe.finish_discovery();
    let layout = probe.layout_at(funcs[0]);
    let find = |kind: LayoutKind| {
        layout.iter().find(|x| x.1 == kind).map(|x| (x.0, x.2.clone())).expect("present")
    };
    let lines_of = |addr: u64| {
        let (mut lines, _) = probe.chunk(ListingDoc::chunk_key(addr));
        // Структура у конца чанка может начаться в прошлом.
        let (prev, _) = probe.chunk(ListingDoc::chunk_key(addr) - CHUNK);
        lines.extend(prev);
        lines
    };

    let (vft, symbol) = find(LayoutKind::VTable);
    let lines = lines_of(vft);
    let first = at(&lines, vft, LineKind::Data);
    assert_eq!(first.label_token().map(|t| t.text.as_str()), Some(symbol.as_str()));
    assert!(code_text(first).contains("dq offset sub_"), "{}", code_text(first));
    assert!(comment(first).ends_with("::`vftable'"), "{}", comment(first));
    let col = at(&lines, vft - 8, LineKind::Data);
    assert!(code_text(col).starts_with("dq offset ??_R4"), "{}", code_text(col));
    // LST-1: в коротком режиме (умолчание) — метка и ссылка демангл как у
    // IDA (`const std::…::\`vftable'`), не сырое имя.
    let (short, _) = probe.chunk_shown(ListingDoc::chunk_key(vft), vect_db::NameDisplay::Short);
    let first = at(&short, vft, LineKind::Data);
    let shown = vect_db::shown_name(&symbol, vect_db::NameDisplay::Short);
    assert!(shown.ends_with("::`vftable'") && !shown.starts_with("??"), "{shown}");
    assert_eq!(first.label_token().map(|t| t.text.as_str()), Some(&*shown));

    let (col, symbol) = find(LayoutKind::CompleteObjectLocator);
    let lines = lines_of(col);
    let header = at(&lines, col, LineKind::BlockLabel);
    assert_eq!(
        code_text(header).split_whitespace().collect::<Vec<_>>(),
        [symbol.as_str(), "RTTICompleteObjectLocator"]
    );
    assert!(comment(header).contains("RTTI Complete Object Locator"), "{}", comment(header));
    assert_eq!(comment(at(&lines, col, LineKind::Data)), "signature");
    let td = at(&lines, col + 12, LineKind::Data);
    assert!(code_text(td).starts_with("dd rva ??_R0"), "{}", code_text(td));
    // Пункт 3: поле-RVA — ссылка: у дескриптора `DATA XREF` на это поле.
    let target = td
        .operands
        .iter()
        .find_map(|t| match t.link {
            Some(egui_listing::LinkTarget::Address(a)) => Some(a),
            _ => None,
        })
        .expect("the field links its target");
    let xrefs = comments_at(&lines_of(target), target).join("\n");
    let xref_at = col + 12;
    assert!(
        [format!("{xref_at:X}\u{2191}o"), format!("{xref_at:X}\u{2193}o")]
            .iter()
            .any(|x| xrefs.contains(x)),
        "{xrefs}"
    );

    let (td, _) = find(LayoutKind::TypeDescriptor);
    let lines = lines_of(td);
    assert!(code_text(at(&lines, td, LineKind::BlockLabel)).contains("TypeDescriptor"));
    let name = at(&lines, td + 16, LineKind::Data);
    assert!(code_text(name).starts_with("db '.?AV"), "{}", code_text(name));

    let unwind = probe.unwind_infos();
    let u = *unwind.first().expect("x64 has UNWIND_INFO");
    let lines = lines_of(u);
    let header = at(&lines, u, LineKind::BlockLabel);
    assert_eq!(code_text(header).split_whitespace().nth(1), Some("UNWIND_INFO"));
    assert!(comment(at(&lines, u, LineKind::Data)).starts_with("version 1"));
    let xrefs = comments_at(&lines, u).join("\n");
    assert!(xrefs.contains("DATA XREF: .pdata:"), "the .pdata entry refers to it: {xrefs}");
}
