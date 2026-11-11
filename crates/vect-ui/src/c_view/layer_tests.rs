//! Слои панели C: ссылки — по спанам печати (C-SPAN), без спана — по
//! имени; приглушённые диагностики; комментарии, адреса и отметки строк.

use std::collections::BTreeMap;

use code_editor::{MarkerKind, TokenKind};

use super::layers::{self, CTarget, Names};
use super::*;
use crate::listing_source::DataNames;
use crate::view::{CSpan, CSymbol, CSymbolTarget};

fn symbol(line: u32, text: &str, at: &str, target: CSymbolTarget) -> CSymbol {
    let start = text.find(at).unwrap() as u32 + 1;
    CSymbol { line, col_start: start, col_end: start + at.len() as u32, target }
}

/// Ссылки слоя: текст, цель, перекраска.
fn links<'a>(body: &'a str, built: &layers::Built) -> Vec<(&'a str, CTarget, Option<TokenKind>)> {
    built
        .spans
        .iter()
        .filter(|s| s.link)
        .map(|s| {
            let t = built.targets[s.symbol.unwrap().0 as usize];
            (&body[s.range.clone()], t, s.kind)
        })
        .collect()
}

const NO_NAMES: Names<'static> = Names { data: None, functions: &[] };

#[test]
fn a_printed_name_links_where_the_print_put_it_not_where_the_text_matches() {
    let text = "    TArray<int>::Add(f, KERNEL32!CreateFileW); f(); sub_9000;";
    let snap = FunctionSnapshot {
        c: format!("{text}\n"),
        c_symbols: vec![
            symbol(1, text, "TArray<int>::Add", CSymbolTarget::Function(0x2000)),
            symbol(1, text, "KERNEL32!CreateFileW", CSymbolTarget::Import(0x3000)),
            // Второе `f` — вызов другой функции с тем же текстом имени.
            symbol(1, text, "f()", CSymbolTarget::Function(0x5000)),
        ]
        .into_iter()
        .map(|mut s| {
            if s.col_end - s.col_start == 3 {
                s.col_end -= 2;
            }
            s
        })
        .collect(),
        ..Default::default()
    };
    // Текстом `f` — сама функция 0x1000: так ответил бы запасной путь.
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0x1000, "f");
    let body = model.body(&snap.c);
    let built = layers::build(&model, body, &NO_NAMES);
    use CTarget::{Addr, Import};
    let g = Some(TokenKind::Global);
    assert_eq!(
        links(body, &built),
        vec![
            ("TArray<int>::Add", Addr(0x2000), g),
            ("f", Addr(0x1000), g),
            ("KERNEL32!CreateFileW", Import(Some(0x3000)), Some(TokenKind::Import)),
            ("f", Addr(0x5000), g),
            ("sub_9000", Addr(0x9000), g),
        ]
    );
    // Без спана: аргумент `f` и `sub_9000`.
    assert_eq!(built.fallback, 2);
    assert_eq!(model.symbol_spans(), 3);
    // Одна цель — один символ: подсветка вхождений и подсказка — по нему.
    assert_eq!(built.targets.len(), 5);
}

#[test]
fn a_span_past_the_body_or_inside_a_token_is_ignored() {
    let text = "    foo();";
    let snap = FunctionSnapshot {
        c: format!("{text}\n"),
        c_symbols: vec![
            CSymbol { line: 2, col_start: 1, col_end: 4, target: CSymbolTarget::Function(1) },
            CSymbol { line: 1, col_start: 6, col_end: 8, target: CSymbolTarget::Function(2) },
        ],
        ..Default::default()
    };
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0, "");
    assert_eq!(model.symbol_spans(), 1);
    let built = layers::build(&model, model.body(&snap.c), &NO_NAMES);
    assert!(built.spans.is_empty(), "{:?}", built.spans);
}

#[test]
fn functions_data_and_auto_names_link_and_are_recoloured_by_kind() {
    let snap = FunctionSnapshot {
        c: "f(); aData; dword_3000; KERNEL32.dll!Sleep(1);\n  diagnostics: none\n".into(),
        spans: vec![CSpan { line: 1, addrs: vec![0x1000] }],
        ..Default::default()
    };
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0x1000, "f");
    let data = DataNames::new(vec![("aData".into(), 0x2000)], Vec::new());
    let functions = [crate::view::FunctionRow::folded(0x1000, 0x1000, Some("f"), None)];
    let names = Names { data: Some(&data), functions: &functions };
    let body = model.body(&snap.c);
    let built = layers::build(&model, body, &names);
    use CTarget::{Addr, Import};
    assert_eq!(
        links(body, &built),
        vec![
            ("f", Addr(0x1000), Some(TokenKind::Function)),
            ("aData", Addr(0x2000), Some(TokenKind::Global)),
            ("dword_3000", Addr(0x3000), Some(TokenKind::Global)),
            ("KERNEL32.dll!Sleep", Import(None), Some(TokenKind::Import)),
        ]
    );
    // Печать диагностик — приглушена целиком, ссылок в ней нет.
    let dim: Vec<&str> = built
        .spans
        .iter()
        .filter(|s| s.kind == Some(TokenKind::Dim))
        .map(|s| &body[s.range.clone()])
        .collect();
    assert_eq!(dim, vec!["  diagnostics: none"]);
}

#[test]
fn comments_addresses_and_listing_marks_land_on_their_lines() {
    let snap = FunctionSnapshot {
        c: "void f(void) {\n    g();\n  diagnostics: x\n".into(),
        spans: vec![
            CSpan { line: 2, addrs: vec![0x1_4000_1010, 0x1_4000_1005] },
            CSpan { line: 3, addrs: vec![0x1_4000_1020] },
        ],
        ..Default::default()
    };
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0x1000, "f");
    let mut comments = BTreeMap::new();
    comments.insert(0x1_4000_1005u64, "note".to_owned());
    comments.insert(0x1_4000_1020u64, "machine".to_owned());
    let inline = layers::comments(&model, Some(&comments));
    assert_eq!(inline.len(), 1, "the diagnostic line takes no instruction comment");
    assert_eq!((inline[0].line, inline[0].text.as_str()), (1, "// note"));
    let labels = layers::addresses(&model, 64);
    assert_eq!(labels.len(), 2);
    assert_eq!((labels[0].line, labels[0].text.as_str()), (1, "0000000140001005"));
    let narrow = FunctionSnapshot {
        c: "x();
"
        .into(),
        spans: vec![CSpan { line: 1, addrs: vec![0x40_1005] }],
        ..Default::default()
    };
    let narrow = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &narrow, 0x40_1000, "f");
    assert_eq!(layers::addresses(&narrow, 32)[0].text, "00401005", "8 digits for 32-bit");
    let (markers, fills) = layers::marks(&[2, 99], model.line_count());
    assert_eq!(markers.len(), 1, "a line past the text is not marked");
    assert_eq!(markers[0].line, 1);
    assert!(matches!(markers[0].kind, MarkerKind::Custom { glyph: '\u{25B6}', .. }));
    assert_eq!(fills.len(), 1);
}

/// Каждый спан печати на корпусе (или образе `VECTRE_CSPAN_IMAGE`) даёт
/// в слое ссылку ровно на его текст: функцию по адресу или импорт.
#[test]
fn every_print_span_of_a_corpus_image_becomes_its_link() {
    let path = std::env::var_os("VECTRE_CSPAN_IMAGE").map_or_else(
        || {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../corpus/build/calls-x64-O2.exe")
        },
        std::path::PathBuf::from,
    );
    let (db, img) = vect_db::open_path(&path).unwrap();
    let (mut spans, mut fallback, mut mismatches) = (0usize, 0usize, Vec::new());
    for &addr in vect_db::queries::functions(&db, img) {
        let f = vect_db::queries::Function::new(&db, addr);
        let printed = vect_db::decompile(&db, img, f);
        let snap = FunctionSnapshot {
            c: printed.value.text.clone(),
            c_symbols: printed.value.symbols.iter().map(CSymbol::from).collect(),
            ..Default::default()
        };
        let model = CModel::new(CKey { image_id: 1, rva: addr, seq: 1 }, &snap, addr, "");
        let body = model.body(&snap.c);
        let built = layers::build(&model, body, &NO_NAMES);
        let found = links(body, &built);
        for s in &snap.c_symbols {
            spans += 1;
            let text = &snap.c.lines().nth(s.line as usize - 1).unwrap()
                [s.col_start as usize - 1..s.col_end as usize - 1];
            let want = match s.target {
                CSymbolTarget::Function(a) => CTarget::Addr(a),
                CSymbolTarget::Import(a) => CTarget::Import(Some(a)),
            };
            if !found.iter().any(|&(t, target, _)| t == text && target == want) {
                mismatches.push(format!("{addr:#x}: {s:?} {text:?}"));
            }
        }
        fallback += built.fallback;
    }
    println!("C-SPAN {}: spans={spans} fallback_refs={fallback}", path.display());
    assert!(spans > 0);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
