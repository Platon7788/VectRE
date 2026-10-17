//! C-SPAN: ссылки панели C строятся по спанам печати, а не по тексту.

use super::*;
use crate::view::{CSymbol, CSymbolTarget};

fn source<'a>(snap: &'a FunctionSnapshot, model: &'a CModel) -> CSource<'a> {
    CSource {
        c: &snap.c,
        model,
        data_names: None,
        data_names_version: 0,
        comments: None,
        xrefs: &NO_XREFS,
        highlighted: &[],
        names_version: 1,
        comments_version: 1,
        functions: &[],
        names: crate::listing_source::NameTips::default(),
    }
}

fn symbol(line: u32, text: &str, at: &str, target: CSymbolTarget) -> CSymbol {
    let start = text.find(at).unwrap() as u32 + 1;
    CSymbol { line, col_start: start, col_end: start + at.len() as u32, target }
}

fn built(src: &CSource<'_>, index: usize) -> egui_listing::Line {
    let mut line = egui_listing::Line::default();
    src.build_line(index, &mut LineBuilder::new(&mut line));
    line
}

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
    let src = source(&snap, &model);
    let line = built(&src, 0);
    let refs: Vec<(&str, Option<egui_listing::LinkTarget>)> = line
        .operands
        .iter()
        .filter(|t| t.link.is_some() || t.class == TokenClass::Label)
        .map(|t| (t.text.as_str(), t.link))
        .collect();
    use egui_listing::LinkTarget::Address;
    assert_eq!(
        refs,
        vec![
            ("TArray<int>::Add", Some(Address(0x2000))),
            ("f", Some(Address(0x1000))),
            ("KERNEL32!CreateFileW", None),
            ("f", Some(Address(0x5000))),
            ("sub_9000", Some(Address(0x9000))),
        ]
    );
    // Без спана: аргумент `f` и `sub_9000`.
    assert_eq!(model.fallback_refs(), 2);
    assert_eq!(model.symbol_spans(), 3);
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
    let line = built(&source(&snap, &model), 0);
    assert!(line.operands.iter().all(|t| t.link.is_none()), "{:?}", line.operands);
}

/// Каждый спан печати на корпусе (или образе `VECTRE_CSPAN_IMAGE`) даёт в
/// строке токен ровно его текста: ссылку на функцию или токен импорта.
#[test]
fn every_print_span_of_a_corpus_image_becomes_its_token() {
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
        let src = source(&snap, &model);
        let lines: Vec<egui_listing::Line> =
            (0..model.line_count()).map(|i| built(&src, i)).collect();
        for s in &snap.c_symbols {
            spans += 1;
            let text = &snap.c.lines().nth(s.line as usize - 1).unwrap()
                [s.col_start as usize - 1..s.col_end as usize - 1];
            let line = &lines[s.line as usize - 1];
            let found = line.operands.iter().any(|t| {
                t.text == text
                    && match s.target {
                        CSymbolTarget::Function(a) => {
                            t.link == Some(egui_listing::LinkTarget::Address(a))
                        }
                        CSymbolTarget::Import(_) => t.class == TokenClass::Label,
                    }
            });
            if !found {
                mismatches.push(format!("{addr:#x}: {s:?} {text:?}"));
            }
        }
        fallback += model.fallback_refs();
    }
    println!("C-SPAN {}: spans={spans} fallback_refs={fallback}", path.display());
    assert!(spans > 0);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
