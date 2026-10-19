//! Кусок листинга: покрытие байтов, заголовки функций, имена целей, баннер, данные.

use super::*;

#[test]
fn a_text_chunk_covers_every_byte_exactly_once_with_function_headers_and_entry() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let file = std::fs::read(&path).expect("read exe");
    let image = vect_image::Image::open(&file).expect("valid PE");
    let entry = image.entry_point().expect("exe has an entry point");
    let text = image.sections().iter().find(|s| s.name == ".text").expect(".text");
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: Some(path.with_extension("pdb")),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } = recv_reply(&worker).expect("functions") else {
        panic!("LoadFunctions");
    };
    let names: Arc<BTreeMap<u64, String>> =
        Arc::new(rows.iter().map(|r| (r.addr, r.name.clone())).collect());

    // Чанк с точкой входа: каждый байт — ровно в одной строке, адреса
    // растут, перед первой инструкцией функции стоит её заголовок.
    let key = ListingDoc::chunk_key(entry);
    worker.send(Job::ListingChunk {
        image_id: SCRATCH_IMAGE_ID,
        key,
        names: Arc::clone(&names),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 0,
    });
    let Msg::ListingChunk { lines, key: got, .. } = recv_reply(&worker).expect("chunk") else {
        panic!("ListingChunk");
    };
    assert_eq!(got, key);
    let doc = ListingDoc::new(doc_sections(&image), String::new());
    let (start, end) = doc.chunk_range(key).expect("entry chunk is inside a section");
    let covered: u64 = lines.iter().map(line_bytes).sum();
    assert_eq!(covered, end - start, "every byte of the chunk belongs to exactly one line");
    let mut at = start;
    for l in &lines {
        let a = l.address.expect("every line carries an address");
        assert!(a >= at, "addresses must not go back: {l:?} after {at:#x}");
        assert_eq!(l.segment, ".text", "segment of {l:?}");
        at = a.max(at);
    }
    let entry_fn = names.get(&entry).cloned().expect("entry is a function");
    let pos = lines
        .iter()
        .position(|l| {
            l.kind == LineKind::FunctionHeader
                && l.address == Some(entry)
                && label_text(l) == Some(entry_fn.as_str())
        })
        .expect("function header for the entry function");
    assert_eq!(
        lines[pos].comment.as_ref().map(|c| c.text.as_str()),
        Some("entry point"),
        "the entry function's header says so"
    );
    assert_eq!(lines[pos].label_token().unwrap().symbol, Some(SymbolId(entry)));
    // LST-2: между `proc` и первой инструкцией — только определения
    // переменных кадра (строки-комментарии того же адреса).
    let first = (pos + 1..lines.len())
        .find(|&i| lines[i].kind != LineKind::Comment)
        .expect("a line after the header");
    assert!(
        lines[pos + 1..first].iter().all(|l| l.address == Some(entry)),
        "only frame definitions of the function sit under the header"
    );
    assert!(
        lines[first].kind == LineKind::Instruction && lines[first].address == Some(entry),
        "the header is followed by the function's first instruction: {:?}",
        lines.get(first)
    );
    if text.start == start {
        // B5 добавил Comment-баннер документа в самом начале первого
        // чанка первой секции. Разделитель `.text` идёт сразу за ним.
        let sep_pos =
            lines.iter().position(|l| l.kind == LineKind::Separator).expect("section separator");
        assert!(
            lines[sep_pos + 1].kind == LineKind::Comment
                && lines[sep_pos + 1].comment.as_ref().is_some_and(|c| c.text.contains(".text")),
            "section banner: {:?}",
            lines[sep_pos + 1]
        );
    }

    // Чанк `.rdata`: данные — либо raw hex (`db`, 16 байт), либо
    // B4-типизированные строки (`db 'text',0` / `dw`), указатели
    // (`dq offset …` / `dd offset …`) или `RUNTIME_FUNCTION`. Каждый
    // байт секции — ровно в одной строке; кода не должно быть.
    let rdata = image.sections().iter().find(|s| s.name == ".rdata").expect(".rdata");
    let key = ListingDoc::chunk_key(rdata.start);
    worker.send(Job::ListingChunk {
        image_id: SCRATCH_IMAGE_ID,
        key,
        names,
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 0,
    });
    let Msg::ListingChunk { lines, arrows, .. } = recv_reply(&worker).expect("chunk") else {
        panic!("ListingChunk");
    };
    let (start, end) = doc.chunk_range(key).unwrap();
    assert_eq!(lines.iter().map(line_bytes).sum::<u64>(), end - start);
    assert!(arrows.is_empty(), "no jumps in data");
    let data: Vec<&Line> = lines.iter().filter(|l| l.kind == LineKind::Data).collect();
    assert!(!data.is_empty());
    for l in &data {
        let mnem = line_build::data_directive(l);
        assert!(
            matches!(mnem, "db" | "dw" | "du" | "dq" | "dd" | "align" | "RUNTIME_FUNCTION"),
            "unknown data mnemonic {mnem:?}: {l:?}"
        );
    }
    assert!(
        lines.iter().all(|l| matches!(
            l.kind,
            LineKind::Data | LineKind::Separator | LineKind::Comment | LineKind::BlockLabel
        )),
        "no code in .rdata (structure headers such as UNWIND_INFO are labels): {lines:?}"
    );
}

#[test]
fn a_known_function_chunk_has_a_header_symbol_refs_labels_and_block_starts() {
    // lua-x64-O2: `main` вызывает именованные функции и прыгает внутри себя.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x64-O2.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: Some(path.with_extension("pdb")),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    // lua-x64 has hundreds of functions: `FunctionsPartial` comes first.
    let Some(Msg::Functions { rows, .. }) =
        recv_until(&worker, |m| matches!(m, Msg::Functions { .. }))
    else {
        panic!("LoadFunctions");
    };
    let names: Arc<BTreeMap<u64, String>> =
        Arc::new(rows.iter().map(|r| (r.addr, r.name.clone())).collect());
    let main = rows.iter().find(|r| r.name == "main").expect("lua has main");
    let key = ListingDoc::chunk_key(main.addr);
    let comments: BTreeMap<u64, String> = [(main.addr, "user note".to_string())].into();
    worker.send(Job::ListingChunk {
        image_id: SCRATCH_IMAGE_ID,
        key,
        names: Arc::clone(&names),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(comments),
        generation: 0,
    });
    let Msg::ListingChunk { lines, arrows, .. } = recv_reply(&worker).expect("chunk") else {
        panic!("ListingChunk");
    };

    // Заголовок: `main proc near` с меткой, несущей SymbolId(addr).
    let hdr = lines
        .iter()
        .position(|l| l.kind == LineKind::FunctionHeader && l.address == Some(main.addr))
        .expect("header of main");
    let label = lines[hdr].label_token().expect("label token");
    assert_eq!(label.text, "main");
    assert_eq!(label.symbol, Some(SymbolId(main.addr)));
    assert_eq!(label.link, Some(LinkTarget::XrefList(main.addr)));
    assert!(lines[hdr].block_start);
    // Комментарий пользователя — на строке инструкции по её адресу, не
    // на заголовке (у того свой: точка входа).
    let first = (hdr + 1..lines.len())
        .find(|&i| lines[i].kind == LineKind::Instruction)
        .expect("the first instruction");
    assert_eq!(
        lines[first].comment.as_ref().map(|c| c.text.as_str()),
        Some("user note"),
        "the comment sits on the instruction at {:#x}",
        main.addr
    );
    assert_ne!(lines[hdr].comment.as_ref().map(|c| c.text.as_str()), Some("user note"));
    // B2 добавил блок `LineKind::Comment` перед `FunctionHeader` каждой
    // функции; тело `main` заканчивается на первой строке следующего
    // блока — заголовке ИЛИ его комментариях с чужим адресом. Продолжение
    // `CODE XREF` метки (вторая ссылка, `main+133↑j` на `loc_140028807`) —
    // комментарий с адресом метки сразу за ней, не конец тела; `main endp`
    // за инструкцией — конец.
    let continues = |i: usize| {
        let prev = &lines[i - 1];
        prev.address == lines[i].address
            && matches!(prev.kind, LineKind::BlockLabel | LineKind::Comment)
    };
    let body_end = (hdr + 1..lines.len())
        .find(|&i| {
            let l = &lines[i];
            l.kind == LineKind::FunctionHeader
                || (l.kind == LineKind::Comment && l.address != Some(main.addr) && !continues(i))
        })
        .unwrap_or(lines.len());
    let body = &lines[hdr + 1..body_end];
    // Набивка `int3` между блоками — `align 10h`, как в IDA, а не код.
    let not_code: Vec<&Line> = body
        .iter()
        .filter(|l| !matches!(l.kind, LineKind::Instruction | LineKind::BlockLabel))
        .filter(|l| !(l.kind == LineKind::Data && l.mnemonic_str() == "align"))
        // LST-2: определения переменных кадра под `proc` и продолжения
        // `CODE XREF` меток — строки-комментарии своего адреса.
        .filter(|l| l.kind != LineKind::Comment)
        .collect();
    assert!(not_code.is_empty(), "main is code, block labels and alignment: {not_code:#?}");
    // Каждая метка стоит ровно перед инструкцией того же адреса, открывает
    // блок (инструкция за ней — нет) и на неё есть `label_ref`; каждый
    // `label_ref` внутри чанка имеет свою строку-метку.
    let labels: Vec<usize> =
        (0..body.len()).filter(|&i| body[i].kind == LineKind::BlockLabel).collect();
    assert!(!labels.is_empty(), "main has intra-function jumps: labels expected");
    let referenced: std::collections::BTreeSet<u64> = body
        .iter()
        .flat_map(|l| l.operands.iter())
        .filter(|t| t.class == TokenClass::Label)
        .filter_map(|t| match t.link {
            Some(LinkTarget::Address(a)) => Some(a),
            _ => None,
        })
        .collect();
    for &i in &labels {
        let l = &body[i];
        let a = l.address.expect("label address");
        assert_eq!(code_text(l), format!("loc_{a:X}:"));
        assert!(l.block_start, "the label opens the block: {}", code_text(l));
        assert_eq!(l.operands[0].symbol, Some(SymbolId(a)));
        // LST-2: между меткой и инструкцией — только продолжения её
        // `CODE XREF` (по строке на ссылку), с её адресом.
        let j = (i + 1..body.len()).find(|&j| body[j].kind != LineKind::Comment).expect("insn");
        assert!(body[i + 1..j].iter().all(|c| c.address == Some(a)), "xrefs of {a:#x}");
        let xref = l.comment.as_ref().map_or("", |c| c.text.as_str());
        assert!(xref.starts_with("CODE XREF: "), "the label's xref: {xref}");
        let next = &body[j];
        assert_eq!((next.kind, next.address), (LineKind::Instruction, Some(a)));
        assert!(!next.block_start, "the instruction after a label does not flip the stripe");
        assert!(referenced.contains(&a), "a label without a reference: {}", code_text(l));
    }
    for a in &referenced {
        if body.iter().any(|l| l.address == Some(*a)) {
            assert!(
                body.iter().any(|l| l.kind == LineKind::BlockLabel && l.address == Some(*a)),
                "label_ref {a:#x} inside the chunk has a label line"
            );
        }
    }

    // `call` на известную функцию — symbol_ref с адресом и символом.
    let call = body
        .iter()
        .find(|l| l.mnemonic_str() == "call" && l.operands[0].class == TokenClass::Symbol)
        .expect("main calls a named function");
    let sym = &call.operands[0];
    let target = match sym.link {
        Some(LinkTarget::Address(a)) => a,
        other => panic!("symbol ref links by address: {other:?}"),
    };
    assert_eq!(sym.symbol, Some(SymbolId(target)));
    assert_eq!(names.get(&target).map(String::as_str), Some(sym.text.as_str()));

    // `jcc short` внутрь функции — label_ref, и целевая строка открывает блок.
    let mut checked = 0;
    for l in body {
        // Строка-определение `loc_…:` тоже несёт токен `Label`, но её
        // ссылка — список xref на адрес, а не переход: здесь нас
        // интересуют только сами переходы.
        if l.kind == LineKind::BlockLabel {
            continue;
        }
        let Some(lbl) = l.operands.iter().find(|t| t.class == TokenClass::Label) else {
            continue;
        };
        let Some(LinkTarget::Address(t)) = lbl.link else {
            panic!("label links by address: {lbl:?}");
        };
        assert_eq!(lbl.text, format!("loc_{t:X}"));
        assert!(lbl.symbol == Some(SymbolId(t)));
        assert!(
            l.operands.iter().any(|o| o.class == TokenClass::Keyword && o.text == "short")
                || l.operands.iter().any(|o| o.class == TokenClass::Keyword && o.text == "near"),
            "{}",
            code_text(l)
        );
        if let Some(dst) = lines.iter().find(|d| d.address == Some(t)) {
            assert!(dst.block_start, "jump target opens a block: {}", code_text(dst));
            assert!(
                arrows.iter().any(|a| a.from == l.address.unwrap() && a.to == t),
                "an arrow for {}",
                code_text(l)
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "at least one intra-function jump lands in the chunk");

    // Байты — ровно длина инструкции; текст без меток совпадает с
    // текстом декодера после подстановки имён.
    let dis = vect_db::queries::disassembler(64);
    for l in body.iter().filter(|l| l.kind == LineKind::Instruction) {
        let addr = l.address.unwrap();
        let d = dis.decode_at(&l.bytes, addr);
        assert_eq!(usize::from(d.len), l.bytes.len(), "{}", code_text(l));
        // Имена данных (строка, слот импорта, `dword_X`) — не из карты
        // функций: такие строки оракул имён не сверяет.
        let data_named = l.operands.iter().any(|t| {
            t.class == TokenClass::String
                || (t.class == TokenClass::Symbol && t.editable == egui_listing::EditableRole::None)
        });
        if !data_named && l.operands.iter().all(|t| t.class != TokenClass::Label) {
            assert_eq!(code_text(l), name_targets(&d.text, &names), "at {addr:#x}");
        }
    }

    // Перекрёстные ссылки: `X` на вызываемой из main функции показывает
    // место вызова в main (адрес инструкции, `имя+смещение`), а «из
    // строки» самого `call` — цель вызова.
    let call_line = body
        .iter()
        .find(|l| l.mnemonic_str() == "call" && l.operands[0].class == TokenClass::Symbol)
        .expect("main calls a named function");
    let Some(LinkTarget::Address(callee)) = call_line.operands[0].link else {
        panic!("symbol ref links by address");
    };
    let call_at = call_line.address.unwrap();
    worker.send(Job::Xrefs {
        image_id: SCRATCH_IMAGE_ID,
        addr: callee,
        names: names.clone(),
        display: vect_db::NameDisplay::default(),
        names_version: 0,
        request_id: 42,
    });
    let Msg::Xrefs { addr, to, request_id, .. } =
        recv_until(&worker, |m| matches!(m, Msg::Xrefs { addr, .. } if *addr == callee))
            .expect("xrefs reply")
    else {
        panic!("Xrefs");
    };
    assert_eq!(request_id, 42, "worker echoes the request identity");
    assert_eq!(addr, callee);
    let from_main = to.iter().find(|x| x.addr == call_at).unwrap_or_else(|| {
        panic!("the call site {call_at:#x} in main is an xref to {callee:#x}: {to:?}")
    });
    assert_eq!(from_main.kind, egui_listing::XrefKind::Call);
    assert_eq!(from_main.label, format!("main+{:X}", call_at - main.addr).as_str());

    worker.send(Job::Xrefs {
        image_id: SCRATCH_IMAGE_ID,
        addr: call_at,
        names: names.clone(),
        display: vect_db::NameDisplay::default(),
        names_version: 0,
        request_id: 42,
    });
    let Msg::Xrefs { from, request_id, .. } =
        recv_until(&worker, |m| matches!(m, Msg::Xrefs { addr, .. } if *addr == call_at))
            .expect("xrefs reply")
    else {
        panic!("Xrefs");
    };
    assert_eq!(request_id, 42, "worker echoes the request identity");
    assert_eq!(from.len(), 1, "one call target: {from:?}");
    assert_eq!(from[0].addr, callee);
    assert_eq!(from[0].kind, egui_listing::XrefKind::Call);
    assert_eq!(from[0].label, names[&callee].as_str());
}

#[test]
fn call_targets_are_named_only_for_whole_known_addresses() {
    let dis = vect_db::queries::disassembler(64);
    let names: BTreeMap<u64, String> = [(0x1_4000_1280u64, "busy".to_string())].into();
    let line = |bytes: &[u8], addr: u64| {
        let d = dis.decode_at(bytes, addr);
        let empty_labels = std::collections::BTreeSet::new();
        let ctx = NameCtx {
            names: &names,
            sections: &[],
            funcs: &[],
            labels: &empty_labels,
            data: None,
            frame: &BTreeMap::new(),
        };
        let l = line_build::instruction(&d, &bytes[..usize::from(d.len)], ".text", &ctx);
        (d.text, code_text(&l))
    };
    // call rel32 → 0x140001280 от 0x140001000 (5 байт): disp = 0x27B.
    let (text, got) = line(&[0xE8, 0x7B, 0x02, 0x00, 0x00], 0x1_4000_1000);
    assert_eq!(text, "call 0000000140001280h");
    assert_eq!(got, "call busy");
    assert_eq!(got, name_targets(&text, &names));
    let (text, got) = line(&[0x89, 0x54, 0x24, 0x50], 0x1_4000_1000);
    assert_eq!(got, "mov [rsp+50h],edx", "short hex is not an address");
    assert_eq!(got, name_targets(&text, &names));
    let (text, got) = line(&[0xE8, 0x7F, 0x02, 0x00, 0x00], 0x1_4000_1000);
    assert_eq!(got, "call 0000000140001284h", "unknown address stays");
    assert_eq!(got, name_targets(&text, &names));
    // lea rax,[rel 140001280h]: 7 байт от 0x140001000 → disp = 0x279.
    let (text, got) = line(&[0x48, 0x8D, 0x05, 0x79, 0x02, 0x00, 0x00], 0x1_4000_1000);
    assert_eq!(got, "lea rax,[rel busy]");
    assert_eq!(got, name_targets(&text, &names));
}

#[test]
fn a_chunk_for_an_image_the_worker_has_not_opened_is_refused_by_name_not_as_functions() {
    let worker = Worker::spawn(|| {});
    worker.send(Job::ListingChunk {
        image_id: 77,
        key: 0x1000,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 17,
    });
    let msg = recv_reply(&worker).expect("reply");
    assert!(
        matches!(msg, Msg::ListingChunkFailed { image_id: 77, key: 0x1000, generation: 17, .. }),
        "a chunk failure must not masquerade as a functions failure"
    );
}

/// B5: первый чанк первой секции открывается баннером документа —
/// имя файла, SHA256, формат, imagebase, entry, число/список секций,
/// PDB. Все строки — `LineKind::Comment` с адресом начала секции.
#[test]
fn the_first_chunk_opens_with_the_document_banner() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("corpus");
    // Баннер работает и до discovery, и после — тестируем на полном пути.
    let _ = functions_of(&slot.db, slot.img);
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();

    let first = slot.img.parsed(&slot.db).sections().iter().map(|s| s.start).min().unwrap();
    let key = ListingDoc::chunk_key(first);
    let (lines, _) = build_chunk(
        &slot,
        key,
        &Arc::default(),
        &BTreeMap::new(),
        Default::default(),
        Default::default(),
    );

    let banner: Vec<&str> = lines
        .iter()
        .filter(|l| l.address == Some(first) && l.kind == LineKind::Comment)
        .filter_map(|l| l.comment.as_ref().map(|c| c.text.as_str()))
        .collect();
    assert!(!banner.is_empty(), "первый чанк должен нести баннер");
    assert!(banner.iter().any(|t| t.starts_with("File Name")), "{banner:?}");
    assert!(banner.iter().any(|t| t.starts_with("SHA256")), "{banner:?}");
    assert!(banner.iter().any(|t| t.contains("Portable executable for AMD64")), "{banner:?}");
    assert!(banner.iter().any(|t| t.starts_with("Imagebase")), "{banner:?}");
    assert!(banner.iter().any(|t| t.starts_with("Entry point")), "{banner:?}");
    assert!(banner.iter().any(|t| t.starts_with("Sections")), "{banner:?}");
    assert!(banner.iter().any(|t| t.contains(".text")), "{banner:?}");
}

/// B4: `.rdata` содержит строки (`aName db 'text',0`) и указатели
/// (`dq offset name`) — не только 16-байтный hex. Проверяем на
/// `strings-x64-Od.exe`: там же есть и указатели vtable, и текст.
#[test]
fn rdata_chunk_shows_typed_strings_and_pointers() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/strings-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("corpus");
    let _ = functions_of(&slot.db, slot.img);
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();

    // Ищем строку, лежащую в НЕИСПОЛНЯЕМОЙ секции — только там срабатывает
    // B4-данные (в `.text` строки идут по инструкционному пути).
    let parsed = slot.img.parsed(&slot.db);
    let sec_of =
        |addr: u64| parsed.sections().iter().find(|s| (s.start..s.end).contains(&addr)).cloned();
    let ss = strings_of(&slot.db, slot.img);
    let s = ss.iter().find(|s| sec_of(s.addr).is_some_and(|sec| !sec.executable)).unwrap_or_else(
        || panic!("нет строк в неисполняемой секции; в корпусе строк {}", ss.len()),
    );
    let key = ListingDoc::chunk_key(s.addr);
    let (lines, _) = build_chunk(
        &slot,
        key,
        &Arc::default(),
        &BTreeMap::new(),
        Default::default(),
        Default::default(),
    );

    let string_lines: Vec<&Line> = lines
        .iter()
        .filter(|l| {
            l.kind == LineKind::Data && matches!(line_build::data_directive(l), "db" | "du")
        })
        .filter(|l| l.label_token().is_some_and(|t| t.text.starts_with('a')))
        .collect();
    assert!(
        !string_lines.is_empty(),
        "B4: строки в data оформлены `aName db '...',0`: {} data-строк, addr={:#x}, sec={:?}",
        lines.iter().filter(|l| l.kind == LineKind::Data).count(),
        s.addr,
        sec_of(s.addr).map(|sec| sec.name),
    );
    // Хотя бы одна из них должна нести квотированный текст в immediate:
    // `'…text…'` — экранированный формат из `string_row`.
    let has_quoted = string_lines.iter().any(|l| {
        l.operands
            .iter()
            .any(|t| t.text.starts_with('\'') && t.text.ends_with('\'') && t.text.len() >= 3)
    });
    assert!(
        has_quoted,
        "хотя бы одна строка данных должна содержать квотированный текст: {:?}",
        string_lines[0]
    );
}

/// B2: полный `build_chunk` (после discovery) над функцией с caller'ом
/// в корпусе (`busy`, которого зовёт `main`) отдаёт header-блок из
/// комментариев (signature, preserved/frame/returns/tails, CODE XREF)
/// перед собственно `FunctionHeader`.
#[test]
fn function_header_block_shows_signature_preserved_and_code_xrefs() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("corpus");
    // Прогоняем discovery: без неё build_chunk уйдёт в линейную развёртку
    // (D3), и заголовков функций не будет.
    let funcs = functions_of(&slot.db, slot.img).clone();
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();

    // Ищем адрес `busy` через PDB — она у корпуса есть.
    let pdb_path = path.with_extension("pdb");
    let slot_with_pdb = open_slot(&path, Some(&pdb_path), std::sync::Arc::from(Vec::<u64>::new()))
        .expect("pdb corpus");
    let names = vect_db::pdb_names(&slot_with_pdb.db, slot_with_pdb.img).clone();
    let busy_addr = *names.iter().find(|(_, n)| *n == "busy").map(|(a, _)| a).expect("busy");
    assert!(funcs.contains(&busy_addr), "discovery нашла busy");

    let key = ListingDoc::chunk_key(busy_addr);
    let (lines, _) = build_chunk(
        &slot,
        key,
        &Arc::new(names.clone()),
        &BTreeMap::new(),
        Default::default(),
        Default::default(),
    );

    // Собираем текст всех комментариев на адресе `busy`, шедших **до**
    // строки `FunctionHeader` этой же функции.
    let header_idx = lines
        .iter()
        .position(|l| l.address == Some(busy_addr) && l.kind == LineKind::FunctionHeader)
        .expect("FunctionHeader для busy");
    let header_meta: Vec<String> = lines[..header_idx]
        .iter()
        .filter(|l| l.address == Some(busy_addr) && l.kind == LineKind::Comment)
        .filter_map(|l| l.comment.as_ref().map(|c| c.text.to_string()))
        .collect();

    assert!(!header_meta.is_empty(), "заголовок-блок должен быть непустым");
    // Строка 1: signature. `busy` — win64 на 64-битном PE, confidence будет
    // тем или иным, но конвенция + скобки — обязательно.
    let sig_line = &header_meta.iter().find(|l| l.contains("busy(")).expect("сигнатурная строка");
    assert!(sig_line.contains("win64"), "convention: {sig_line}");
    // Строка 2: preserved/frame/returns. При много-регистровом
    // preserved (`busy` — win64, non-volatile — до 18 имён) строка
    // выходит за `COMMENT_HARD_WRAP` и режется `header_meta_wrapped`
    // на два куска: голова с `preserved:`, продолжение с `frame:`.
    assert!(header_meta.iter().any(|l| l.starts_with("preserved:")), "preserved: {header_meta:?}");
    assert!(header_meta.iter().any(|l| l.contains("frame:")), "frame: {header_meta:?}");
    // XREF: `main` зовёт `busy` в этом корпусе.
    assert!(
        header_meta.iter().any(|l| l.starts_with("CODE XREF:") && l.contains("main+")),
        "CODE XREF: {header_meta:?}"
    );
}

/// D3: `build_chunk` до окончания discovery идёт линейной развёрткой —
/// не зовёт `functions_of` (тот бы заблокировался на весь discovery в
/// другом потоке) и не рисует заголовков функций (кроме entry).
/// После поднятия `functions_final` тот же чанк собирается с
/// заголовками из `functions_of`.
#[test]
fn build_chunk_before_discovery_shows_bytes_without_function_headers() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("corpus");
    assert!(
        !slot.functions_final.load(Ordering::Relaxed),
        "open_slot оставляет флаг сброшенным — discovery ещё не запускалась"
    );

    // Ключ чанка, покрывающего entry, — берём через `chunk_of_addr` на
    // временном документе с секциями образа.
    let entry = slot.img.parsed(&slot.db).entry_point().expect("calls-x64-Od has entry");
    let key = ListingDoc::chunk_key(entry);

    // Разогреваем счётчик исполнявшихся запросов — все запросы образа
    // (парсинг, секции) уходят из take, дальше он ловит только новые.
    // Слот UI открывается с выключенной телеметрией — тесту она нужна.
    let _ = vect_db::queries::function_bounds(&slot.db, slot.img);
    assert!(slot.db.take_executed().is_empty(), "UI slots record no telemetry");
    slot.db.set_telemetry(true);
    let _ = slot.db.take_executed();

    let (lines_linear, _) = build_chunk(
        &slot,
        key,
        &Arc::default(),
        &BTreeMap::new(),
        Default::default(),
        Default::default(),
    );
    assert!(!lines_linear.is_empty(), "линейная развёртка отдаёт строки");
    let fn_headers_linear: usize =
        lines_linear.iter().filter(|l| l.kind == LineKind::FunctionHeader).count();
    // Ровно 0 или 1: entry-баннер, если entry попал в этот чанк, — но
    // никаких «обычных» заголовков функций (их пока нет — flags=false).
    assert!(
        fn_headers_linear <= 1,
        "линейная развёртка не должна вставлять заголовки, кроме entry: got {fn_headers_linear}"
    );

    // Проверяем, что `functions` salsa-запрос не исполнялся.
    let executed = slot.db.take_executed();
    assert!(
        !executed.iter().any(|s| s.starts_with("functions(")),
        "линейный путь не должен запускать `functions` в salsa: {executed:?}"
    );

    // Поднимаем флаг — та же карта, но теперь строим по полному пути.
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();
    let (lines_full, _) = build_chunk(
        &slot,
        key,
        &Arc::default(),
        &BTreeMap::new(),
        Default::default(),
        Default::default(),
    );
    let fn_headers_full: usize =
        lines_full.iter().filter(|l| l.kind == LineKind::FunctionHeader).count();
    assert!(
        fn_headers_full > fn_headers_linear,
        "полный путь должен добавить заголовки функций: linear={fn_headers_linear}, full={fn_headers_full}"
    );
}

/// MEM-1b: после discovery, но до фактов образа (`worker::facts`), чанк —
/// первый показ: инструкции по `local_cfg`, заголовок функции — имя и
/// строка о фактах, ни одного запроса всего образа (`noreturn_functions`,
/// `call_graph`, `data_refs`); каждый байт по-прежнему ровно в одной
/// строке. С фактами — тот же чанк полный, с сигнатурами.
#[test]
fn before_image_facts_a_chunk_is_a_first_show_without_whole_image_queries() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("corpus");
    let _ = functions_of(&slot.db, slot.img);
    slot.functions_final.store(true, Ordering::Relaxed);
    let entry = slot.img.parsed(&slot.db).entry_point().expect("an entry point");
    let key = ListingDoc::chunk_key(entry);
    slot.db.set_telemetry(true);
    let _ = slot.db.take_executed();
    let build = || {
        build_chunk(
            &slot,
            key,
            &Arc::default(),
            &BTreeMap::new(),
            Default::default(),
            Default::default(),
        )
        .0
    };
    let first = build();
    let executed = slot.db.take_executed();
    for whole in ["noreturn_functions(", "call_graph(", "data_refs("] {
        assert!(
            !executed.iter().any(|q| q.starts_with(whole)),
            "first show ran {whole}…: {executed:?}"
        );
    }
    let metas = |lines: &[Line]| -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.kind == LineKind::Comment)
            .filter_map(|l| l.comment.as_ref().map(|c| c.text.to_string()))
            .collect()
    };
    let headers =
        |lines: &[Line]| lines.iter().filter(|l| l.kind == LineKind::FunctionHeader).count();
    let first_meta = metas(&first);
    assert!(headers(&first) > 0, "function headers on the first show");
    assert!(
        first_meta.iter().any(|t| t.contains(super::super::chunk::FIRST_SHOW_NOTE)),
        "{first_meta:?}"
    );
    assert!(!first_meta.iter().any(|t| t.contains("CODE XREF")), "{first_meta:?}");
    let bytes = |lines: &[Line]| lines.iter().map(line_bytes).sum::<u64>();

    slot.facts.mark_ready();
    let full = build();
    let full_meta = metas(&full);
    assert_eq!(headers(&full), headers(&first), "the same functions");
    assert_eq!(bytes(&full), bytes(&first), "every byte once, either way");
    assert!(!full_meta.iter().any(|t| t.contains(super::super::chunk::FIRST_SHOW_NOTE)));
    assert!(
        full_meta.iter().any(|t| t.contains("; confirmed")
            || t.contains("; hypothesis")
            || t.contains("; unknown")),
        "{full_meta:?}"
    );
}

/// Общий fallback паники/отмены обязан возвращать поколение исходного Job.
#[test]
fn chunk_panic_and_cancellation_fallbacks_echo_the_request_generation() {
    let job = Job::ListingChunk {
        image_id: 77,
        key: 0x1000,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 1234,
    };
    let fail = super::super::dispatch::panic_fallback(&job);
    let panic = fail.clone().into_msg("worker panicked".into());
    assert!(
        matches!(panic, Msg::ListingChunkFailed { image_id: 77, key: 0x1000, generation: 1234, err } if err == "worker panicked")
    );
    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let cancelled = run_cancellable(&inbox, 0, &fail, || vect_db::unwind_cancelled());
    assert!(
        matches!(cancelled, Msg::ListingChunkFailed { image_id: 77, key: 0x1000, generation: 1234, err } if err == "query cancelled")
    );
}

/// Паника xrefs отличается от подтверждённого пустого результата.
#[test]
fn failed_xrefs_worker_fallback_is_not_ready_empty() {
    let job = Job::Xrefs {
        image_id: 1,
        addr: 0x1400_1000,
        names: Arc::default(),
        display: Default::default(),
        names_version: 9,
        request_id: 42,
    };
    let msg = super::super::dispatch::panic_fallback(&job).into_msg("cancelled".into());
    assert!(
        matches!(msg, Msg::XrefsFailed { names_version: 9, request_id: 42, err, .. } if err == "cancelled")
    );
}
