//! LST-2 на корпусе MSVC: имена кадра в листинге x64 (`rsp`, домашние
//! слоты) и x86 (`ebp`), и в узлах графа снимка — те же, что в листинге.

use super::*;

/// Слот корпуса после discovery.
fn corpus(name: &str) -> Option<Opened> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return None;
    }
    let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("corpus");
    let _ = functions_of(&slot.db, slot.img).clone();
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();
    Some(slot)
}

/// Текст инструкций первых `n` чанков секции кода: `(адрес, текст, байты)`.
fn code_lines(slot: &Opened, n: u64) -> Vec<(u64, String, Vec<u8>)> {
    let sections = doc_sections(slot.img.parsed(&slot.db));
    let text = sections.iter().find(|s| s.executable).expect("code section");
    let first = ListingDoc::chunk_key(text.start);
    let mut out = Vec::new();
    for k in 0..n {
        let key = first + k * crate::listing_doc::CHUNK;
        let (lines, _) = build_chunk(
            slot,
            key,
            &Arc::default(),
            &BTreeMap::new(),
            Default::default(),
            Default::default(),
        );
        out.extend(
            lines
                .iter()
                .filter(|l| l.kind == egui_listing::LineKind::Instruction)
                .map(|l| (l.address.unwrap_or(0), code_text(l), l.bytes.to_vec())),
        );
    }
    out
}

/// Каждое имя кадра стоит в операнде на `esp`/`ebp` (`rsp`/`rbp`), и в
/// машинном коде этой инструкции — число, а не имя.
fn assert_named_only_on_stack_bases(lines: &[(u64, String, Vec<u8>)], bits: u32) {
    let dis = vect_db::queries::disassembler(bits);
    for (addr, text, bytes) in
        lines.iter().filter(|(_, t, _)| t.contains("arg_") || t.contains("var_"))
    {
        let raw = dis.decode_at(bytes, *addr).text;
        assert!(
            ["[esp", "[ebp", "[rsp", "[rbp"].iter().any(|b| text.contains(b) && raw.contains(b)),
            "{addr:#x}: {text} (raw {raw})"
        );
        assert!(!raw.contains("arg_") && !raw.contains("var_"), "{raw}");
    }
}

#[test]
fn x64_home_slots_and_rsp_locals_are_named() {
    let Some(slot) = corpus("calls-x64-Od.exe") else { return };
    let lines = code_lines(&slot, 4);
    let texts: Vec<&str> = lines.iter().map(|(_, t, _)| t.as_str()).collect();
    // -Od сохраняет ecx/rcx в домашний слот: `[rsp+8]` на входе — `arg_0`, после
    // `sub rsp,48h` — `[rsp+48h+arg_0]`, как у IDA.
    assert!(texts.iter().any(|t| t.starts_with("mov [rsp+arg_0],")), "{texts:#?}");
    assert!(texts.iter().any(|t| t.contains("[rsp+48h+arg_0]")), "{texts:#?}");
    assert!(texts.iter().any(|t| t.contains("+var_")), "an rsp local: {texts:#?}");
    assert_named_only_on_stack_bases(&lines, 64);
}

#[test]
fn x86_ebp_arguments_are_named() {
    let Some(slot) = corpus("calls-x86-Od.exe") else { return };
    let lines = code_lines(&slot, 4);
    let texts: Vec<&str> = lines.iter().map(|(_, t, _)| t.as_str()).collect();
    assert!(texts.iter().any(|t| t.contains("[ebp+arg_0]")), "{texts:#?}");
    assert_named_only_on_stack_bases(&lines, 32);
}

/// Узлы графа снимка — токены листинга: с именами кадра, если они
/// включены, иначе как в машинном коде.
#[test]
fn the_graph_of_a_snapshot_names_the_frame_like_the_listing() {
    let Some(slot) = corpus("calls-x86-Od.exe") else { return };
    let names: Arc<BTreeMap<u64, String>> = Arc::default();
    let funcs = functions_of(&slot.db, slot.img).clone();
    let mut report = |_: AnalysisPhase, _: Option<f32>, _: String| {};
    let named = funcs.iter().find_map(|&f| {
        let snap =
            snapshot_of(&slot, f, None, None, false, &names, Default::default(), true, &mut report)
                .ok()?;
        let hit = snap.listing_insns.iter().find_map(|i| {
            let l = i.line.as_ref()?;
            let t = code_text(l);
            t.contains("[ebp+arg_0]").then_some((i.addr, t))
        })?;
        Some((f, hit))
    });
    let (f, (addr, text)) = named.expect("a function reading [ebp+arg_0]");
    let snap =
        snapshot_of(&slot, f, None, None, false, &names, Default::default(), false, &mut report)
            .expect("snapshot");
    let raw = snap.listing_insns.iter().find(|i| i.addr == addr).and_then(|i| i.line.as_ref());
    let raw = code_text(raw.expect("the same instruction"));
    assert!(!raw.contains("arg_") && raw.contains("[ebp+"), "{text} vs {raw}");
}
