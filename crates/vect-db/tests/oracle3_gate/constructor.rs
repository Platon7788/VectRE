use super::*;

/// `decompile` → `cl /Od` один раз → 32 состояния, EAX+DATA.
pub(super) fn oracle3_constructor(bin: &str, func: &str) -> (usize, usize, usize) {
    assert!(
        !is_leftover_high(bin, func) && !is_named_2pp(bin, func),
        "{func}@{bin}: конструктор попал в skip leftover"
    );
    let bits = bits_of(bin);
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, func);
    let f = Function::new(&db, addr);
    let d = decompile(&db, img, f);
    let incomplete = named_done_false(bin, func);
    if !d.done {
        let why =
            incomplete.unwrap_or_else(|| panic!("{func}@{bin}: done=false {:?}", d.diagnostics));
        eprintln!("{func}@{bin}: done=false ({why})");
    }
    let text = &d.value.text;
    if incomplete.is_none() {
        assert!(!text.contains("__opaque_"), "{func}@{bin}: __opaque_\n{text}");
    }
    let st = structure(&db, img, f);
    require_keywords(&st.value, text, &format!("{func}@{bin}"));
    let obj = compile_od(text, bits).unwrap_or_else(|e| {
        panic!("{func}@{bin} cl:\n{text}\n{e}");
    });
    if let Some(why) = named_oracle3_skip_3(bin, func) {
        eprintln!("{func}@{bin}: 3 skipped ({why}), cl ok");
        return (0, 0, 0);
    }

    let coff = load_coff(&obj).unwrap_or_else(|e| panic!("{func}@{bin} coff: {e}"));
    let name = emit_c_fn_name(addr);
    let obj_entry = coff.symbol(&name).unwrap_or_else(|e| {
        panic!("{func}@{bin} {e}; symbols {:?}", coff.symbols.keys().collect::<Vec<_>>());
    });

    let mut diverged = 0usize;
    let mut completed = 0usize;
    let mut same_err = 0usize;
    for (i, seed) in states().iter().enumerate() {
        let ours = oracle3::physical::run_coff_signature(
            &coff,
            obj_entry,
            bits,
            seed,
            &vect_db::signature(&db, img, f).value,
        );
        let orig = run_pe_function(&pe, addr, bits, seed);
        match (ours, orig) {
            (Ok((a, da)), Ok((b, db))) => {
                completed += 1;
                if eax(a) != eax(b) || da != db {
                    diverged += 1;
                    eprintln!(
                        "{func}@{bin} #{i}: obj EAX={:#x} pe EAX={:#x} data={}",
                        eax(a),
                        eax(b),
                        if da == db { "ok" } else { "DIFF" }
                    );
                }
            }
            (Err(e1), Err(e2)) if err_class(&e1) == err_class(&e2) && err_class(&e1) != "other" => {
                same_err += 1;
            }
            (a, b) => {
                diverged += 1;
                eprintln!(
                    "{func}@{bin} #{i}: {} vs {}",
                    a.as_ref()
                        .map(|(r, _)| format!("EAX={:#x}", eax(*r)))
                        .unwrap_or_else(|e| e.clone()),
                    b.as_ref()
                        .map(|(r, _)| format!("EAX={:#x}", eax(*r)))
                        .unwrap_or_else(|e| e.clone())
                );
            }
        }
    }
    assert_eq!(diverged, 0, "{func}@{bin}: {diverged} расхождений EAX+DATA на 32");
    (completed, same_err, diverged)
}
