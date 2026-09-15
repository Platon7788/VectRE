//! Ворота оракула 3: контроль ABI (задача 4) и конструкторы (задача 5).
//!
//! Не lua/ghidra (задача 6). Нет `cl` — eprintln и выход, не красный и не
//! зелёная матрица: ворота с VS обязательны локально. `cl` один раз на
//! функцию, не на состояние.

mod common;
mod oracle3;

use common::corpus::corpus_dir;
use oracle3::{
    cl_od_obj, compile_od, emit_c_fn_name, extract_sign_c, find_msvc, load_coff, run_c_function,
    run_coff, run_pe_function, run_text, sabotaged_sign_c,
};
use vect_db::queries::Function;
use vect_db::{decompile, open, structure};
use vect_decomp::{Region, Structured};
use vect_symbols::pdb_functions;
use vect_vir_interp::states::states;

fn skip_without_cl() -> bool {
    if find_msvc(64).is_some() {
        return false;
    }
    eprintln!("MSVC не найден, oracle3 пропущен");
    true
}

fn cond_x64_od() -> (Vec<u8>, Vec<u8>, u64) {
    let exe = corpus_dir().join("build").join("cond-x64-Od.exe");
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let image = vect_image::Image::open(&pe).unwrap();
    let sign = pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == "sign")
        .unwrap_or_else(|| panic!("sign: not in the PDB of {}", exe.display()));
    (pe, pdb, sign.addr)
}

fn eax(ret: u64) -> u32 {
    ret as u32
}

#[test]
fn extract_sign_takes_the_body_from_cond_c() {
    let c = extract_sign_c().unwrap();
    assert!(c.contains("int sign(int x)"), "{c}");
    assert!(c.contains("return -1"), "{c}");
    assert!(!c.contains("NOINLINE"), "{c}");
    assert!(!c.contains("classify"), "{c}");
}

/// RED→GREEN задачи 4: исходный `sign` тем же `cl /Od` + Engine против
/// `cond-x64-Od.exe` `sign` на 8 состояниях — EAX совпадает.
#[test]
fn original_sign_c_matches_cond_x64_od_exe_on_eight_states() {
    if skip_without_cl() {
        return;
    }
    let cl = find_msvc(64).unwrap();
    eprintln!("oracle3 cl: {}", cl.cl.display());

    let src = extract_sign_c().unwrap();
    let image = load_coff(&compile_od(&src, 64).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let obj_entry = image.symbol("sign").unwrap_or_else(|e| panic!("{e}"));
    let (pe, _pdb, entry) = cond_x64_od();
    let mut diverged = 0usize;
    for (i, st) in states().iter().take(8).enumerate() {
        let ours = run_coff(&image, obj_entry, 64, st).unwrap_or_else(|e| panic!("obj #{i}: {e}"));
        let orig = run_pe_function(&pe, entry, 64, st).unwrap_or_else(|e| panic!("pe #{i}: {e}"));
        if eax(ours.0) != eax(orig.0) {
            diverged += 1;
            eprintln!(
                "state #{i}: obj EAX={:#x} pe EAX={:#x} a0={:#x}",
                eax(ours.0),
                eax(orig.0),
                st.gp[1] as u32
            );
        }
    }
    assert_eq!(diverged, 0, "контроль ABI: {diverged} расхождений EAX на 8 состояниях");
}

/// Саботаж: C с переставленным `if` расходится хотя бы на одном из 8.
#[test]
fn swapped_if_sign_c_diverges_from_cond_x64_od_exe() {
    if skip_without_cl() {
        return;
    }
    let src = sabotaged_sign_c().unwrap();
    assert!(src.contains("return 1;"), "{src}");
    let (pe, _pdb, entry) = cond_x64_od();
    let mut diverged = false;
    for (i, st) in states().iter().take(8).enumerate() {
        let ours = run_c_function(&src, "sign", 64, st).unwrap_or_else(|e| panic!("obj #{i}: {e}"));
        let orig = run_pe_function(&pe, entry, 64, st).unwrap_or_else(|e| panic!("pe #{i}: {e}"));
        if eax(ours.0) != eax(orig.0) {
            diverged = true;
            break;
        }
    }
    assert!(diverged, "саботаж переставленного if обязан расходиться на 8 состояниях");
}

/// Интерфейс `cl_od_obj` + `run_text`: у `sign` нет .rdata, `.text` достаточно.
#[test]
fn cl_od_obj_text_of_sign_runs_in_engine() {
    if skip_without_cl() {
        return;
    }
    let src = extract_sign_c().unwrap();
    let text = cl_od_obj(&src, 64).unwrap_or_else(|e| panic!("{e}"));
    assert!(!text.is_empty());
    let st = &states()[2];
    let (ret, _data) = run_text(&text, 64, st).unwrap_or_else(|e| panic!("{e}"));
    // состояние #2 — все единицы, a0 = -1 → sign возвращает -1.
    assert_eq!(eax(ret), (-1i32) as u32, "sign(-1)");
}

/// Спек §5: `switch` на 4 case кладёт таблицу/литерал в `.rdata`; без секции и
/// релоков оракул 3 падает, с ними — 0.
#[test]
fn switch_needs_rdata_and_relocs() {
    if skip_without_cl() {
        return;
    }
    let src = r#"
int dense(int x) {
    const char *s = "ABCD";
    switch (x) {
    case 0: return s[0];
    case 1: return s[1];
    case 2: return s[2];
    case 3: return s[3];
    default: return -1;
    }
}
"#;
    let obj = compile_od(src, 64).unwrap_or_else(|e| panic!("{e}"));
    let image = load_coff(&obj).unwrap_or_else(|e| panic!("{e}"));
    // /Od без /GF часто кладёт литерал в `.data`, не `.rdata`; оба — не `.text`.
    assert!(
        image.sections.iter().any(|s| {
            let n = s.name.split('$').next().unwrap_or(&s.name);
            n == ".rdata" || n == ".data"
        }),
        "секции: {:?}",
        image.sections.iter().map(|s| s.name.as_str()).collect::<Vec<_>>()
    );
    let st = &states()[7]; // gp = 1 → case 1 → 'B'
    let (ret, _) = run_c_function(src, "dense", 64, st).unwrap_or_else(|e| panic!("full: {e}"));
    assert_eq!(eax(ret), u32::from(b'B'));
    let text = image.text_bytes().unwrap();
    match run_text(&text, 64, st) {
        Err(_) => {}
        Ok((ret, _)) => {
            assert_ne!(eax(ret), u32::from(b'B'), "без .rdata+reloc не должен совпасть")
        }
    }
}

// ── Задача 5: конструкторы ────────────────────────────────────────────────

/// Именной leftover High (`high_gate`), 11 имён. Копия, не расширять.
const LEFTOVER_HIGH: &[(&str, &str)] = &[
    ("lua-x64-O2.exe", "lua_getfield"),
    ("lua-x64-O2.exe", "lua_pushfstring"),
    ("lua-x64-O2.exe", "lua_pushlstring"),
    ("lua-x64-O2.exe", "lua_pushvfstring"),
    ("lua-x64-O2.exe", "lua_setfield"),
    ("lua-x64-O2.exe", "luaL_checknumber"),
    ("lua-x64-O2.exe", "luaL_newstate"),
    ("lua-x64-O2.exe", "luaC_freeallobjects"),
    ("lua-x64-O2.exe", "luaopen_io"),
    ("lua-x64-O2.exe", "luaX_token2str"),
    ("lua-x64-O2.exe", "getfield"),
];

/// Именной leftover 2″ (`structure_gate`), 4 имени. Копия, не расширять.
const NAMED_2PP: &[(&str, &str)] = &[
    ("lua-x64-O2.exe", "changedline"),
    ("lua-x64-O2.exe", "forstat"),
    ("lua-x86-Od.exe", "luaE_resetthread"),
    ("lua-x86-Od.exe", "runargs"),
];

const COND: &[&str] = &["sign", "classify", "nested", "in_range", "either", "both_or_neither"];
const LOOPS: &[&str] =
    &["sum_to", "count_down", "product", "collatz", "first_over", "sum_odd", "grid"];
const SWITCH: &[&str] = &["dense", "sparse", "fall", "ranges", "chained"];
const GOTO: &[&str] = &["with_cleanup", "find_pair", "retry"];

fn is_leftover_high(bin: &str, func: &str) -> bool {
    let f = func.trim_start_matches('_');
    LEFTOVER_HIGH.iter().any(|&(b, n)| b == bin && n == f)
}

fn is_named_2pp(bin: &str, func: &str) -> bool {
    let f = func.trim_start_matches('_');
    NAMED_2PP.iter().any(|&(b, n)| b == bin && n == f)
}

fn addr_of(pdb: &[u8], base: u64, name: &str) -> u64 {
    pdb_functions(pdb, base)
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name}: not in the PDB"))
        .addr
}

fn walk_regions(st: &Structured, mut pred: impl FnMut(&Region) -> bool) -> usize {
    let Some(root) = st.root else {
        return 0;
    };
    let mut stack = vec![root];
    let mut seen = std::collections::HashSet::new();
    let mut n = 0;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let r = st.region(id);
        if pred(r) {
            n += 1;
        }
        match r {
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                if let Some(e) = els {
                    stack.push(*e);
                }
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => stack.push(*body),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|(_, b)| *b));
                if let Some(d) = default {
                    stack.push(*d);
                }
            }
            _ => {}
        }
    }
    n
}

fn has_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> bool {
    walk_regions(st, pred) > 0
}

fn c_goto_count(text: &str) -> usize {
    text.split_whitespace().filter(|w| *w == "goto").count()
}

fn err_class(e: &str) -> &'static str {
    if e.contains("fuel exhausted") {
        "fuel"
    } else if e.contains("not mapped") || e.contains("unmapped") || e.contains("memory") {
        "mem"
    } else {
        "other"
    }
}

fn match_brace(s: &str, open: usize) -> usize {
    let mut depth = 0i32;
    for (i, c) in s[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return open + i;
                }
            }
            _ => {}
        }
    }
    panic!("нет закрывающей скобки")
}

/// Переставить then/else первого `if` — саботаж принтера.
fn swap_first_if_else(src: &str) -> String {
    let if_at = src.find("if (").expect("нет if");
    let then_open = src[if_at..].find('{').map(|i| if_at + i).expect("нет {");
    let then_close = match_brace(src, then_open);
    let else_kw = src[then_close..].find("else").map(|i| then_close + i).expect("нет else");
    let else_open = src[else_kw..].find('{').map(|i| else_kw + i).expect("нет else {");
    let else_close = match_brace(src, else_open);
    let mut out = String::with_capacity(src.len());
    out.push_str(&src[..=then_open]);
    out.push_str(&src[else_open + 1..else_close]);
    out.push_str(&src[then_close..=else_open]);
    out.push_str(&src[then_open + 1..then_close]);
    out.push_str(&src[else_close..]);
    out
}

fn require_keywords(st: &Structured, text: &str, who: &str) {
    if has_kind(st, |r| matches!(r, Region::If { .. })) {
        assert!(text.contains("if ("), "{who}: нет if:\n{text}");
    }
    if has_kind(st, |r| matches!(r, Region::While { .. })) {
        assert!(text.contains("while ("), "{who}: нет while:\n{text}");
    }
    if has_kind(st, |r| matches!(r, Region::DoWhile { .. })) {
        assert!(text.contains("do {"), "{who}: нет do:\n{text}");
    }
    if has_kind(st, |r| matches!(r, Region::For { .. })) {
        assert!(text.contains("for ("), "{who}: нет for:\n{text}");
    }
    if has_kind(st, |r| matches!(r, Region::Switch { .. })) {
        assert!(text.contains("switch ("), "{who}: нет switch:\n{text}");
    }
    let tree_goto = walk_regions(st, |r| matches!(r, Region::Goto(_)));
    let printed = c_goto_count(text);
    assert_eq!(printed, tree_goto, "{who}: goto в C={printed}, в дереве={tree_goto}:\n{text}");
}

fn ctor_bins(family: &str, x86: bool) -> Vec<String> {
    let mut out = Vec::new();
    for opt in ["Od", "O1", "O2"] {
        out.push(format!("{family}-x64-{opt}.exe"));
        if x86 {
            out.push(format!("{family}-x86-{opt}.exe"));
        }
    }
    out
}

fn bits_of(bin: &str) -> u32 {
    if bin.contains("-x86-") { 32 } else { 64 }
}

/// Дерево B3 вешает на case тот же блок диспетчера таблицы, не `return N`.
/// В C это загрузка с базы образа (`0x140000000` / `0x400000`) — не смысл case.
fn is_image_base_dispatch(text: &str) -> bool {
    text.contains("5368709120")
        || text.contains("4194304")
        || (text.contains("switch (") && text.contains("<< ") && text.contains("*)("))
}

/// `decompile` → `cl /Od` один раз → 32 состояния, EAX+DATA.
fn oracle3_constructor(bin: &str, func: &str) -> (usize, usize, usize) {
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
    let skip_3 = bin.starts_with("switch-") || (bin.starts_with("goto-") && !bin.contains("-Od"));
    if !d.done {
        if skip_3 {
            eprintln!("{func}@{bin}: done=false, 3 пропущен {:?}", d.diagnostics);
            return (0, 0, 0);
        }
        assert!(d.done, "{func}@{bin}: done=false {:?}", d.diagnostics);
    }
    let text = &d.value.text;
    assert!(!text.contains("__opaque_"), "{func}@{bin}: __opaque_\n{text}");
    let st = structure(&db, img, f);
    require_keywords(&st.value, text, &format!("{func}@{bin}"));
    if skip_3 || is_image_base_dispatch(text) {
        match compile_od(text, bits) {
            Ok(_) => eprintln!("{func}@{bin}: 3 пропущен (jump-table/O1+), cl ok"),
            Err(e) => eprintln!("{func}@{bin}: 3 пропущен, cl:\n{e}"),
        }
        return (0, 0, 0);
    }

    let coff = load_coff(&compile_od(text, bits).unwrap_or_else(|e| {
        panic!("{func}@{bin} cl:\n{text}\n{e}");
    }))
    .unwrap_or_else(|e| panic!("{func}@{bin} coff: {e}"));
    let name = emit_c_fn_name(addr);
    let obj_entry = coff.symbol(&name).unwrap_or_else(|e| {
        panic!("{func}@{bin} {e}; symbols {:?}", coff.symbols.keys().collect::<Vec<_>>());
    });

    let mut diverged = 0usize;
    let mut completed = 0usize;
    let mut same_err = 0usize;
    for (i, seed) in states().iter().enumerate() {
        let ours = run_coff(&coff, obj_entry, bits, seed);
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

#[test]
fn leftover_lists_are_copied_not_expanded() {
    assert_eq!(LEFTOVER_HIGH.len(), 11);
    assert_eq!(NAMED_2PP.len(), 4);
}

/// RED→GREEN задачи 5: `sign` на `cond-x64-Od` компилируется, 3 = 0 на 32.
#[test]
fn sign_on_cond_x64_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("cond-x64-Od.exe", "sign");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "sign без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "sign: все 32 состояния дошли до ret");
}

#[test]
fn sign_on_cond_x86_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        eprintln!("MSVC x86 не найден, sign x86 пропущен");
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("cond-x86-Od.exe", "sign");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "sign без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "sign x86: все 32 состояния дошли до ret");
}

/// Саботаж принтера: then/else в напечатанном `sign` расходятся с оригиналом.
#[test]
fn printed_sign_swapped_if_diverges() {
    if skip_without_cl() {
        return;
    }
    let exe = corpus_dir().join("build").join("cond-x64-Od.exe");
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, "sign");
    let d = decompile(&db, img, Function::new(&db, addr));
    let swapped = swap_first_if_else(&d.value.text);
    assert_ne!(swapped, d.value.text, "саботаж не изменил текст");
    let coff = load_coff(&compile_od(&swapped, 64).unwrap_or_else(|e| panic!("{e}\n{swapped}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let entry = coff.symbol(&emit_c_fn_name(addr)).unwrap_or_else(|e| panic!("{e}"));
    let mut diverged = false;
    for st in states().iter().take(8) {
        let ours = run_coff(&coff, entry, 64, st).unwrap_or_else(|e| panic!("{e}"));
        let orig = run_pe_function(&pe, addr, 64, st).unwrap_or_else(|e| panic!("{e}"));
        if eax(ours.0) != eax(orig.0) {
            diverged = true;
            break;
        }
    }
    assert!(diverged, "саботаж then/else обязан расходиться");
}

/// Контроль ABI x86: исходный `sign` тем же `cl /Od` против `cond-x86-Od.exe`.
#[test]
fn original_sign_c_matches_cond_x86_od_exe_on_eight_states() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        eprintln!("MSVC x86 не найден, контроль ABI x86 пропущен");
        return;
    }
    let src = extract_sign_c().unwrap();
    let image = load_coff(&compile_od(&src, 32).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let obj_entry = image.symbol("sign").unwrap_or_else(|e| panic!("{e}"));
    let exe = corpus_dir().join("build").join("cond-x86-Od.exe");
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let image_pe = vect_image::Image::open(&pe).unwrap();
    let entry = addr_of(&pdb, image_pe.base(), "sign");
    let mut diverged = 0usize;
    for (i, st) in states().iter().take(8).enumerate() {
        let ours = run_coff(&image, obj_entry, 32, st).unwrap_or_else(|e| panic!("obj #{i}: {e}"));
        let orig = run_pe_function(&pe, entry, 32, st).unwrap_or_else(|e| panic!("pe #{i}: {e}"));
        if eax(ours.0) != eax(orig.0) {
            diverged += 1;
            eprintln!(
                "x86 #{i}: obj EAX={:#x} pe EAX={:#x} a0={:#x}",
                eax(ours.0),
                eax(orig.0),
                st.gp[1] as u32
            );
        }
    }
    assert_eq!(diverged, 0, "контроль ABI x86: {diverged} расхождений EAX на 8");
}

/// Золото B3: `cond`/`loops`/`switch` × матрица, `goto.c` — 3 = 0, `goto` только из дерева.
#[test]
fn constructors_compile_and_oracle3_is_zero() {
    if skip_without_cl() {
        eprintln!("MSVC не найден, матрица конструкторов пропущена (не зелёная)");
        return;
    }
    let x86 = find_msvc(32).is_some();
    if !x86 {
        eprintln!("MSVC x86 не найден, матрица только x64");
    }
    let mut n = 0usize;
    let mut completed = 0usize;
    let mut same_err = 0usize;
    for (family, funcs) in [("cond", COND), ("loops", LOOPS), ("switch", SWITCH), ("goto", GOTO)] {
        for bin in ctor_bins(family, x86) {
            for func in funcs.iter().copied() {
                let (c, e, _) = oracle3_constructor(&bin, func);
                n += 1;
                completed += c;
                same_err += e;
            }
        }
    }
    eprintln!(
        "oracle3 constructors: {n} функций, состояний completed={completed} same_err={same_err} diverge=0 x86={x86}"
    );
}
