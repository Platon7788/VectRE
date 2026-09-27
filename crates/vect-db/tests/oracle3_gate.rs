//! Ворота оракула 3: контроль ABI (задача 4), конструкторы (задача 5),
//! lua-доля (задача 6). Нет `cl` — eprintln и выход, не красный и не
//! зелёная матрица: ворота с VS обязательны локально. `cl` один раз на
//! функцию, не на состояние. lua: журнал compiled / oracle3-same /
//! uncompiled; ненуле uncompiled — не fail.

mod common;
mod oracle3;

use common::corpus::{corpus_dir, corpus_objects, module_file};
use oracle3::{
    cl_od_obj, compile_od, emit_c_fn_name, extract_sign_c, find_msvc, load_coff, run_c_function,
    run_coff, run_pe_function, run_text, sabotaged_sign_c,
};
use vect_db::queries::Function;
use vect_db::{decompile, open, open_with_pdb, structure};
use vect_decomp::{Region, Structured};
use vect_symbols::{pdb_functions, pdb_modules};
use vect_vir_interp::states::states;

fn skip_without_cl() -> bool {
    if find_msvc(64).is_some() {
        return false;
    }
    vect_image::test_input::missing(format_args!("MSVC не найден, oracle3 пропущен"));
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

// `fall` @ O1/O2 был именным пропуском («dest-тела читают устаревшую φ»):
// с выходом из SSA (DQ-1) — 3=0 на 32 состояниях, пропуска нет.

/// x86 O2 `ranges`: двухэтажная таблица (байт-индекс + dest). Руки 0..3 —
/// dest-таблица 1:1, не кластеры `0..3 → 1`; слоты ≥4 читают `.rdata` как код
/// (`*(uint8_t*)(x+4198992)`, unmapped). x86 O1 и (после DQ-1) Od — 3=0.
const SWITCH_X86_RANGES_WHY: &str = "ranges@switch-x86-O2: two-level table; cases 0..3 are dest-table not clusters, slots>=4 load .rdata";

/// G Task 3: C называет четыре цели, но это чужие функции; obj без их тел.
const TRAP_INDIRECT_WHY: &str = "trap_indirect: C зовёт четыре цели; obj без их тел, 3 не гоняется";

/// goto.c x64 O2 `find_pair`: `leave` без Const-адреса в High
/// (`IndirectUnresolved`) — в C `__opaque_`, объект не исполним. Остальные
/// goto.c O1/O2 были именным пропуском «register-φ vs PE»; с выходом из SSA
/// (DQ-1) — 3=0 на 32 состояниях. Безымянный skip — fail.
const GOTO_OPT_WHY: &str = "goto.c x64 O2 find_pair: IndirectUnresolved leave → __opaque_ in C";

/// Именной leftover оракула 3 на `goto.c` O1/O2. Od сюда не входит.
const NAMED_GOTO_OPT: &[(&str, &str, &str)] = &[("goto-x64-O2.exe", "find_pair", GOTO_OPT_WHY)];

/// `done == false` на конструкторе — именной why. Безымянный — fail.
const NAMED_DONE_FALSE: &[(&str, &str, &str)] =
    &[("goto-x64-O2.exe", "find_pair", "IndirectUnresolved: leave has no Const addr in High")];

/// Ждёт стадию **CS** (сводки функций: анализ сохранения регистров, входы и
/// порча вызываемых снизу вверх по SCC графа вызовов). RV-H H1 (9e8c336)
/// оставляет в переписанной VM вызов проверки кадра из эпилога — это верно,
/// но выход из SSA считает, что любой вызов портит регистр возврата, и C
/// печатает `return ret`: `done = false` с диагностиками ниже. Отметка не
/// пропуск: [`expect_pending_cs`] требует ровно этот отказ и падает, когда
/// функция проходит, — CS обязана снять отметку.
const PENDING_CS_WHY: &str = "stage CS (function summaries: preservation analysis, callee inputs/clobbers bottom-up over call-graph SCCs): out-of-SSA assumes every call clobbers the return register, the kept VM-epilogue frame-check call makes `return ret`";

/// Вход — регистр возврата, испорченный вызовом.
const CS_RET_CLOBBERED: &str = "выход из SSA: вход — регистр, испорченный вызовом (значение возврата; функция void или вызываемый вернул значение — сигнатура?): ret";

/// `(bin, func, ожидаемые диагностики выхода из SSA — ровно этот список)`.
const PENDING_CS: &[(&str, &str, &[&str])] = &[
    (
        "traps-x64-Od.exe",
        "trap_vm",
        &[
            CS_RET_CLOBBERED,
            "выход из SSA: чтение неопределённого значения на каком-то пути (аргумент вызова; сигнатура вызываемого шире?): v305",
        ],
    ),
    ("traps-x86-Od.exe", "trap_vm", &[CS_RET_CLOBBERED]),
];

/// Отмечена ли функция как ждущая CS. Отмеченная обязана не пройти ровно
/// так, как записано: `done == false`, диагностики выхода из SSA — точно
/// ожидаемые. Прошла или отказ другой — fail с требованием снять отметку.
fn expect_pending_cs(bin: &str, func: &str) -> bool {
    let Some(&(_, _, expected)) = PENDING_CS.iter().find(|&&(b, f, _)| b == bin && f == func)
    else {
        return false;
    };
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, func);
    let d = decompile(&db, img, Function::new(&db, addr));
    assert!(
        !d.done,
        "{func}@{bin}: done=true — отметка PENDING_CS устарела, стадия CS должна её снять ({PENDING_CS_WHY})"
    );
    let got: Vec<&str> = d
        .diagnostics
        .iter()
        .filter(|x| x.kind == vect_decomp::DiagnosticKind::OutOfSsa)
        .map(|x| x.message.as_str())
        .collect();
    assert_eq!(
        got, expected,
        "{func}@{bin}: отказ не тот, что ждёт CS — разобрать ({PENDING_CS_WHY}); все: {:?}",
        d.diagnostics
    );
    eprintln!("{func}@{bin}: pending CS ({PENDING_CS_WHY})");
    true
}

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

/// Именной skip оракула 3 (не 3=0). Безымянный — fail.
fn named_oracle3_skip_3(bin: &str, func: &str) -> Option<&'static str> {
    let f = func.trim_start_matches('_');
    if bin.starts_with("switch-") && f == "ranges" && bin.contains("-x86-") && bin.contains("-O2") {
        return Some(SWITCH_X86_RANGES_WHY);
    }
    if bin.starts_with("traps-") && f == "trap_indirect" {
        return Some(TRAP_INDIRECT_WHY);
    }
    NAMED_GOTO_OPT.iter().find(|&&(b, n, _)| b == bin && n == f).map(|&(_, _, why)| why)
}

fn named_done_false(bin: &str, func: &str) -> Option<&'static str> {
    let f = func.trim_start_matches('_');
    NAMED_DONE_FALSE.iter().find(|&&(b, n, _)| b == bin && n == f).map(|&(_, _, why)| why)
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
    assert_eq!(NAMED_GOTO_OPT.len(), 1);
    assert!(NAMED_GOTO_OPT.iter().all(|(b, ..)| !b.contains("-Od")));
    assert!(NAMED_DONE_FALSE.iter().all(|(b, f, _)| named_oracle3_skip_3(b, f).is_some()));
}

#[test]
fn oracle3_skip_3_is_named_not_silent() {
    for bin in ctor_bins("switch", true) {
        for &func in SWITCH {
            let skip = named_oracle3_skip_3(&bin, func);
            if func == "ranges" && bin.contains("-x86-") && bin.contains("-O2") {
                assert_eq!(skip, Some(SWITCH_X86_RANGES_WHY), "{func}@{bin}");
            } else {
                assert_eq!(skip, None, "{func}@{bin}: не leftover");
            }
        }
    }
    for bin in ctor_bins("goto", true) {
        for &func in GOTO {
            let skip = named_oracle3_skip_3(&bin, func);
            if bin == "goto-x64-O2.exe" && func == "find_pair" {
                assert_eq!(skip, Some(GOTO_OPT_WHY), "{func}@{bin}");
            } else {
                assert_eq!(skip, None, "{func}@{bin}: не leftover (DQ-1)");
            }
        }
    }
    assert_eq!(named_oracle3_skip_3("cond-x64-Od.exe", "sign"), None);
    assert_eq!(named_oracle3_skip_3("loops-x86-O2.exe", "sum_to"), None);
    assert_eq!(named_oracle3_skip_3("goto-x64-O1.exe", "unknown"), None);
}

#[test]
fn constructor_done_false_is_named() {
    let mut unnamed = Vec::new();
    let mut named = Vec::new();
    for (family, funcs) in [("cond", COND), ("loops", LOOPS), ("switch", SWITCH), ("goto", GOTO)] {
        for bin in ctor_bins(family, true) {
            let exe = corpus_dir().join("build").join(&bin);
            let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
            let (db, img) = open(&pe).unwrap();
            let base = img.parsed(&db).base();
            let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
            for func in funcs.iter().copied() {
                let addr = addr_of(&pdb, base, func);
                let d = decompile(&db, img, Function::new(&db, addr));
                if d.done {
                    assert!(
                        named_done_false(&bin, func).is_none(),
                        "{func}@{bin}: done=true, но в NAMED_DONE_FALSE"
                    );
                    continue;
                }
                match named_done_false(&bin, func) {
                    Some(why) => named.push(format!("{func}@{bin}: {why}")),
                    None => unnamed.push(format!("{func}@{bin}: {:?}", d.diagnostics)),
                }
            }
        }
    }
    for n in &named {
        eprintln!("done=false named: {n}");
    }
    assert!(unnamed.is_empty(), "unnamed done=false: {unnamed:#?}");
}

#[test]
fn named_goto_opt_leftovers_compile() {
    if skip_without_cl() {
        return;
    }
    let x86 = find_msvc(32).is_some();
    for &(bin, func, _) in NAMED_GOTO_OPT {
        if bin.contains("-x86-") && !x86 {
            continue;
        }
        assert_eq!(oracle3_constructor(bin, func), (0, 0, 0), "{func}@{bin}");
    }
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
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, sign x86 пропущен"));
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("cond-x86-Od.exe", "sign");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "sign без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "sign x86: все 32 состояния дошли до ret");
}

/// Jump-table dest-тела: `dense` на `switch-x64-Od` компилируется, 3 = 0 на 32.
#[test]
fn dense_on_switch_x64_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("switch-x64-Od.exe", "dense");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "dense без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "dense: все 32 состояния дошли до ret");
}

#[test]
fn dense_on_switch_x86_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, dense x86 пропущен"));
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("switch-x86-Od.exe", "dense");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "dense без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "dense x86: все 32 состояния дошли до ret");
}

#[test]
fn switch_od_constructors_compile_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let x86 = find_msvc(32).is_some();
    if !x86 {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, switch Od только x64"));
    }
    for bin in ["switch-x64-Od.exe", "switch-x86-Od.exe"] {
        if bin.contains("-x86-") && !x86 {
            continue;
        }
        for &func in SWITCH {
            if named_oracle3_skip_3(bin, func).is_some() {
                let _ = oracle3_constructor(bin, func);
                continue;
            }
            let (completed, same_err, diverged) = oracle3_constructor(bin, func);
            assert_eq!(diverged, 0, "{func}@{bin}");
            assert_eq!(same_err, 0, "{func}@{bin}: не должен исчерпать топливо");
            assert_eq!(completed, 32, "{func}@{bin}: все 32 состояния дошли до ret");
        }
    }
}

/// G Task 2: `trap_opaque` на `traps-x64-Od` компилируется, 3 = 0 на 32.
#[test]
fn trap_opaque_on_traps_x64_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x64-Od.exe", "trap_opaque");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_opaque без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "trap_opaque: все 32 состояния дошли до ret");
}

#[test]
fn trap_opaque_on_traps_x86_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!(
            "MSVC x86 не найден, trap_opaque x86 пропущен"
        ));
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x86-Od.exe", "trap_opaque");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_opaque без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "trap_opaque x86: все 32 состояния дошли до ret");
}

/// G Task 3: `trap_overlap` — C `x+1` компилируется, 3 = 0.
#[test]
fn trap_overlap_on_traps_x64_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x64-Od.exe", "trap_overlap");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_overlap без циклов");
    assert_eq!(completed, 32, "trap_overlap: все 32 состояния дошли до ret");
}

#[test]
fn trap_overlap_on_traps_x86_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!(
            "MSVC x86 не найден, trap_overlap x86 пропущен"
        ));
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x86-Od.exe", "trap_overlap");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_overlap x86 без циклов");
    assert_eq!(completed, 32, "trap_overlap x86: все 32 состояния дошли до ret");
}

/// G Task 4: `trap_flatten` — C `3x+1` компилируется, 3 = 0.
#[test]
fn trap_flatten_on_traps_x64_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x64-Od.exe", "trap_flatten");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_flatten без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "trap_flatten: все 32 состояния дошли до ret");
}

#[test]
fn trap_flatten_on_traps_x86_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!(
            "MSVC x86 не найден, trap_flatten x86 пропущен"
        ));
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x86-Od.exe", "trap_flatten");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_flatten x86 без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "trap_flatten x86: все 32 состояния дошли до ret");
}

/// G Task 5: `trap_vm` — C `(x+2)*3` компилируется, 3 = 0. Пока отмечена
/// [`PENDING_CS`] — проверяется ровно ожидаемый отказ.
#[test]
fn trap_vm_on_traps_x64_od_compiles_and_oracle3_is_zero() {
    if expect_pending_cs("traps-x64-Od.exe", "trap_vm") {
        return;
    }
    if skip_without_cl() {
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x64-Od.exe", "trap_vm");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_vm без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "trap_vm: все 32 состояния дошли до ret");
}

#[test]
fn trap_vm_on_traps_x86_od_compiles_and_oracle3_is_zero() {
    if expect_pending_cs("traps-x86-Od.exe", "trap_vm") {
        return;
    }
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, trap_vm x86 пропущен"));
        return;
    }
    let (completed, same_err, diverged) = oracle3_constructor("traps-x86-Od.exe", "trap_vm");
    assert_eq!(diverged, 0);
    assert_eq!(same_err, 0, "trap_vm x86 без циклов: не должен исчерпать топливо");
    assert_eq!(completed, 32, "trap_vm x86: все 32 состояния дошли до ret");
}

/// G Task 3: `trap_indirect` — именной skip 3 (четыре цели без тел в obj).
#[test]
fn trap_indirect_on_traps_od_is_oracle3_zero_or_named_skip() {
    if skip_without_cl() {
        return;
    }
    for (bin, bits) in [("traps-x64-Od.exe", 64u32), ("traps-x86-Od.exe", 32)] {
        if bits == 32 && find_msvc(32).is_none() {
            vect_image::test_input::missing(format_args!(
                "MSVC x86 не найден, trap_indirect x86 пропущен"
            ));
            continue;
        }
        assert_eq!(named_oracle3_skip_3(bin, "trap_indirect"), Some(TRAP_INDIRECT_WHY));
        let exe = corpus_dir().join("build").join(bin);
        let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
        let (db, img) = open(&pe).unwrap();
        let base = img.parsed(&db).base();
        let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
        let addr = addr_of(&pdb, base, "trap_indirect");
        let d = decompile(&db, img, Function::new(&db, addr));
        match compile_od(&d.value.text, bits) {
            Ok(_) => eprintln!("trap_indirect@{bin}: 3 skipped ({TRAP_INDIRECT_WHY}), cl ok"),
            Err(e) => eprintln!("trap_indirect@{bin}: 3 skipped ({TRAP_INDIRECT_WHY}): {e}"),
        }
    }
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
        vect_image::test_input::missing(format_args!(
            "MSVC x86 не найден, контроль ABI x86 пропущен"
        ));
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

fn manhattan_decompile(bin: &str) -> String {
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let (db, img) = open_with_pdb(&pe, Some(&pdb)).unwrap();
    let base = img.parsed(&db).base();
    let addr = addr_of(&pdb, base, "manhattan");
    decompile(&db, img, Function::new(&db, addr)).value.text.clone()
}

/// Стадия C задача 6: `decompile` с PDB печатает `struct point` и `a0->x`; 3 = 0.
#[test]
fn manhattan_on_structs_x64_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    let text = manhattan_decompile("structs-x64-Od.exe");
    assert!(text.contains("struct point"), "{text}");
    assert!(text.contains("a0->x"), "{text}");
    assert!(text.contains("a1->y") || text.contains("a1->x"), "{text}");
    let (_completed, _same_err, diverged) = oracle3_constructor("structs-x64-Od.exe", "manhattan");
    assert_eq!(diverged, 0);
}

#[test]
fn manhattan_on_structs_x86_od_compiles_and_oracle3_is_zero() {
    if skip_without_cl() {
        return;
    }
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, manhattan x86 пропущен"));
        return;
    }
    let (_completed, _same_err, diverged) = oracle3_constructor("structs-x86-Od.exe", "manhattan");
    assert_eq!(diverged, 0);
}

/// Золото B3: `cond`/`loops`/`switch` × матрица, `goto.c` — 3 = 0, `goto` только из дерева.
#[test]
fn constructors_compile_and_oracle3_is_zero() {
    if skip_without_cl() {
        vect_image::test_input::missing(format_args!(
            "MSVC не найден, матрица конструкторов пропущена (не зелёная)"
        ));
        return;
    }
    let x86 = find_msvc(32).is_some();
    if !x86 {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, матрица только x64"));
    }
    let mut n = 0usize;
    let mut skipped_3 = 0usize;
    let mut completed = 0usize;
    let mut same_err = 0usize;
    for (family, funcs) in [("cond", COND), ("loops", LOOPS), ("switch", SWITCH), ("goto", GOTO)] {
        for bin in ctor_bins(family, x86) {
            for func in funcs.iter().copied() {
                let (c, e, _) = oracle3_constructor(&bin, func);
                n += 1;
                if c == 0 && e == 0 {
                    skipped_3 += 1;
                }
                completed += c;
                same_err += e;
            }
        }
    }
    eprintln!(
        "oracle3 constructors: {n} функций (3 skipped={skipped_3} named B3/goto-opt), состояний completed={completed} same_err={same_err} diverge=0 x86={x86}"
    );
}

// ── Задача 6: lua журнал ───────────────────────────────────────────────────

const LUA_BINS: &[&str] = &["lua-x64-Od.exe", "lua-x64-O2.exe", "lua-x86-Od.exe", "lua-x86-O2.exe"];

/// Правда корпуса: PDB-процедуры модулей `.obj` lua, без CRT.
fn lua_corpus_functions(
    bin: &str,
) -> (Vec<u8>, vect_db::Database, vect_db::ImageInput, Vec<(String, u64)>) {
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let objects = corpus_objects(&exe);
    let mut truth: Vec<(String, u64)> = pdb_modules(&pdb, base)
        .unwrap()
        .into_iter()
        .filter(|m| objects.contains(&module_file(&m.name)))
        .flat_map(|m| m.functions)
        .map(|f| (f.name.trim_start_matches('_').to_string(), f.addr))
        .collect();
    truth.sort_by_key(|(_, a)| *a);
    truth.dedup_by_key(|(_, a)| *a);
    (pe, db, img, truth)
}

#[derive(Default)]
struct LuaRates {
    functions: usize,
    leftover: usize,
    compiled: usize,
    uncompiled: usize,
    oracle3_same: usize,
    oracle3_skip: usize,
    oracle3_diverge: usize,
    gotos: u64,
    lines: u64,
    uncompiled_samples: Vec<String>,
}

impl LuaRates {
    fn add(&mut self, o: LuaRates) {
        self.functions += o.functions;
        self.leftover += o.leftover;
        self.compiled += o.compiled;
        self.uncompiled += o.uncompiled;
        self.oracle3_same += o.oracle3_same;
        self.oracle3_skip += o.oracle3_skip;
        self.oracle3_diverge += o.oracle3_diverge;
        self.gotos += o.gotos;
        self.lines += o.lines;
        self.uncompiled_samples.extend(o.uncompiled_samples);
    }
}

fn c_line_count(text: &str) -> u64 {
    if text.is_empty() { 0 } else { 1 + text.bytes().filter(|&b| b == b'\n').count() as u64 }
}

/// `decompile` → `cl /Od`; leftover High 11 и named 2″ 4 — skip, как у 3.
/// Не fail на uncompiled. `__opaque_` — compiled, 3 skip.
fn lua_bin_rates(bin: &str) -> LuaRates {
    let bits = bits_of(bin);
    let (pe, db, img, funcs) = lua_corpus_functions(bin);
    let mut r = LuaRates { functions: funcs.len(), ..LuaRates::default() };
    for (i, (func, addr)) in funcs.into_iter().enumerate() {
        if i > 0 && i % 50 == 0 {
            eprintln!(
                "  {bin}: {i}/{} compiled={} uncompiled={} 3same={} 3div={}",
                r.functions, r.compiled, r.uncompiled, r.oracle3_same, r.oracle3_diverge
            );
        }
        if is_leftover_high(bin, &func) || is_named_2pp(bin, &func) {
            r.leftover += 1;
            continue;
        }
        let d = decompile(&db, img, Function::new(&db, addr));
        let text = &d.value.text;
        r.gotos += c_goto_count(text) as u64;
        r.lines += c_line_count(text);
        match compile_od(text, bits) {
            Err(e) => {
                r.uncompiled += 1;
                if r.uncompiled_samples.len() < 12 {
                    let first = e.lines().find(|l| !l.trim().is_empty()).unwrap_or("cl failed");
                    r.uncompiled_samples.push(format!("{func}@{bin}: {first}"));
                }
            }
            Ok(obj) => {
                r.compiled += 1;
                if text.contains("__opaque_") || text.is_empty() {
                    r.oracle3_skip += 1;
                    continue;
                }
                let Ok(coff) = load_coff(&obj) else {
                    r.oracle3_diverge += 1;
                    continue;
                };
                let name = emit_c_fn_name(addr);
                let Ok(obj_entry) = coff.symbol(&name) else {
                    r.oracle3_diverge += 1;
                    continue;
                };
                let mut diverged = false;
                for seed in states().iter() {
                    let ours = run_coff(&coff, obj_entry, bits, seed);
                    let orig = run_pe_function(&pe, addr, bits, seed);
                    match (ours, orig) {
                        (Ok((a, da)), Ok((b, db))) if eax(a) == eax(b) && da == db => {}
                        (Err(e1), Err(e2))
                            if err_class(&e1) == err_class(&e2) && err_class(&e1) != "other" => {}
                        _ => {
                            diverged = true;
                            break;
                        }
                    }
                }
                if diverged {
                    r.oracle3_diverge += 1;
                } else {
                    r.oracle3_same += 1;
                }
            }
        }
    }
    r
}

/// RED→GREEN задачи 6: lua `decompile` не паникует. Не ворота компиляции.
#[test]
fn lua_gettop_decompiles_without_panic() {
    let exe = corpus_dir().join("build").join("lua-x64-Od.exe");
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, "lua_gettop");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decompile(&db, img, Function::new(&db, addr))
    }));
    let d = caught.unwrap_or_else(|e| panic!("lua_gettop: panic {e:?}"));
    eprintln!(
        "lua_gettop@lua-x64-Od: done={} bytes={} leftover_high={} named_2pp={}",
        d.done,
        d.value.text.len(),
        LEFTOVER_HIGH.len(),
        NAMED_2PP.len()
    );
}

/// Замер доли lua: compiled / oracle3-same / uncompiled. Не fail на uncompiled.
/// `-- --ignored --nocapture`; release быстрее. leftover High 11 и named 2″ 4 skip.
/// 64 МиБ стека — как `structure_gate` (lua overflow на 1 МиБ).
#[test]
#[ignore = "замер lua, не ворота: cargo test -p vect-db --release --test oracle3_gate lua_compile -- --ignored --nocapture"]
fn lua_compile_and_oracle3_rates_are_journaled() {
    if skip_without_cl() {
        return;
    }
    std::thread::Builder::new()
        .name("lua-oracle3".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(lua_compile_and_oracle3_rates_inner)
        .expect("spawn lua-oracle3")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn lua_compile_and_oracle3_rates_inner() {
    let x86 = find_msvc(32).is_some();
    if !x86 {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, lua только x64"));
    }
    let mut all = LuaRates::default();
    for bin in LUA_BINS {
        if bin.contains("-x86-") && !x86 {
            continue;
        }
        let started = std::time::Instant::now();
        let r = lua_bin_rates(bin);
        let per = (r.lines > 0).then(|| r.gotos as f64 * 1000.0 / r.lines as f64);
        eprintln!(
            "lua {bin}: fn={} leftover={} compiled={} uncompiled={} 3same={} 3skip={} 3div={} goto/1000={} ({:.1} s)",
            r.functions,
            r.leftover,
            r.compiled,
            r.uncompiled,
            r.oracle3_same,
            r.oracle3_skip,
            r.oracle3_diverge,
            per.map(|p| format!("{p:.2}")).unwrap_or_else(|| "n/a".into()),
            started.elapsed().as_secs_f64()
        );
        for s in &r.uncompiled_samples {
            eprintln!("  uncompiled {s}");
        }
        all.add(r);
    }
    let per = (all.lines > 0).then(|| all.gotos as f64 * 1000.0 / all.lines as f64);
    eprintln!(
        "lua oracle3: functions={} leftover_skip={} compiled={} uncompiled={} oracle3_same={} oracle3_skip={} oracle3_diverge={} goto={} lines={} goto/1000={}",
        all.functions,
        all.leftover,
        all.compiled,
        all.uncompiled,
        all.oracle3_same,
        all.oracle3_skip,
        all.oracle3_diverge,
        all.gotos,
        all.lines,
        per.map(|p| format!("{p:.2}")).unwrap_or_else(|| "n/a".into())
    );
    assert!(all.functions > 0, "нет функций lua в PDB корпуса");
    assert_eq!(all.leftover, {
        let mut n = 0usize;
        for bin in LUA_BINS {
            if bin.contains("-x86-") && !x86 {
                continue;
            }
            n += LEFTOVER_HIGH.iter().filter(|(b, _)| b == bin).count();
            n += NAMED_2PP.iter().filter(|(b, _)| b == bin).count();
        }
        n
    });
}
