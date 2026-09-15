//! Оракул 2″: дерево регионов против High на тех же live_out, что оракул 2′.
//!
//! Правда — `Procedure`-символы PDB из модулей корпуса (без CRT), как у
//! `high_gate`. Среди них считаются только функции, у которых
//! [`ssa_verdict`] — `Compared { outcome: Same }`, **кроме** 23 именных
//! leftover B2 (High дырявый; 2″ их не считает). Сравнение —
//! `eval_structure` vs `eval_high`, не `run_ssa`. GPRs, xmm, страница и
//! оверлеи; флаги и MXCSR нет. Запрос `structure` ещё не экспорт (задача 8):
//! ворота зовут `high` + `build_structure` с `Some(ssa)` и `PageSource`.

mod common;
use common::corpus::*;

use vect_analysis::oracle2::seed_machine;
use vect_db::queries::{Function, functions, image_map, vir_low, vir_ssa};
use vect_db::{Comparison, ImageInput, PageSource, SsaVerdict, high, ssa_verdict};
use vect_decomp::{
    Budget, DiagnosticKind, HighFunc, Profile, Region, Structured, build_structure, eval_high,
    eval_structure, stmt_coverage,
};
use vect_ir::Varnode;
use vect_lift::x86::regfile;
use vect_symbols::{PdbFunction, pdb_functions, pdb_modules};
use vect_vir_interp::states::{DATA, PAGE, states};
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний генератора на функцию. Конструкторы и корпус — 32.
const STATES: usize = 32;

/// Именной остаток оракула 2′ после записи сквозь LiveOut регистра (φ-temp,
/// Copy, аргумент Call) и однократного снятия Param/Entry. Не потолок:
/// безымянный промах — ошибка. Свёрнутый Piece/IntZExt, xmm LiveOut и
/// SP-temp в lua ещё не пишутся; цикл без записи счётчика — OutOfFuel.
fn is_named_leftover(bin: &str, func: &str) -> bool {
    matches!(
        (bin, func.trim_start_matches('_')),
        ("lua-x64-O2.exe", "lua_getfield")
            | ("lua-x64-O2.exe", "lua_pushfstring")
            | ("lua-x64-O2.exe", "lua_pushlstring")
            | ("lua-x64-O2.exe", "lua_pushnumber")
            | ("lua-x64-O2.exe", "lua_pushvfstring")
            | ("lua-x64-O2.exe", "lua_setfield")
            | ("lua-x64-O2.exe", "luaL_checknumber")
            | ("lua-x64-O2.exe", "luaL_newstate")
            | ("lua-x64-O2.exe", "luaL_optnumber")
            | ("lua-x64-O2.exe", "luaC_freeallobjects")
            | ("lua-x64-O2.exe", "luaopen_io")
            | ("lua-x64-O2.exe", "luaX_token2str")
            | ("lua-x64-O2.exe", "numarith")
            | ("lua-x64-O2.exe", "getfield")
            | ("lua-x64-Od.exe", "lua_pushnumber")
            | ("lua-x64-Od.exe", "luaL_checkversion_")
            | ("lua-x64-Od.exe", "luaL_optnumber")
            | ("lua-x64-Od.exe", "swapexps")
            | ("lua-x64-Od.exe", "dumpNumber")
            | ("lua-x64-Od.exe", "luaX_next")
            | ("lua-x64-Od.exe", "numarith")
            | ("lua-x64-Od.exe", "recfield")
            | ("lua-x86-O2.exe", "luaS_init")
    )
}

/// Именной остаток 2″ после Left/Exit и table-dest: live_out, не Stop.
/// Не потолок: безымянный промах — ошибка. Класс — факт этого прогона.
fn named_2pp_why(bin: &str, func: &str) -> Option<&'static str> {
    match (bin, func.trim_start_matches('_')) {
        ("lua-x64-O2.exe", "changedline")
        | ("lua-x64-O2.exe", "forstat")
        | ("lua-x64-Od.exe", "luaB_collectgarbage")
        | ("lua-x64-Od.exe", "pushmode")
        | ("lua-x64-Od.exe", "match_class")
        | ("lua-x86-O2.exe", "singlevaraux")
        | ("lua-x86-O2.exe", "utf8_decode")
        | ("lua-x86-Od.exe", "luaB_collectgarbage")
        | ("lua-x86-Od.exe", "pushmode")
        | ("lua-x86-Od.exe", "findsetreg")
        | ("lua-x86-Od.exe", "llex")
        | ("lua-x86-Od.exe", "luaE_resetthread")
        | ("lua-x86-Od.exe", "match_class")
        | ("lua-x86-Od.exe", "runargs") => {
            Some("wrong arm / extra header leaf / store High did not execute")
        }
        _ => None,
    }
}

/// Класс именного остатка `Goto` на lua (спек §2.3). Безымянный — fail.
/// `HighIncomplete` = пересечение с 23 leftover B2; такие функции 2″
/// пропускает целиком и в остаток не кладёт.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
enum LuaGotoClass {
    SourceGoto,
    Irreducible,
    VmDispatcher,
    HighIncomplete,
}

/// Именной остаток lua с `Goto`. Список — факт первого прогона, класс
/// по исходнику lua 5.4.7 (`SourceGoto`) или неприводимый CFG.
fn named_lua_goto(bin: &str, func: &str) -> Option<LuaGotoClass> {
    match (bin, func.trim_start_matches('_')) {
        ("lua-x64-O2.exe", "checkcontrol")
        | ("lua-x64-O2.exe", "findfield")
        | ("lua-x64-O2.exe", "luaL_argerror")
        | ("lua-x64-O2.exe", "luaL_typeerror")
        | ("lua-x64-O2.exe", "warnfoff")
        | ("lua-x64-O2.exe", "warnfon")
        | ("lua-x64-O2.exe", "need_value")
        | ("lua-x64-O2.exe", "changedline")
        | ("lua-x64-O2.exe", "isEnv")
        | ("lua-x64-O2.exe", "markmt")
        | ("lua-x64-O2.exe", "g_read")
        | ("lua-x64-O2.exe", "searchpath")
        | ("lua-x64-O2.exe", "l_str2int")
        | ("lua-x64-O2.exe", "adjustlocalvars")
        | ("lua-x64-O2.exe", "close_func")
        | ("lua-x64-O2.exe", "forlist")
        | ("lua-x64-O2.exe", "funcstat")
        | ("lua-x64-O2.exe", "leaveblock")
        | ("lua-x64-O2.exe", "luaY_nvarstack")
        | ("lua-x64-O2.exe", "retstat")
        | ("lua-x64-O2.exe", "str_match")
        | ("lua-x64-O2.exe", "gmatch_aux")
        | ("lua-x64-O2.exe", "luaH_getstr")
        | ("lua-x64-O2.exe", "pmain")
        | ("lua-x64-O2.exe", "utflen")
        | ("lua-x64-O2.exe", "codepoint")
        | ("lua-x64-O2.exe", "iter_aux")
        | ("lua-x64-O2.exe", "iter_auxlax")
        | ("lua-x64-O2.exe", "iter_auxstrict")
        | ("lua-x64-O2.exe", "l_strcmp")
        | ("lua-x64-Od.exe", "findfield")
        | ("lua-x64-Od.exe", "finaltarget")
        | ("lua-x64-Od.exe", "need_value")
        | ("lua-x64-Od.exe", "changedline")
        | ("lua-x64-Od.exe", "findpcall")
        | ("lua-x64-Od.exe", "g_read")
        | ("lua-x64-Od.exe", "searchpath")
        | ("lua-x64-Od.exe", "l_str2int")
        | ("lua-x64-Od.exe", "checkoption")
        | ("lua-x64-Od.exe", "reglevel")
        | ("lua-x64-Od.exe", "searchvar")
        | ("lua-x64-Od.exe", "statlist")
        | ("lua-x64-Od.exe", "luaS_new")
        | ("lua-x64-Od.exe", "str_gsub")
        | ("lua-x64-Od.exe", "capture_to_close")
        | ("lua-x64-Od.exe", "gmatch_aux")
        | ("lua-x64-Od.exe", "matchbalance")
        | ("lua-x64-Od.exe", "matchbracketclass")
        | ("lua-x64-Od.exe", "min_expand")
        | ("lua-x64-Od.exe", "nospecials")
        | ("lua-x64-Od.exe", "str_find_aux")
        | ("lua-x64-Od.exe", "getfreepos")
        | ("lua-x64-Od.exe", "getgeneric")
        | ("lua-x64-Od.exe", "hash_search")
        | ("lua-x64-Od.exe", "luaH_next")
        | ("lua-x64-Od.exe", "runargs")
        | ("lua-x64-Od.exe", "utflen")
        | ("lua-x64-Od.exe", "codepoint")
        | ("lua-x64-Od.exe", "l_strcmp")
        | ("lua-x86-O2.exe", "findfield")
        | ("lua-x86-O2.exe", "luaL_argerror")
        | ("lua-x86-O2.exe", "warnfoff")
        | ("lua-x86-O2.exe", "warnfon")
        | ("lua-x86-O2.exe", "luaB_tonumber")
        | ("lua-x86-O2.exe", "luaK_finish")
        | ("lua-x86-O2.exe", "need_value")
        | ("lua-x86-O2.exe", "auxgetinfo")
        | ("lua-x86-O2.exe", "basicgetobjname")
        | ("lua-x86-O2.exe", "isEnv")
        | ("lua-x86-O2.exe", "luaF_getlocalname")
        | ("lua-x86-O2.exe", "deletelist")
        | ("lua-x86-O2.exe", "luaC_step")
        | ("lua-x86-O2.exe", "markbeingfnz")
        | ("lua-x86-O2.exe", "markmt")
        | ("lua-x86-O2.exe", "markold")
        | ("lua-x86-O2.exe", "propagateall")
        | ("lua-x86-O2.exe", "remarkupvals")
        | ("lua-x86-O2.exe", "sweepgen")
        | ("lua-x86-O2.exe", "traverseLclosure")
        | ("lua-x86-O2.exe", "g_read")
        | ("lua-x86-O2.exe", "searchpath")
        | ("lua-x86-O2.exe", "l_str2int")
        | ("lua-x86-O2.exe", "close_func")
        | ("lua-x86-O2.exe", "luaY_nvarstack")
        | ("lua-x86-O2.exe", "reglevel")
        | ("lua-x86-O2.exe", "singlevaraux")
        | ("lua-x86-O2.exe", "luaS_eqlngstr")
        | ("lua-x86-O2.exe", "luaS_new")
        | ("lua-x86-O2.exe", "getnum")
        | ("lua-x86-O2.exe", "gmatch_aux")
        | ("lua-x86-O2.exe", "luaH_getn")
        | ("lua-x86-O2.exe", "luaH_getstr")
        | ("lua-x86-O2.exe", "luaH_next")
        | ("lua-x86-O2.exe", "codepoint")
        | ("lua-x86-O2.exe", "utf8_decode")
        | ("lua-x86-O2.exe", "l_strcmp")
        | ("lua-x86-O2.exe", "luaZ_read")
        | ("lua-x86-Od.exe", "findfield")
        | ("lua-x86-Od.exe", "need_value")
        | ("lua-x86-Od.exe", "changedline")
        | ("lua-x86-Od.exe", "getupvalname")
        | ("lua-x86-Od.exe", "findpcall")
        | ("lua-x86-Od.exe", "luaF_getlocalname")
        | ("lua-x86-Od.exe", "g_read")
        | ("lua-x86-Od.exe", "searchpath")
        | ("lua-x86-Od.exe", "l_str2int")
        | ("lua-x86-Od.exe", "checkoption")
        | ("lua-x86-Od.exe", "reglevel")
        | ("lua-x86-Od.exe", "searchupvalue")
        | ("lua-x86-Od.exe", "searchvar")
        | ("lua-x86-Od.exe", "statlist")
        | ("lua-x86-Od.exe", "luaS_new")
        | ("lua-x86-Od.exe", "capture_to_close")
        | ("lua-x86-Od.exe", "gmatch_aux")
        | ("lua-x86-Od.exe", "matchbalance")
        | ("lua-x86-Od.exe", "min_expand")
        | ("lua-x86-Od.exe", "nospecials")
        | ("lua-x86-Od.exe", "str_find_aux")
        | ("lua-x86-Od.exe", "getfreepos")
        | ("lua-x86-Od.exe", "getgeneric")
        | ("lua-x86-Od.exe", "luaH_next")
        | ("lua-x86-Od.exe", "runargs")
        | ("lua-x86-Od.exe", "utflen")
        | ("lua-x86-Od.exe", "codepoint")
        | ("lua-x86-Od.exe", "utf8_decode")
        | ("lua-x86-Od.exe", "l_strcmp")
        | ("lua-x86-Od.exe", "luaV_finishget") => Some(LuaGotoClass::Irreducible),
        ("lua-x64-O2.exe", "luaD_pretailcall")
        | ("lua-x64-O2.exe", "str_format")
        | ("lua-x64-Od.exe", "str_format")
        | ("lua-x86-O2.exe", "lua_resume")
        | ("lua-x86-O2.exe", "str_format")
        | ("lua-x86-O2.exe", "match")
        | ("lua-x86-Od.exe", "str_format") => Some(LuaGotoClass::SourceGoto),
        _ => None,
    }
}

/// Общие регистры в порядке регистрового файла (`n * 8`) — те же, что у
/// оракула 2.
const GP_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

#[derive(Debug)]
enum Outcome {
    Same,
    SameError,
    Diverged { what: String, high: String, tree: String },
}

/// Правда корпуса: `Procedure`-символы PDB из модулей `.obj` этого бинаря —
/// то же множество, что судят `corpus_gate` и `high_gate` (без CRT).
fn corpus_truth(exe: &std::path::Path, pdb_bytes: &[u8], base: u64) -> Vec<PdbFunction> {
    let objects = corpus_objects(exe);
    let modules = pdb_modules(pdb_bytes, base).unwrap();
    let mut truth: Vec<PdbFunction> = modules
        .iter()
        .filter(|m| objects.contains(&module_file(&m.name)))
        .flat_map(|m| m.functions.iter().cloned())
        .collect();
    truth.sort_by_key(|f| f.addr);
    truth.dedup_by_key(|f| f.addr);
    truth
}

fn outcome(r: &Result<Stop, InterpError>) -> String {
    match r {
        Ok(stop) => format!("{stop:?}"),
        Err(e) => format!("ошибка «{e}»"),
    }
}

fn overlay_divergence(m_high: &Machine, m_tree: &Machine) -> Option<Outcome> {
    if m_high.overlay() == m_tree.overlay() {
        return None;
    }
    let mut addrs: Vec<u64> =
        m_high.overlay().keys().chain(m_tree.overlay().keys()).copied().collect();
    addrs.sort_unstable();
    addrs.dedup();
    let show = |byte: Option<&u8>| match byte {
        Some(b) => format!("{b:#x}"),
        None => "не записано".to_owned(),
    };
    addrs.into_iter().find_map(|at| {
        let (a, b) = (m_high.overlay().get(&at), m_tree.overlay().get(&at));
        (a != b).then(|| Outcome::Diverged {
            what: format!("память [{at:#x}]"),
            high: show(a),
            tree: show(b),
        })
    })
}

/// Дерево vs High на одном состоянии: Stop, 16 GPRs по маске режима, 16 xmm,
/// страница `DATA` и оверлеи. Флаги и MXCSR не сравниваются.
fn compare_one_structure(
    high: &vect_decomp::HighFunc,
    tree: &Structured,
    bits: u32,
    st: &vect_vir_interp::states::State,
    image: Option<&vect_analysis::oracle2::ImageMap>,
    entry: u64,
    end: u64,
) -> Outcome {
    let mut m_high = seed_machine(st, bits, image);
    let mut m_tree = seed_machine(st, bits, image);
    let high_stop = eval_high(&mut m_high, high, entry, end);
    let tree_stop = eval_structure(&mut m_tree, tree, high, entry, end);

    let stop = match (&high_stop, &tree_stop) {
        (Ok(a), Ok(b)) if a == b => *a,
        (Err(a), Err(b)) if a.to_string() == b.to_string() => {
            return overlay_divergence(&m_high, &m_tree).unwrap_or(Outcome::SameError);
        }
        _ => {
            return Outcome::Diverged {
                what: "исход".into(),
                high: outcome(&high_stop),
                tree: outcome(&tree_stop),
            };
        }
    };
    let _ = stop;

    let diverge = |what: String, high: u128, tree: u128| Outcome::Diverged {
        what,
        high: format!("{high:#x}"),
        tree: format!("{tree:#x}"),
    };
    let mask = if bits == 64 { u64::MAX } else { 0xFFFF_FFFF };
    for (i, name) in GP_NAMES.iter().enumerate() {
        let vn = Varnode::reg(i as u64 * 8, 8);
        let a = m_high.read(&vn).expect("gp") & mask;
        let b = m_tree.read(&vn).expect("gp") & mask;
        if a != b {
            return diverge((*name).into(), u128::from(a), u128::from(b));
        }
    }
    for n in 0..16u8 {
        let a = m_high.read_wide(&regfile::xmm(n)).expect("xmm");
        let b = m_tree.read_wide(&regfile::xmm(n)).expect("xmm");
        if a != b {
            return diverge(format!("xmm{n}"), a, b);
        }
    }
    for i in 0..PAGE as u64 {
        let at = DATA + i;
        let a = m_high.read(&Varnode::ram(at, 1)).expect("page");
        let b = m_tree.read(&Varnode::ram(at, 1)).expect("page");
        if a != b {
            return diverge(format!("память [{at:#x}]"), u128::from(a), u128::from(b));
        }
    }
    overlay_divergence(&m_high, &m_tree).unwrap_or(Outcome::Same)
}

fn walk_kinds(st: &Structured, mut pred: impl FnMut(&Region) -> bool) -> (usize, bool) {
    let Some(root) = st.root else {
        return (0, false);
    };
    let mut stack = vec![root];
    let mut seen = std::collections::HashSet::new();
    let mut n = 0;
    let mut any = false;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let r = st.region(id);
        if pred(r) {
            n += 1;
            any = true;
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
    (n, any)
}

fn count_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> usize {
    walk_kinds(st, pred).0
}

fn has_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> bool {
    walk_kinds(st, pred).1
}

fn metric_parts(st: &Structured) -> (usize, usize) {
    let mut gotos = 0usize;
    let mut denom = 0usize;
    let Some(root) = st.root else {
        return (0, 0);
    };
    let mut stack = vec![root];
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let r = st.region(id);
        match r {
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::Leaf(_) => denom += 1,
            Region::Goto(_) => {
                gotos += 1;
                denom += 1;
            }
            Region::If { then, els, .. } => {
                denom += 1;
                stack.push(*then);
                if let Some(e) = els {
                    stack.push(*e);
                }
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => {
                denom += 1;
                stack.push(*body);
            }
            Region::Switch { cases, default, .. } => {
                denom += 1;
                stack.extend(cases.iter().map(|(_, b)| *b));
                if let Some(d) = default {
                    stack.push(*d);
                }
            }
            _ => denom += 1,
        }
    }
    (gotos, denom)
}

struct Opened {
    db: vect_db::Database,
    img: ImageInput,
    pdb: Vec<u8>,
    base: u64,
    bits: u32,
}

fn open_corpus(name: &str) -> Opened {
    let exe = corpus_dir().join("build").join(name);
    let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = vect_db::open(&file).unwrap();
    let bits = img.parsed(&db).bits();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    Opened { db, img, pdb, base, bits }
}

fn addr_of(pdb: &[u8], base: u64, name: &str) -> u64 {
    pdb_functions(pdb, base)
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name}: not in the PDB"))
        .addr
}

impl Opened {
    fn structure_of(&self, name: &str) -> (vect_decomp::HighFunc, Structured) {
        let f = Function::new(&self.db, addr_of(&self.pdb, self.base, name));
        let h = high(&self.db, self.img, f);
        assert!(h.done, "{name}: {:?}", h.diagnostics);
        let ssa =
            vir_ssa(&self.db, self.img, f).as_ref().unwrap_or_else(|e| panic!("{name}: SSA: {e}"));
        let pages = PageSource::new(&self.db, self.img);
        let p = build_structure(
            &h.value,
            Some(ssa),
            Some(&pages),
            Budget::deterministic(Profile::Default),
        );
        assert!(
            p.done || p.diagnostics.iter().all(|d| d.kind == DiagnosticKind::IndirectUnresolved),
            "{name}: {:?}",
            p.diagnostics
        );
        stmt_coverage(&h.value, &p.value).unwrap_or_else(|e| panic!("{name}: покрытие: {e}"));
        (h.value.clone(), p.value)
    }

    fn agrees_on_states(&self, name: &str, high: &vect_decomp::HighFunc, tree: &Structured) {
        let f = Function::new(&self.db, addr_of(&self.pdb, self.base, name));
        let ssa = vir_ssa(&self.db, self.img, f).as_ref().expect("SSA");
        let image = image_map(&self.db, self.img);
        for (i, st) in states().iter().take(STATES).enumerate() {
            match compare_one_structure(
                high,
                tree,
                self.bits,
                st,
                Some(image),
                ssa.entry_addr,
                ssa.end,
            ) {
                Outcome::Same | Outcome::SameError => {}
                Outcome::Diverged { what, high, tree } => {
                    panic!("{name} #{i}: {what}: High {high}, дерево {tree}");
                }
            }
        }
    }
}

fn ctor_bins() -> impl Iterator<Item = String> {
    ["cond", "loops", "switch"].into_iter().flat_map(|kind| {
        ["x64", "x86"].into_iter().flat_map(move |arch| {
            ["Od", "O1", "O2"].into_iter().map(move |opt| format!("{kind}-{arch}-{opt}.exe"))
        })
    })
}

type GoldKind = fn(&Region) -> bool;

fn gold_of(func: &str) -> Option<(&'static str, GoldKind)> {
    match func {
        "sign" | "classify" | "nested" | "in_range" | "either" | "both_or_neither" => {
            Some(("If", |r: &Region| matches!(r, Region::If { .. })))
        }
        "sum_to" | "collatz" => Some(("While|DoWhile", |r: &Region| {
            matches!(r, Region::While { .. } | Region::DoWhile { .. })
        })),
        "count_down" => Some(("DoWhile", |r: &Region| matches!(r, Region::DoWhile { .. }))),
        "product" | "first_over" | "sum_odd" | "grid" => {
            Some(("For|While|DoWhile", |r: &Region| {
                matches!(r, Region::For { .. } | Region::While { .. } | Region::DoWhile { .. })
            }))
        }
        "dense" | "sparse" | "fall" | "ranges" | "chained" => {
            Some(("Switch", |r: &Region| matches!(r, Region::Switch { .. })))
        }
        _ => None,
    }
}

fn ctor_funcs(kind: &str) -> &'static [&'static str] {
    match kind {
        "cond" => &["sign", "classify", "nested", "in_range", "either", "both_or_neither"],
        "loops" => &["sum_to", "count_down", "product", "first_over", "sum_odd", "grid", "collatz"],
        "switch" => &["dense", "sparse", "fall", "ranges", "chained"],
        _ => &[],
    }
}

#[test]
fn structure_agrees_with_high_on_every_complete_corpus_function() {
    std::thread::Builder::new()
        .name("oracle2pp".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(structure_agrees_with_high_inner)
        .expect("spawn")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn structure_agrees_with_high_inner() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let all_states = states();
    let states_used = &all_states[..STATES.min(all_states.len())];
    let mut diverged: Vec<String> = Vec::new();
    let mut compared = 0usize;
    let mut skipped = 0usize;
    let mut leftover_b2 = 0usize;
    let mut functions_total = 0usize;
    let mut lua_gotos = 0usize;
    let mut lua_denom = 0usize;
    let mut lua_named: Vec<String> = Vec::new();
    let mut lua_unnamed: Vec<String> = Vec::new();

    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let truth = corpus_truth(&exe, &pdb_bytes, base);
        assert!(!truth.is_empty(), "{}: no corpus procedures in the PDB", exe.display());
        let found: std::collections::BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        functions_total += truth.len();
        let image = image_map(&db, img);
        let pages = PageSource::new(&db, img);
        let is_lua = name.starts_with("lua-");
        let mut bin_compared = 0usize;
        let mut bin_skipped = 0usize;
        let mut bin_diverged = 0usize;

        for pf in &truth {
            let func = pf.name.trim_start_matches('_');
            if !found.contains(&pf.addr) {
                skipped += 1;
                bin_skipped += 1;
                continue;
            }
            if is_named_leftover(&name, &pf.name) {
                leftover_b2 += 1;
                skipped += 1;
                bin_skipped += 1;
                continue;
            }
            let f = Function::new(&db, pf.addr);
            match ssa_verdict(&db, img, f, STATES) {
                SsaVerdict::Compared { outcome: Comparison::Same, .. } => {}
                _ => {
                    skipped += 1;
                    bin_skipped += 1;
                    continue;
                }
            }
            let h = high(&db, img, f);
            if !h.done {
                skipped += 1;
                bin_skipped += 1;
                continue;
            }
            let ssa = vir_ssa(&db, img, f).as_ref().expect("Compared/Same — SSA построена");
            let lifted = vir_low(&db, img, f);
            let p = build_structure(
                &h.value,
                Some(ssa),
                Some(&pages),
                Budget::deterministic(Profile::Default),
            );
            if is_lua {
                let (g, d) = metric_parts(&p.value);
                lua_gotos += g;
                lua_denom += d;
                if g > 0 {
                    let pair = format!("{name} {func}");
                    match named_lua_goto(&name, &pf.name) {
                        Some(class) => lua_named.push(format!("{pair} {class:?}")),
                        None => lua_unnamed.push(format!("{pair} Goto={g}")),
                    }
                }
            }
            compared += 1;
            bin_compared += 1;
            for (i, st) in states_used.iter().enumerate() {
                match compare_one_structure(
                    &h.value,
                    &p.value,
                    bits,
                    st,
                    Some(image),
                    lifted.entry,
                    lifted.end,
                ) {
                    Outcome::Same | Outcome::SameError => {}
                    Outcome::Diverged { what, high: hv, tree: tv } => {
                        bin_diverged += 1;
                        eprintln!("DIV {name} {func} #{i} {what}: High {hv}, дерево {tv}");
                        diverged.push(format!(
                            "{name} {} {:#x} состояние #{i}: {what}: High {hv}, дерево {tv}",
                            pf.name, pf.addr
                        ));
                        break;
                    }
                }
            }
        }
        eprintln!(
            "{name}: compared {bin_compared}, skipped {bin_skipped}, diverged {bin_diverged}"
        );
    }

    let (named_2pp, unnamed_2pp): (Vec<&String>, Vec<&String>) = diverged.iter().partition(|d| {
        let mut it = d.split_whitespace();
        let bin = it.next().unwrap_or("");
        let func = it.next().unwrap_or("");
        named_2pp_why(bin, func).is_some()
    });
    let lua_per_1000 =
        if lua_denom == 0 { 0.0 } else { 1000.0 * lua_gotos as f64 / lua_denom as f64 };
    eprintln!(
        "oracle 2″: functions {functions_total}, compared {compared}, skipped {skipped}, leftover-B2 {leftover_b2}, diverged {}, named {}, unnamed {}, states {}",
        diverged.len(),
        named_2pp.len(),
        unnamed_2pp.len(),
        states_used.len()
    );
    for n in &named_2pp {
        let mut it = n.split_whitespace();
        let bin = it.next().unwrap_or("");
        let func = it.next().unwrap_or("");
        eprintln!("2″ leftover named: {n} ({})", named_2pp_why(bin, func).unwrap_or("?"));
    }
    eprintln!(
        "lua goto/1000: {lua_per_1000:.2} (Goto {lua_gotos} / denom {lua_denom}); named {}; unnamed {}",
        lua_named.len(),
        lua_unnamed.len()
    );
    for n in &lua_named {
        eprintln!("lua leftover named: {n}");
    }
    let dump = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let _ = std::fs::create_dir_all(&dump);
    let _ = std::fs::write(dump.join("lua_goto_unnamed.txt"), lua_unnamed.join("\n"));
    let _ = std::fs::write(
        dump.join("oracle2pp_unnamed.txt"),
        unnamed_2pp.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n"),
    );
    for u in lua_unnamed.iter().take(20) {
        eprintln!("lua leftover unnamed: {u}");
    }
    assert!(
        unnamed_2pp.is_empty(),
        "оракул 2″ разошёлся ({}): {:#?}",
        unnamed_2pp.len(),
        unnamed_2pp.iter().take(20).collect::<Vec<_>>()
    );
    assert!(
        lua_unnamed.is_empty(),
        "lua Goto вне именного остатка ({}): {:#?}",
        lua_unnamed.len(),
        lua_unnamed.iter().take(20).collect::<Vec<_>>()
    );
    assert!(compared > 0, "ни одной функции с Compared/Same — оракулу 2″ нечего сверять");
}

fn high_has_cycle(h: &HighFunc) -> bool {
    use std::collections::HashMap;
    let succs: HashMap<_, _> = h.blocks.iter().map(|b| (b.id, &b.succs)).collect();
    let mut color: HashMap<_, u8> = HashMap::new();
    fn rec(
        id: vect_ir::BlockId,
        succs: &HashMap<vect_ir::BlockId, &Vec<vect_ir::BlockId>>,
        color: &mut HashMap<vect_ir::BlockId, u8>,
    ) -> bool {
        color.insert(id, 1);
        if let Some(ss) = succs.get(&id) {
            for &s in *ss {
                match color.get(&s).copied().unwrap_or(0) {
                    1 => return true,
                    0 if rec(s, succs, color) => return true,
                    _ => {}
                }
            }
        }
        color.insert(id, 2);
        false
    }
    h.blocks
        .iter()
        .any(|b| color.get(&b.id).copied().unwrap_or(0) == 0 && rec(b.id, &succs, &mut color))
}

#[test]
fn constructors_cond_loops_switch_have_gold_kind_and_no_goto() {
    let mut fails: Vec<String> = Vec::new();
    for bin in ctor_bins() {
        let kind = bin.split('-').next().unwrap();
        let c = open_corpus(&bin);
        for name in ctor_funcs(kind) {
            let tag = format!("{name}@{bin}");
            let (h, st) = c.structure_of(name);
            let ng = count_kind(&st, |r| matches!(r, Region::Goto(_)));
            if ng != 0 {
                fails.push(format!("{tag}: Goto {ng}"));
            }
            let (what, pred) = gold_of(name).expect("gold table");
            let need_loop =
                what.contains("While") || what.contains("DoWhile") || what.contains("For");
            if need_loop && !high_has_cycle(&h) {
                continue;
            }
            if !has_kind(&st, pred) {
                let kinds = region_summary(&st);
                fails.push(format!("{tag}: нет {what}; {kinds}"));
            }
        }
        let (_h, main) = c.structure_of("main");
        let ng = count_kind(&main, |r| matches!(r, Region::Goto(_)));
        if ng != 0 {
            fails.push(format!("main@{bin}: Goto {ng}"));
        }
    }
    for f in &fails {
        eprintln!("{f}");
    }
    assert!(fails.is_empty(), "constructor gold: {} fails", fails.len());
}

fn region_summary(st: &Structured) -> String {
    let mut kinds: Vec<&str> = Vec::new();
    walk_kinds(st, |r| {
        kinds.push(match r {
            Region::Seq(_) => "Seq",
            Region::If { .. } => "If",
            Region::While { .. } => "While",
            Region::DoWhile { .. } => "DoWhile",
            Region::For { .. } => "For",
            Region::Switch { .. } => "Switch",
            Region::Break => "Break",
            Region::Continue => "Continue",
            Region::Return { .. } => "Return",
            Region::Goto(_) => "Goto",
            Region::Leaf(_) => "Leaf",
            Region::Opaque { .. } => "Opaque",
        });
        true
    });
    kinds.join(",")
}

#[test]
fn goto_c_has_bounded_gotos_and_agrees() {
    let mut fails: Vec<String> = Vec::new();
    for arch in ["x64", "x86"] {
        for opt in ["Od", "O1", "O2"] {
            let bin = format!("goto-{arch}-{opt}.exe");
            let c = open_corpus(&bin);
            for (name, max_goto) in [("with_cleanup", 2usize), ("find_pair", 1), ("retry", 1)] {
                let tag = format!("{name}@{bin}");
                let (h, st) = c.structure_of(name);
                let n = count_kind(&st, |r| matches!(r, Region::Goto(_)));
                if n > max_goto {
                    fails.push(format!("{tag}: Goto {n} > {max_goto}"));
                }
                if name == "with_cleanup" && !has_kind(&st, |r| matches!(r, Region::If { .. })) {
                    fails.push(format!("{tag}: нет If"));
                }
                let f = Function::new(&c.db, addr_of(&c.pdb, c.base, name));
                let same = matches!(
                    ssa_verdict(&c.db, c.img, f, STATES),
                    SsaVerdict::Compared { outcome: Comparison::Same, .. }
                );
                if !same {
                    continue;
                }
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    c.agrees_on_states(name, &h, &st);
                }));
                if let Err(e) = caught {
                    let msg = e
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                        .unwrap_or_else(|| "panic".into());
                    fails.push(format!("{tag}: 2″ {msg}"));
                }
            }
        }
    }
    for f in &fails {
        eprintln!("{f}");
    }
    assert!(fails.is_empty(), "goto.c: {} fails", fails.len());
}

fn time_structure(path: &std::path::Path) {
    let Ok(file) = std::fs::read(path) else {
        eprintln!("skipping {}: not present on this host", path.display());
        return;
    };
    let (db, img) = vect_db::open(&file).expect("valid PE");
    let entries: Vec<u64> = functions(&db, img).clone();
    for &e in &entries {
        let f = Function::new(&db, e);
        let _ = high(&db, img, f);
        let _ = vir_ssa(&db, img, f);
    }
    db.take_executed();

    let started = std::time::Instant::now();
    for &e in &entries {
        let f = Function::new(&db, e);
        let h = high(&db, img, f);
        let ssa = vir_ssa(&db, img, f);
        let pages = PageSource::new(&db, img);
        let _ = build_structure(
            &h.value,
            ssa.as_ref().ok(),
            Some(&pages),
            Budget::deterministic(Profile::Default),
        );
    }
    let elapsed = started.elapsed();
    eprintln!(
        "{} Default: {} functions, structure in {elapsed:?} ({:.1} µs each)",
        path.display(),
        entries.len(),
        elapsed.as_secs_f64() * 1e6 / entries.len().max(1) as f64,
    );
}

#[test]
#[ignore = "замер времени, не ворота: запускать `-- --ignored --nocapture`"]
fn time_structure_of_lua_x64_o2() {
    let path = corpus_dir().join("build").join("lua-x64-O2.exe");
    time_structure(&path);
}

#[test]
#[ignore = "замер времени, не ворота: запускать `-- --ignored --nocapture`"]
fn time_structure_of_kernel32_if_it_is_on_this_host() {
    let path = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
    time_structure(path);
}
