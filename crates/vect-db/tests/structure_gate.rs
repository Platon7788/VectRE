//! Оракул 2″: дерево регионов против High на тех же live_out, что оракул 2′.
//!
//! Правда — `Procedure`-символы PDB из модулей корпуса (без CRT), как у
//! `high_gate`. Среди них считаются только функции, у которых
//! [`ssa_verdict`] — `Compared { outcome: Same }`, **кроме** 23 именных
//! leftover B2 (High дырявый; 2″ их не считает). Сравнение —
//! `eval_structure` vs `eval_high`, не `run_ssa`. GPRs, xmm, страница и
//! оверлеи; флаги и MXCSR нет. Ворота зовут запрос [`vect_db::structure`],
//! а не `build_structure` напрямую.

mod common;
use common::corpus::*;

use vect_analysis::oracle2::seed_machine;
use vect_db::queries::{Function, functions, image_map, vir_low, vir_ssa};
use vect_db::{Comparison, ImageInput, SsaVerdict, high, ssa_verdict, structure};
use vect_decomp::{
    Budget, DiagnosticKind, HighFunc, Profile, Region, RegionId, Structured, eval_high,
    eval_structure, has_irreducible_loop, stmt_coverage,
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

/// Именной остаток 2″: `(why, what)` — `what` обязан совпасть с полем
/// расхождения (`r8`/`rax`/память/исход). Смена регистра — безымянный fail.
fn named_2pp_spec(bin: &str, func: &str) -> Option<(&'static str, &'static str)> {
    // Остатка нет. changedline, forstat (x64-O2) сошлись с RV-F3: `Opaque`
    // ухода `leave` исполнял свой блок второй раз; runargs (x86-Od) сошёлся
    // ещё раньше; luaE_resetthread (x86-Od) — с RV-H H1b: `switch` из
    // цепочки сравнений склеивал чтения через запись между ними. Новая
    // запись — `(bin, func) => Some((why, поле))`.
    let _ = (bin, func);
    None
}

fn named_2pp_why(bin: &str, func: &str) -> Option<&'static str> {
    named_2pp_spec(bin, func).map(|(why, _)| why)
}

/// Точный класс `goto` от формы графа: `Irreducible` — в CFG есть цикл с
/// двумя входами (Havlak); `BuilderLimit` — граф приводим, и `goto` —
/// предел построителя или политика копий (общий хвост больше малого,
/// вход в уже построенный цикл, выход из цикла из руки `switch`).
fn cfg_class(h: &HighFunc) -> &'static str {
    if has_irreducible_loop(h) { "Irreducible" } else { "BuilderLimit" }
}

/// Храповик размера структуры на lua (RV-H H2): на каждую сравненную
/// функцию — `goto` (различные регионы `Goto` дерева, как прежний
/// `NAMED_LUA_GOTO`), операторы High в копиях хвостов
/// ([`vect_decomp::copy_stats`]) и байты напечатанного C; по бинарю — суммы.
/// Запись — [`SIZE_RECORD`]: строка на функцию, у которой есть `goto`, не
/// меньше [`COPIED_LISTED`] операторов в копиях или [`BYTES_LISTED`] байт C
/// (печать без типов), и суммы всех сравненных по бинарю.
/// Рост любого числа — провал; спад — тоже провал, пока запись не сузят
/// (`VECTRE_STRUCTURE_RECORD=1` перезаписывает её прогоном ворот; причину
/// сдвига — в сообщение коммита). Прежде храповик был только по `goto`,
/// и копирование хвостов им поощрялось: копия — не `goto`.
const SIZE_RECORD: &str = "tests/structure_size.recorded";

/// Байт C, с которых функция попадает в запись поимённо.
const BYTES_LISTED: u64 = 32 * 1024;

/// Операторов в копиях, с которых функция попадает в запись поимённо
/// (меньшие копии — эпилоги и `return` — видны в суммах бинаря).
const COPIED_LISTED: u64 = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SizeRow {
    goto: u64,
    copied: u64,
    bytes: u64,
}

impl SizeRow {
    fn listed(&self) -> bool {
        self.goto > 0 || self.copied >= COPIED_LISTED || self.bytes >= BYTES_LISTED
    }

    fn add(&mut self, o: &SizeRow) {
        self.goto += o.goto;
        self.copied += o.copied;
        self.bytes += o.bytes;
    }

    /// Расхождение с записью: `None` — совпало.
    fn diff(&self, want: &SizeRow) -> Option<String> {
        let mut out = Vec::new();
        for (name, a, b) in [
            ("goto", self.goto, want.goto),
            ("copied", self.copied, want.copied),
            ("bytes", self.bytes, want.bytes),
        ] {
            if a > b {
                out.push(format!("{name} {b} -> {a} (рост)"));
            } else if a < b {
                out.push(format!("{name} {b} -> {a} (спад: сузить запись)"));
            }
        }
        (!out.is_empty()).then(|| out.join(", "))
    }
}

/// Строки записи: `(bin, func) → числа`, суммы по бинарю — под `func = *`.
type SizeRecord = std::collections::BTreeMap<(String, String), SizeRow>;

fn size_record_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SIZE_RECORD)
}

fn read_size_record() -> SizeRecord {
    let text = std::fs::read_to_string(size_record_path()).unwrap_or_default();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let n = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            ((f[0].to_owned(), f[1].to_owned()), SizeRow { goto: n(2), copied: n(3), bytes: n(4) })
        })
        .collect()
}

fn write_size_record(
    rows: &SizeRecord,
    classes: &std::collections::BTreeMap<(String, String), &str>,
) {
    // Шапка из комментариев (история причин сдвигов) переживает
    // перезапись; нет файла — три строки формата.
    let mut out: Vec<String> = std::fs::read_to_string(size_record_path())
        .unwrap_or_default()
        .lines()
        .take_while(|l| l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if out.is_empty() {
        out = vec![
            "# structure_gate: храповик размера структуры lua (RV-H H2).".to_owned(),
            "# bin\tfunc\tgoto\tcopied\tbytes\t[класс goto]; func `*` — суммы бинаря по всем сравненным.".to_owned(),
            "# Пишет VECTRE_STRUCTURE_RECORD=1 cargo test -p vect-db --release --test structure_gate.".to_owned(),
        ];
    }
    for ((bin, func), r) in rows {
        let class = classes.get(&(bin.clone(), func.clone())).copied().unwrap_or("");
        out.push(format!("{bin}\t{func}\t{}\t{}\t{}\t{class}", r.goto, r.copied, r.bytes));
    }
    std::fs::write(size_record_path(), out.join("\n") + "\n")
        .expect("write structure_size.recorded");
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
        let p = structure(&self.db, self.img, f);
        assert!(
            p.done || p.diagnostics.iter().all(|d| d.kind == DiagnosticKind::IndirectUnresolved),
            "{name}: {:?}",
            p.diagnostics
        );
        stmt_coverage(&h.value, &p.value).unwrap_or_else(|e| panic!("{name}: покрытие: {e}"));
        (h.value.clone(), p.value.clone())
    }

    /// Ловушка: High может быть неполон; SSA может отказаться. Ответ всё равно
    /// обязан быть `Partial<Structured>` без паники.
    fn structure_partial(
        &self,
        name: &str,
    ) -> (vect_decomp::HighFunc, vect_decomp::Partial<Structured>) {
        self.structure_at(addr_of(&self.pdb, self.base, name), name)
    }

    fn structure_at(
        &self,
        addr: u64,
        tag: &str,
    ) -> (vect_decomp::HighFunc, vect_decomp::Partial<Structured>) {
        let f = Function::new(&self.db, addr);
        let h = high(&self.db, self.img, f);
        let p = structure(&self.db, self.img, f);
        if !h.value.blocks.is_empty() {
            stmt_coverage(&h.value, &p.value).unwrap_or_else(|e| panic!("{tag}: покрытие: {e}"));
        }
        (h.value.clone(), p.clone())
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

const NAMED_2PP_PAIRS: &[(&str, &str)] = &[];

#[test]
fn named_2pp_pairs_pin_dump_backed_what() {
    let mut dumps = Vec::new();
    let mut fails = Vec::new();
    for &(bin, func) in NAMED_2PP_PAIRS {
        let c = open_corpus(bin);
        let (high, tree) = c.structure_of(func);
        let f = Function::new(&c.db, addr_of(&c.pdb, c.base, func));
        let ssa = vir_ssa(&c.db, c.img, f).as_ref().expect("SSA");
        let image = image_map(&c.db, c.img);
        let mut hit = None;
        for (i, st) in states().iter().take(STATES).enumerate() {
            match compare_one_structure(
                &high,
                &tree,
                c.bits,
                st,
                Some(image),
                ssa.entry_addr,
                ssa.end,
            ) {
                Outcome::Same | Outcome::SameError => {}
                Outcome::Diverged { what, high: hv, tree: tv } => {
                    hit = Some((i, what, hv, tv));
                    break;
                }
            }
        }
        match hit {
            // Именной остаток, который сошёлся, — устаревшая запись: храповик
            // не должен молча держать место под будущую регрессию.
            None => {
                dumps.push(format!("{bin} {func}: AGREED"));
                fails.push(format!("{bin} {func}: сошёлся — убрать из именного остатка"));
            }
            Some((i, what, hv, tv)) => {
                dumps.push(format!("{bin} {func} #{i} {what}: High {hv}, дерево {tv}"));
                match named_2pp_spec(bin, func) {
                    Some((why, needle)) if !needle.is_empty() && what.contains(needle) => {
                        let _ = why;
                    }
                    Some((why, needle)) => fails
                        .push(format!("{bin} {func}: why={why:?} needle={needle:?} dump={what}")),
                    None => fails.push(format!("{bin} {func}: unnamed {what}")),
                }
            }
        }
    }
    for d in &dumps {
        eprintln!("{d}");
    }
    assert!(fails.is_empty(), "named 2″ dump-backed why: {fails:#?}\n{dumps:#?}");
}

fn ctor_bins() -> impl Iterator<Item = String> {
    ["cond", "loops", "switch"].into_iter().flat_map(|kind| {
        ["x64", "x86"].into_iter().flat_map(move |arch| {
            ["Od", "O1", "O2"].into_iter().map(move |opt| format!("{kind}-{arch}-{opt}.exe"))
        })
    })
}

type GoldKind = fn(&Region) -> bool;

fn skip_seq(st: &Structured, id: RegionId) -> &Region {
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => skip_seq(st, xs[0]),
        r => r,
    }
}

fn is_exit_arm(st: &Structured, id: RegionId) -> bool {
    match skip_seq(st, id) {
        Region::Seq(xs) => xs.iter().all(|&c| is_exit_arm(st, c)),
        Region::If { then, els, .. } => {
            is_exit_arm(st, *then) && els.is_none_or(|e| is_exit_arm(st, e))
        }
        Region::Return { .. }
        | Region::Break
        | Region::Continue
        | Region::Leaf(_)
        | Region::Goto(_) => true,
        _ => false,
    }
}

/// Вид спека §2.2: корень после обёртки `Seq` и preheader-`If` (одна рука —
/// выход, другая — цикл/`Switch`). Не любой `While` внутри `Switch`.
fn gold_root_has(st: &Structured, pred: impl Fn(&Region) -> bool) -> bool {
    let Some(root) = st.root else {
        return false;
    };
    fn rec(st: &Structured, id: RegionId, pred: &impl Fn(&Region) -> bool) -> bool {
        match skip_seq(st, id) {
            Region::Seq(xs) => {
                let xs = xs.clone();
                xs.iter().any(|&c| rec(st, c, pred))
            }
            Region::If { then, els: Some(e), .. } => {
                let then = *then;
                let e = *e;
                if pred(st.region(id)) {
                    return true;
                }
                let t_exit = is_exit_arm(st, then);
                let e_exit = is_exit_arm(st, e);
                let t_has = rec(st, then, pred);
                let e_has = rec(st, e, pred);
                matches!(
                    (t_exit, e_exit, t_has, e_has),
                    (true, false, _, true) | (false, true, true, _) | (false, false, true, true)
                )
            }
            r => pred(r),
        }
    }
    rec(st, root, &pred)
}

fn gold_of(func: &str) -> Option<(&'static str, GoldKind)> {
    match func {
        "sign" | "classify" | "nested" | "in_range" | "either" | "both_or_neither" => {
            Some(("If", |r: &Region| matches!(r, Region::If { .. })))
        }
        "sum_to" | "collatz" => Some(("While", |r: &Region| matches!(r, Region::While { .. }))),
        "count_down" => Some(("DoWhile", |r: &Region| matches!(r, Region::DoWhile { .. }))),
        "product" | "first_over" | "sum_odd" | "grid" => {
            Some(("For|While", |r: &Region| matches!(r, Region::For { .. } | Region::While { .. })))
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
    // Храповик размера ([`SizeRow`]): поимённые строки и суммы бинарей.
    let mut sizes: SizeRecord = SizeRecord::new();
    let mut classes: std::collections::BTreeMap<(String, String), &'static str> =
        std::collections::BTreeMap::new();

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
            let lifted = vir_low(&db, img, f);
            let p = structure(&db, img, f);
            if is_lua {
                let (g, d) = metric_parts(&p.value);
                lua_gotos += g;
                lua_denom += d;
                let row = SizeRow {
                    goto: g as u64,
                    copied: vect_decomp::copy_stats(&h.value, &p.value).copied(),
                    // Печать без типов PDB (`decompile` сливал TPI на каждую
                    // функцию — ворота шли втрое дольше): размер текста — то,
                    // что печатает дерево.
                    bytes: vect_decomp::emit_c(
                        &h.value,
                        &p.value,
                        &vect_db::signature(&db, img, f).value,
                        pf.addr,
                        bits,
                        None,
                    )
                    .text
                    .len() as u64,
                };
                sizes.entry((name.clone(), "*".to_owned())).or_default().add(&row);
                if row.listed() {
                    if g > 0 {
                        classes.insert((name.clone(), func.to_owned()), cfg_class(&h.value));
                    }
                    sizes.insert((name.clone(), func.to_owned()), row);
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
        match named_2pp_spec(bin, func) {
            Some((_, what)) if !what.is_empty() => d.contains(what),
            Some((_, _)) => true,
            None => false,
        }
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
    eprintln!("lua goto/1000: {lua_per_1000:.2} (Goto {lua_gotos} / denom {lua_denom})");
    for ((bin, func), r) in sizes.iter().filter(|((_, f), _)| f == "*") {
        eprintln!("lua size {bin} {func}: goto {}, copied {}, bytes {}", r.goto, r.copied, r.bytes);
    }
    let dump = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let _ = std::fs::create_dir_all(&dump);
    let _ = std::fs::write(
        dump.join("oracle2pp_unnamed.txt"),
        unnamed_2pp.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n"),
    );
    assert!(
        unnamed_2pp.is_empty(),
        "оракул 2″ разошёлся ({}): {:#?}",
        unnamed_2pp.len(),
        unnamed_2pp.iter().take(20).collect::<Vec<_>>()
    );
    if std::env::var_os("VECTRE_STRUCTURE_RECORD").is_some() {
        write_size_record(&sizes, &classes);
        eprintln!("{SIZE_RECORD}: записано {} строк", sizes.len());
    } else {
        let want = read_size_record();
        let mut off: Vec<String> = Vec::new();
        for (key, row) in &sizes {
            match want.get(key) {
                None => off.push(format!("{} {}: нет в записи ({row:?})", key.0, key.1)),
                Some(w) => {
                    if let Some(d) = row.diff(w) {
                        off.push(format!("{} {}: {d}", key.0, key.1));
                    }
                }
            }
        }
        for key in want.keys().filter(|k| !sizes.contains_key(*k)) {
            off.push(format!("{} {}: в записи, но не в прогоне (сузить запись)", key.0, key.1));
        }
        assert!(
            off.is_empty(),
            "храповик размера структуры ({SIZE_RECORD}) — {} расхождений; сознательный сдвиг — \
             VECTRE_STRUCTURE_RECORD=1 и причина в коммите: {:#?}",
            off.len(),
            off.iter().take(40).collect::<Vec<_>>()
        );
    }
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
            if !gold_root_has(&st, pred) {
                let kinds = region_summary(&st);
                let spine = st.root.map(|id| gold_spine(&st, id)).unwrap_or_default();
                fails.push(format!("{tag}: нет {what}; spine={spine}; {kinds}"));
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

fn region_kind_name(r: &Region) -> &'static str {
    match r {
        Region::Seq(_) => "Seq",
        Region::If { .. } => "If",
        Region::While { .. } => "While",
        Region::DoWhile { .. } => "DoWhile",
        Region::For { .. } => "For",
        Region::Switch { .. } => "Switch",
        Region::Break => "Break",
        Region::Continue => "Continue",
        Region::Return { .. } => "Return",
        Region::JumpInd { .. } => "JumpInd",
        Region::Goto(_) => "Goto",
        Region::Leaf(_) => "Leaf",
        Region::Opaque { .. } => "Opaque",
    }
}

fn gold_spine(st: &Structured, id: RegionId) -> String {
    match skip_seq(st, id) {
        Region::Seq(xs) => {
            let inner: Vec<_> = xs.iter().map(|&c| gold_spine(st, c)).collect();
            format!("Seq[{}]", inner.join(", "))
        }
        Region::If { then, els, .. } => {
            let t = gold_spine(st, *then);
            match els {
                Some(e) => format!("If[{t} | {}]", gold_spine(st, *e)),
                None => format!("If[{t}]"),
            }
        }
        r => region_kind_name(r).to_owned(),
    }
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
            Region::JumpInd { .. } => "JumpInd",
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
        vect_image::test_input::missing(format_args!(
            "{}: not present on this host",
            path.display()
        ));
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
        let _ = structure(&db, img, f);
    }
    let elapsed = started.elapsed();
    eprintln!(
        "{} Default: {} functions, structure in {elapsed:?} ({:.1} µs each)",
        path.display(),
        entries.len(),
        elapsed.as_secs_f64() * 1e6 / entries.len().max(1) as f64,
    );
}

fn is_loop_region(r: &Region) -> bool {
    matches!(r, Region::While { .. } | Region::DoWhile { .. } | Region::For { .. })
}

/// Линейный `x*3+1` / `(x+2)*3` — Seq из Leaf/Return без цикла и без Switch.
fn is_linear_arith(st: &Structured) -> bool {
    !has_kind(st, is_loop_region) && !has_kind(st, |r| matches!(r, Region::Switch { .. }))
}

/// G Task 4: `trap_flatten` — линейная арифметика, Flattening recovered.
#[test]
fn trap_flatten_is_a_loop_and_switch_with_flattening_diagnostic() {
    Traps::each(|t| {
        let c = open_corpus(&format!("traps-{}-Od.exe", t.arch));
        let (_h, p) = c.structure_partial("trap_flatten");
        assert!(
            is_linear_arith(&p.value),
            "{} trap_flatten: не линейный 3x+1: {:?}",
            t.arch,
            region_summary(&p.value)
        );
        assert!(
            p.diagnostics.iter().any(|d| {
                d.kind == DiagnosticKind::Flattening && d.message.contains("recovered")
            }),
            "{} trap_flatten: нет Flattening recovered: {:?}",
            t.arch,
            p.diagnostics
        );
        assert!(p.done, "{} trap_flatten: done=false {:?}", t.arch, p.diagnostics);
    });
}

#[test]
/// G Task 5: `trap_vm` — линейная арифметика, VmDispatcher recovered.
fn trap_vm_is_a_loop_and_switch_with_vmdispatcher_diagnostic() {
    Traps::each(|t| {
        let c = open_corpus(&format!("traps-{}-Od.exe", t.arch));
        let (_h, p) = c.structure_partial("trap_vm");
        assert!(
            is_linear_arith(&p.value),
            "{} trap_vm: не линейный (x+2)*3: {:?}",
            t.arch,
            region_summary(&p.value)
        );
        assert!(
            p.diagnostics.iter().any(|d| {
                d.kind == DiagnosticKind::VmDispatcher && d.message.contains("recovered")
            }),
            "{} trap_vm: нет VmDispatcher recovered: {:?}",
            t.arch,
            p.diagnostics
        );
        assert!(p.done, "{} trap_vm: done=false {:?}", t.arch, p.diagnostics);
    });
}

/// RV-H H2: у каждого `goto` дерева метка стоит на регионе в дереве — на
/// всех функциях lua и kernel32 (если он есть на хосте), не только на
/// сравненных. Построитель называет нарушение диагностикой; прежде оно
/// молчало: выход цикла без `after` становился `goto` на блок, которого в
/// дереве нет (lua x64-O2 `0x140015610`, kernel32 `0x1800392a0`), — C
/// ссылался на отсутствующую метку, хвост функции терялся.
#[test]
fn every_goto_label_is_in_the_tree() {
    let mut images: Vec<(String, Vec<u8>)> =
        ["lua-x64-O2", "lua-x64-Od", "lua-x86-O2", "lua-x86-Od"]
            .iter()
            .map(|b| {
                let exe = corpus_dir().join("build").join(format!("{b}.exe"));
                (
                    b.to_string(),
                    std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display())),
                )
            })
            .collect();
    if let Ok(k32) = std::fs::read(r"C:\Windows\System32\kernel32.dll") {
        images.push(("kernel32".into(), k32));
    }
    let mut bad: Vec<String> = Vec::new();
    for (tag, bytes) in &images {
        let (db, img) = vect_db::open(bytes).unwrap();
        for &addr in functions(&db, img).iter() {
            let p = structure(&db, img, Function::new(&db, addr));
            if let Some(d) = p.diagnostics.iter().find(|d| d.message.contains("метки нет в дереве"))
            {
                bad.push(format!("{tag} {addr:#x}: {}", d.message));
            }
        }
    }
    assert!(bad.is_empty(), "{} функций с goto без метки: {:#?}", bad.len(), bad);
}

/// RV-H H1c: сырой диспетчер (High без деобфускатора, как его видит
/// структуризатор, когда деобфускатор отказал) — `for (;;) switch (state)`
/// по таблице, чья охрана диапазона — заголовок цикла. Раньше это был
/// `while (охрана) { goto *таблица; }`, руки — вне дерева. Теперь: цикл
/// вокруг `switch`, ни одного перехода таблицы (`jump *v`) в дереве, руки
/// кончаются `continue`/`return`, дерево исполняется как сырой High.
#[test]
fn raw_trap_dispatchers_are_a_loop_around_a_table_switch() {
    Traps::each(|t| {
        let c = open_corpus(&format!("traps-{}-Od.exe", t.arch));
        for name in ["trap_flatten", "trap_vm"] {
            let f = Function::new(&c.db, addr_of(&c.pdb, c.base, name));
            let ssa = vir_ssa(&c.db, c.img, f).as_ref().expect("SSA");
            let budget = Budget::deterministic(Profile::Default);
            let mut raw = vect_decomp::build_high(
                ssa,
                &vect_db::frame(&c.db, c.img, f).value,
                &vect_decomp::Abi::for_bits(c.bits),
                &vect_db::signature(&c.db, c.img, f).value,
                &[],
                budget,
            );
            let _ = vect_decomp::simplify(&mut raw.value, &mut vect_decomp::Meter::new(budget));
            let pages = vect_db::PageSource::new(&c.db, c.img);
            let p = vect_decomp::build_structure(&raw.value, Some(ssa), Some(&pages), budget);
            let tag = format!("{} {name}", t.arch);
            // Классификатор видит диспетчер (H1c: раньше `switch` не было —
            // нечего было классифицировать); других диагностик нет.
            let want = if name == "trap_flatten" {
                DiagnosticKind::Flattening
            } else {
                DiagnosticKind::VmDispatcher
            };
            assert!(
                p.diagnostics.iter().any(|d| d.kind == want)
                    && p.diagnostics.iter().all(|d| d.kind == want),
                "{tag}: {:?}",
                p.diagnostics
            );
            stmt_coverage(&raw.value, &p.value).unwrap_or_else(|e| panic!("{tag}: {e}"));
            let st = &p.value;
            assert!(
                !has_kind(st, |r| matches!(r, Region::JumpInd { .. })),
                "{tag}: переход таблицы в дереве: {}",
                region_summary(st)
            );
            let loop_switch = st.regions.iter().any(|r| match r {
                Region::While { body, .. } | Region::DoWhile { body, .. } => {
                    let mut sub = st.clone();
                    sub.root = Some(*body);
                    has_kind(&sub, |x| matches!(x, Region::Switch { .. }))
                }
                _ => false,
            });
            assert!(loop_switch, "{tag}: нет цикла вокруг switch: {}", region_summary(st));
            c.agrees_on_states(name, &raw.value, st);
        }
    });
}

#[test]
fn trap_indirect_names_the_four_targets_and_does_not_hang() {
    Traps::each(|t| {
        let c = open_corpus(&format!("traps-{}-Od.exe", t.arch));
        let started = std::time::Instant::now();
        let (h, p) = c.structure_partial("trap_indirect");
        let budget = Budget::deterministic(Profile::Default);
        assert!(
            started.elapsed() < budget.wall.unwrap_or(std::time::Duration::from_secs(2)) * 10,
            "{} trap_indirect hung: {:?}",
            t.arch,
            started.elapsed()
        );
        let mut named = 0usize;
        for name in ["ind_a", "ind_b", "ind_c", "ind_d"] {
            let addr = t.addr(name);
            let hit = h.blocks.iter().any(|b| {
                b.stmts.iter().any(|s| {
                    matches!(s, vect_decomp::Stmt::Call { target: vect_decomp::CallTarget::Direct(a), .. } if *a == addr)
                })
            });
            if hit {
                named += 1;
            }
        }
        assert_eq!(
            named,
            4,
            "{} trap_indirect: High видит {named}/4 прямых Call; diags={:?}; {}",
            t.arch,
            p.diagnostics,
            region_summary(&p.value)
        );
        let opaque_only =
            has_kind(&p.value, |r| {
                matches!(r, Region::Opaque { reason: DiagnosticKind::IndirectUnresolved, .. })
            }) && !has_kind(&p.value, |r| matches!(r, Region::Switch { .. } | Region::If { .. }));
        assert!(
            !opaque_only,
            "{} trap_indirect: остался один Opaque, нет Switch/If; {}",
            t.arch,
            region_summary(&p.value)
        );
    });
}

#[test]
fn every_trap_function_yields_structure_without_panicking_inside_budget() {
    Traps::each(|t| {
        let c = open_corpus(&format!("traps-{}-Od.exe", t.arch));
        let started = std::time::Instant::now();
        let budget = Budget::deterministic(Profile::Default);
        let names: Vec<String> = pdb_functions(&c.pdb, c.base)
            .unwrap()
            .into_iter()
            .map(|f| f.name.trim_start_matches('_').to_string())
            .filter(|n| n.starts_with("trap_"))
            .collect();
        assert!(!names.is_empty(), "{}: no trap_* in the PDB", t.arch);
        for name in &names {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (h, p) = c.structure_partial(name);
                let kinds: Vec<_> = p.diagnostics.iter().map(|d| d.kind.clone()).collect();
                eprintln!(
                    "{} {name}: done={} kinds={kinds:?} tree={}",
                    t.arch,
                    p.done,
                    region_summary(&p.value)
                );
                let _ = &h;
            }));
            assert!(
                caught.is_ok(),
                "{} {name}: panic {:?}",
                t.arch,
                caught.err().and_then(|e| e.downcast_ref::<String>().cloned())
            );
        }
        assert!(
            started.elapsed() < budget.wall.unwrap_or(std::time::Duration::from_secs(2)) * 10,
            "{}: {:?}",
            t.arch,
            started.elapsed()
        );
        eprintln!("{} trap_*: {} functions, {:?}", t.arch, names.len(), started.elapsed());
    });
}

#[test]
fn trap_functions_agree_on_2pp_when_high_is_done_and_ssa_same() {
    Traps::each(|t| {
        let bin = format!("traps-{}-Od.exe", t.arch);
        let c = open_corpus(&bin);
        let mut fails: Vec<String> = Vec::new();
        let names: Vec<String> = pdb_functions(&c.pdb, c.base)
            .unwrap()
            .into_iter()
            .map(|f| f.name.trim_start_matches('_').to_string())
            .filter(|n| n.starts_with("trap_"))
            .collect();
        for name in &names {
            let f = Function::new(&c.db, addr_of(&c.pdb, c.base, name));
            let same = matches!(
                ssa_verdict(&c.db, c.img, f, STATES),
                SsaVerdict::Compared { outcome: Comparison::Same, .. }
            );
            let h = high(&c.db, c.img, f);
            if !h.done || !same {
                eprintln!("{} {name}: skip 2″ (high.done={}, ssa same={same})", t.arch, h.done);
                continue;
            }
            let (_h, p) = c.structure_partial(name);
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                c.agrees_on_states(name, &h.value, &p.value);
            }));
            if let Err(e) = caught {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_else(|| "panic".into());
                fails.push(format!("{} {name}: {msg}", t.arch));
            }
        }
        for f in &fails {
            eprintln!("{f}");
        }
        assert!(fails.is_empty(), "trap 2″: {} fails", fails.len());
    });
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
