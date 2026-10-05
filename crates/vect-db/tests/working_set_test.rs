//! Рабочий набор L2 конвейера декомпиляции (BD-11, `vect_db::working_set`):
//! вытеснение отдаёт L2 и оставляет L1, ответы не меняются, а новая ревизия
//! после вытеснения не пересчитывает замыкание кликов по графу вызовов.
//!
//! Память — в `memory_gate` (release); здесь — механизм, по телеметрии
//! исполнений, на `corpus/build/lua-x64-O2.exe` (нет — тест пропускается).

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::Path;

use salsa::Database as _;
use vect_db::queries::{Function, functions};
use vect_db::{Database, ImageInput, data_refs, decompile_with_names, high, open_path};

const SAMPLE: &str = "lua-x64-O2.exe";

/// Сколько кликов: первые функции образа.
const CLICKS: usize = 8;

fn open() -> Option<(Database, ImageInput)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(SAMPLE);
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{} not present", path.display()));
        return None;
    }
    Some(open_path(&path).expect("the corpus sample opens"))
}

/// Клик — то, что считает полный снимок UI: `high` и печать C.
fn click(db: &Database, img: ImageInput, entry: u64) -> String {
    let f = Function::new(db, entry);
    let _ = high(db, img, f);
    decompile_with_names(db, img, f, None).value.text.clone()
}

/// Исполнения по имени запроса с прошлого забора.
fn executed(db: &Database) -> HashMap<String, usize> {
    let mut by_name = HashMap::new();
    for key in db.take_executed() {
        *by_name.entry(key.split('(').next().unwrap_or_default().to_string()).or_default() += 1;
    }
    by_name
}

fn count(by_name: &HashMap<String, usize>, name: &str) -> usize {
    by_name.get(name).copied().unwrap_or(0)
}

#[test]
fn eviction_needs_no_other_handles_and_never_waits_for_them() {
    let Some((mut db, _img)) = open() else { return };
    assert_eq!(db.handles(), 1);
    let snapshot = db.clone();
    assert_eq!(db.handles(), 2);
    assert!(!db.try_evict_l2(), "a live clone — eviction must refuse, not wait");
    drop(snapshot);
    assert_eq!(db.handles(), 1);
    assert!(db.try_evict_l2());
}

#[test]
fn eviction_drops_l2_keeps_l1_and_answers_stay_the_same() {
    let Some((mut db, img)) = open() else { return };
    db.set_decomp_working_set(NonZeroUsize::MIN);
    let found = functions(&db, img).clone();
    let clicks = &found[..CLICKS.min(found.len())];
    let first: Vec<String> = clicks.iter().map(|&a| click(&db, img, a)).collect();
    let _ = executed(&db);

    assert!(db.try_evict_l2());
    let again: Vec<String> = clicks.iter().map(|&a| click(&db, img, a)).collect();
    assert_eq!(first, again, "eviction changed what the decompiler prints");
    let by_name = executed(&db);
    // L2 вытеснен до одной функции на запрос — клики считают его заново...
    assert!(count(&by_name, "vir_ssa") >= clicks.len() - 1, "{by_name:?}");
    assert!(count(&by_name, "high") >= clicks.len() - 1, "{by_name:?}");
    // ...а L1 цел: та же ревизия, сигнатуры и точки вызова не пересчитаны.
    assert_eq!(count(&by_name, "signature"), 0, "{by_name:?}");
    assert_eq!(count(&by_name, "call_facts"), 0, "{by_name:?}");
    assert_eq!(count(&by_name, "cfg"), 0, "{by_name:?}");
}

/// Вытесненное мемо, пересчитанное на новой ревизии, дату откатить не может
/// и считается изменённым. Если межфункциональное ребро ведёт прямо в L2
/// (как `signature` → `vir_ssa` вызывающих до BD-11), ревизия после
/// вытеснения будит сигнатуры по всему графу вызовов, и клик пересчитывает
/// всё замыкание. Ревизию, которая доходит до меняющихся входов, даёт патч
/// (`MEDIUM`, см. `vect_db::CHANGING`); 256-е исключительное обращение
/// (счётчик отмен salsa восьмибитный) поднимает только `LOW` — его проверяет
/// `a_revision_opened_by_eviction_does_not_reverify_the_database`.
#[test]
fn a_new_revision_after_eviction_recomputes_only_the_clicked_functions() {
    let Some((mut db, img)) = open() else { return };
    db.set_decomp_working_set(NonZeroUsize::MIN);
    let found = functions(&db, img).clone();
    let clicks = &found[..CLICKS.min(found.len())];
    for &a in clicks {
        let _ = click(&db, img, a);
    }
    // MEM-1a: замыкание клика идёт через L1 (`signature`, `call_facts`) —
    // SSA вызываемых и вызывающих транзитны и `vir_ssa` не исполняют.
    let first = executed(&db);
    let closure = count(&first, "signature") + count(&first, "call_facts");
    assert!(
        count(&first, "vir_ssa") <= clicks.len(),
        "the closure of a click left L2 memos: {first:?}"
    );

    assert!(db.try_evict_l2());
    db.synthetic_write(salsa::Durability::MEDIUM);
    for &a in clicks {
        let _ = click(&db, img, a);
    }
    let by_name = executed(&db);
    let ssa = count(&by_name, "vir_ssa");
    eprintln!(
        "{} clicks: closure {closure} L1 executions, after eviction + revision {ssa} SSA",
        clicks.len()
    );
    assert!(
        closure > 4 * clicks.len(),
        "the sample no longer pulls a call-graph closure ({closure} L1 for {} clicks) — the \
         test would prove nothing",
        clicks.len()
    );
    assert!(
        ssa <= 2 * clicks.len(),
        "a revision after eviction recomputed {ssa} SSA for {} clicks (first pass: {closure}) — \
         a cross-function edge leads into L2 again: {by_name:?}",
        clicks.len()
    );
    assert_eq!(count(&by_name, "signature") + count(&by_name, "call_facts"), 0, "{by_name:?}");
}

/// RV-C 5. salsa открывает ревизию на каждом 256-м исключительном обращении
/// (вытеснение UI в том числе) и поднимает ею дату `LOW`. Меняющиеся входы
/// базы — `MEDIUM`, поэтому после такой ревизии мемо годны по быстрой
/// проверке длительности: `functions` и `data_refs` (зависят от всех
/// страниц и CFG всех функций) проверяются одним мемо каждый, а не обходом
/// тысяч зависимостей. Контроль — запись `MEDIUM` (как патч): та проверяет
/// глубоко, иначе тест ничего бы не доказывал.
#[test]
fn a_revision_opened_by_eviction_does_not_reverify_the_database() {
    let Some((mut db, img)) = open() else { return };
    db.set_decomp_working_set(NonZeroUsize::MIN);
    let reads = |db: &Database| {
        let n = functions(db, img).len();
        let _ = data_refs(db, img);
        let found = functions(db, img).clone();
        let _ = click(db, img, found[0]);
        n
    };
    assert!(reads(&db) > 16);
    let before = db.exclusive_accesses();
    for _ in 0..300 {
        assert!(db.try_evict_l2());
    }
    assert!(db.exclusive_accesses() - before >= 256, "no salsa revision was opened by evictions");
    let _ = executed(&db);
    let _ = db.take_validated();
    let _ = reads(&db);
    let shallow = db.take_validated();
    let by_name = executed(&db);
    assert_eq!(count(&by_name, "functions"), 0, "{by_name:?}");
    assert_eq!(count(&by_name, "cfg"), 0, "{by_name:?}");

    db.synthetic_write(salsa::Durability::MEDIUM);
    let _ = reads(&db);
    let deep = db.take_validated();
    eprintln!("validated memos: after 300 evictions {shallow}, after a MEDIUM write {deep}");
    assert!(deep > 100, "a MEDIUM write re-verified only {deep} memos — the control is void");
    assert!(
        shallow * 20 < deep,
        "the revision opened by evictions re-verified {shallow} memos (a real write: {deep}) —          a changing input is `LOW` again"
    );
}

/// RV-C 5: L2 помечается к вытеснению исполнением, а не заданием. Чтение
/// L1 (discovery, CFG, уже посчитанные сигнатуры) счётчик не трогает.
#[test]
fn only_executed_l2_queries_make_eviction_due() {
    let Some((mut db, img)) = open() else { return };
    db.set_decomp_working_set(NonZeroUsize::MIN);
    let found = functions(&db, img).clone();
    let _ = data_refs(&db, img);
    assert_eq!(db.l2_pending(), 0, "discovery and CFG are L1");
    let _ = click(&db, img, found[0]);
    assert!(db.l2_pending() > 0);
    let snapshot = db.clone();
    assert!(snapshot.l2_pending() > 0, "the counter is shared by clones");
    drop(snapshot);
    assert!(db.try_evict_l2());
    assert_eq!(db.l2_pending(), 0);
    // L1 после вытеснения цел: сигнатура — из мемо, L2 не исполняется.
    let _ = vect_db::signature(&db, img, Function::new(&db, found[0]));
    assert_eq!(db.l2_pending(), 0);
}
