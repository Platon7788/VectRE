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
use vect_db::{Database, ImageInput, decompile_with_names, high, open_path};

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
    assert_eq!(count(&by_name, "caller_sites"), 0, "{by_name:?}");
    assert_eq!(count(&by_name, "cfg"), 0, "{by_name:?}");
}

/// Вытесненное мемо, пересчитанное на новой ревизии, дату откатить не может
/// и считается изменённым. Если межфункциональное ребро ведёт прямо в L2
/// (как `signature` → `vir_ssa` вызывающих до BD-11), ревизия после
/// вытеснения будит сигнатуры по всему графу вызовов, и клик пересчитывает
/// всё замыкание. Ревизию даёт патч — или просто 256-е исключительное
/// обращение к базе (счётчик отмен salsa восьмибитный), то есть 256-е
/// вытеснение UI.
#[test]
fn a_new_revision_after_eviction_recomputes_only_the_clicked_functions() {
    let Some((mut db, img)) = open() else { return };
    db.set_decomp_working_set(NonZeroUsize::MIN);
    let found = functions(&db, img).clone();
    let clicks = &found[..CLICKS.min(found.len())];
    for &a in clicks {
        let _ = click(&db, img, a);
    }
    let closure = count(&executed(&db), "vir_ssa");

    assert!(db.try_evict_l2());
    db.synthetic_write(salsa::Durability::LOW);
    for &a in clicks {
        let _ = click(&db, img, a);
    }
    let by_name = executed(&db);
    let ssa = count(&by_name, "vir_ssa");
    eprintln!("{} clicks: closure {closure} SSA, after eviction + revision {ssa}", clicks.len());
    assert!(
        closure > 4 * clicks.len(),
        "the sample no longer pulls a call-graph closure ({closure} SSA for {} clicks) — the \
         test would prove nothing",
        clicks.len()
    );
    assert!(
        ssa <= 2 * clicks.len(),
        "a revision after eviction recomputed {ssa} SSA for {} clicks (first pass: {closure}) — \
         a cross-function edge leads into L2 again: {by_name:?}",
        clicks.len()
    );
}
