//! Переписи — суммы по функциям (рулинг R5): после патча заново исполняются
//! вердикты только тех функций, чей `cfg` читал патченную страницу, а сама
//! перепись — дешёвый обход мемо.
//!
//! Реальный образ — как в `patch_test`: тест пропускается, если файла нет на
//! хосте. Патч — первый из плана оракула (середина первого блока длиной ≥ 4,
//! не вход функции).

use vect_db::oracle::{SEED, plan_patches};
use vect_db::queries::{Function, functions, vir_low};
use vect_db::{
    Database, ImageInput, census, function_census, open, patch, ssa_census, ssa_verdict,
};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";
const STATES: usize = 4;

/// Имя запроса из записи `executed`: `ssa_verdict(Id(7))` → `ssa_verdict`.
fn name(entry: &str) -> &str {
    entry.split('(').next().unwrap()
}

/// Кто исполнился заново после патча — по функции: вердикт каждой
/// запрашивается по одному, и записи `executed` относятся к ней.
#[derive(Default)]
struct Reran {
    cfg: Vec<u64>,
    function_census: Vec<u64>,
    ssa_verdict: Vec<u64>,
}

fn reexecuted_after(db: &mut Database, img: ImageInput, all: &[u64], addr: u64, byte: u8) -> Reran {
    patch(db, addr, &[byte]).unwrap();
    db.take_executed();
    let mut reran = Reran::default();
    for &entry in all {
        let f = Function::new(db, entry);
        function_census(db, img, f);
        ssa_verdict(db, img, f, STATES);
        for e in db.take_executed() {
            match name(&e) {
                "cfg" => reran.cfg.push(entry),
                "function_census" => reran.function_census.push(entry),
                "ssa_verdict" => reran.ssa_verdict.push(entry),
                // `vir_low`/`vir_ssa_raw` — по дороге к вердикту.
                "vir_low" | "vir_ssa_raw" => {}
                other => panic!("{other} re-executed for {entry:#x}"),
            }
        }
    }
    reran
}

#[test]
fn a_patch_reexecutes_the_verdicts_of_the_functions_that_read_the_page_and_the_census_only_folds() {
    if !std::path::Path::new(NOTEPAD).exists() {
        eprintln!("skipping {NOTEPAD}: not present on this host");
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (mut db, img) = open(&file).unwrap();
    let all: Vec<u64> = functions(&db, img).clone();
    let before = (census(&db, img).insns, ssa_census(&db, img, STATES).functions);
    assert!(before.0 > 1000 && before.1 == all.len());
    let plan = plan_patches(&db, img, 1, SEED);
    let target = plan[0];
    let low_before = format!("{:?}", vir_low(&db, img, Function::new(&db, target.function)).ir);
    db.take_executed();

    let reran = reexecuted_after(&mut db, img, &all, target.addr, target.byte);
    let low_after = format!("{:?}", vir_low(&db, img, Function::new(&db, target.function)).ir);
    for (what, set) in
        [("function_census", &reran.function_census), ("ssa_verdict", &reran.ssa_verdict)]
    {
        let strangers: Vec<u64> = set.iter().copied().filter(|e| !reran.cfg.contains(e)).collect();
        assert!(strangers.is_empty(), "{what} re-executed where cfg was not: {strangers:x?}");
    }
    assert!(
        reran.function_census.contains(&target.function),
        "function_census not re-executed for {:#x}",
        target.function
    );
    // Вердикт SSA пересчитывается там, где изменился подъём. Байт, выбранный
    // по `SEED`, может лечь в бит REX, безразличный инструкции (`lea` по
    // RIP не смотрит на REX.B): текст листинга и перепись меняются, VIR —
    // нет, и salsa откатывает `vir_low` по дате, не доходя до вердикта.
    assert!(
        reran.ssa_verdict.contains(&target.function) || low_before == low_after,
        "ssa_verdict not re-executed for {:#x} though its lift changed",
        target.function
    );
    // Перепись лифтера читает те же страницы, что `cfg`, — и пересчитывается
    // у тех же функций; вердикт SSA — только там, где изменился подъём.
    assert!(
        reran.cfg.len() * 2 < all.len(),
        "cfg re-executed for {} of {}",
        reran.cfg.len(),
        all.len()
    );
    assert!(
        reran.ssa_verdict.len() * 10 < all.len(),
        "ssa_verdict re-executed for {} of {}",
        reran.ssa_verdict.len(),
        all.len()
    );

    // Патч может открыть новую функцию (на notepad64 первый патч плана
    // находит 452-ю): её вердикты законно считаются впервые — снимаем их до
    // сверки, чтобы измерять сам обход.
    let after = functions(&db, img).clone();
    for &entry in after.iter().filter(|e| !all.contains(e)) {
        let f = Function::new(&db, entry);
        function_census(&db, img, f);
        ssa_verdict(&db, img, f, STATES);
    }
    // Сама перепись — обход мемо: заново исполняется она одна, ни одного
    // вердикта.
    db.take_executed();
    census(&db, img);
    ssa_census(&db, img, STATES);
    let mut names: Vec<String> = db.take_executed().iter().map(|e| name(e).to_owned()).collect();
    names.sort();
    names.dedup();
    // Свёртки пересчитываются сами и только сами — или не пересчитываются
    // вовсе, если ни один вердикт не изменил значения (см. выше про REX).
    assert!(
        names.iter().all(|n| n == "census" || n == "ssa_census"),
        "the folds re-executed more than themselves: {names:?}"
    );
    assert_eq!(ssa_census(&db, img, STATES).functions, after.len());

    eprintln!(
        "patch at {:#x} in {:#x}: {} functions; re-executed cfg / function_census / ssa_verdict: {} / {} / {}",
        target.addr,
        target.function,
        all.len(),
        reran.cfg.len(),
        reran.function_census.len(),
        reran.ssa_verdict.len()
    );
}
