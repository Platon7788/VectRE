//! Переписи — суммы по функциям (рулинг R5): после патча заново исполняются
//! вердикты только тех функций, чей `cfg` читал патченную страницу, а сама
//! перепись — дешёвый обход мемо.
//!
//! Реальный образ — как в `patch_test`: тест пропускается, если файла нет на
//! хосте. Патч — первый из плана оракула (середина первого блока длиной ≥ 4,
//! не вход функции).

use vect_db::oracle::{PatchPlan, SEED, plan_patches};
use vect_db::queries::{Function, cfg, functions};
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
    // Сначала `cfg` каждой функции отдельно: с задачи 3b (B1) вердикт `f`
    // через `call_purges(f)` → `stack_purge(g)` → `vir_low(g)` тянет и `cfg`
    // её вызываемых, и запись о `cfg(g)` легла бы на `f`, а не на `g`. У
    // самого `cfg` чужих зависимостей нет — его пересчёты по функциям
    // читаются честно только так.
    for &entry in all {
        cfg(db, img, Function::new(db, entry));
        for e in db.take_executed() {
            match name(&e) {
                "cfg" => reran.cfg.push(entry),
                // F24: `functions` — пара `discovery_split` и `hole_functions`.
                "functions" | "discovery_split" | "hole_functions" | "function_bounds" => {}
                // `cfg` спрашивает `is_noreturn` своих вызываемых: неподвижная
                // точка над образом пересчитывается на патче (и откатывается
                // по дате, если набор не изменился).
                "noreturn_functions" | "handler_ranges" | "is_noreturn" => {}
                other => panic!("{other} re-executed for {entry:#x} on the way to cfg"),
            }
        }
    }
    for &entry in all {
        let f = Function::new(db, entry);
        function_census(db, img, f);
        ssa_verdict(db, img, f, STATES);
        for e in db.take_executed() {
            match name(&e) {
                "function_census" => reran.function_census.push(entry),
                "ssa_verdict" => reran.ssa_verdict.push(entry),
                // `vir_low`/`vir_ssa_raw` — по дороге к вердикту; с задачи 3b
                // туда же `call_purges` → `functions`/`stack_effect`: таблица
                // снятий пересчитывается, когда меняется список функций, и
                // откатывается по дате, если не изменилась. Снятие наследуется
                // по хвостам — через `own_exits` звеньев (tail-stops), с тем же
                // откатом по дате.
                "vir_low" | "vir_ssa_raw" | "call_purges" | "stack_effect" | "own_exits"
                | "functions" | "discovery_split" | "hole_functions" => {}
                other => panic!("{other} re-executed for {entry:#x}"),
            }
        }
    }
    reran
}

/// Первый патч плана, который меняет и перепись, и вердикт SSA своей
/// функции — на отдельной базе, чтобы живая осталась нетронутой.
///
/// Байт, выбранный по `SEED` из середины блока, может лечь в префикс REX
/// (`0x14001f875` — REX.W у `call qword [rip+…]`): текст листинга
/// меняется, а VIR — нет, и salsa откатывает `vir_low` по дате, не доходя
/// до вердикта. Такой патч ничего не пересчитывает и ничего не проверяет;
/// тест целится в байт, который меняет подъём, а не ослабляет утверждения.
fn aimed_target(file: &[u8], plan: &[PatchPlan]) -> PatchPlan {
    for &t in plan {
        let (mut scratch, img) = open(file).unwrap();
        let f = Function::new(&scratch, t.function);
        let before = (
            function_census(&scratch, img, f).clone(),
            ssa_verdict(&scratch, img, f, STATES).clone(),
        );
        patch(&mut scratch, t.addr, &[t.byte]).unwrap();
        let f = Function::new(&scratch, t.function);
        let after = (
            function_census(&scratch, img, f).clone(),
            ssa_verdict(&scratch, img, f, STATES).clone(),
        );
        if before.0 != after.0 && before.1 != after.1 {
            return t;
        }
    }
    panic!("no patch in the plan changes both the census and the verdict of its function");
}

#[test]
fn a_patch_reexecutes_the_verdicts_of_the_functions_that_read_the_page_and_the_census_only_folds() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (mut db, img) = open(&file).unwrap();
    let all: Vec<u64> = functions(&db, img).clone();
    let before = (census(&db, img).insns, ssa_census(&db, img, STATES).functions);
    assert!(before.0 > 1000 && before.1 == all.len());
    let target = aimed_target(&file, &plan_patches(&db, img, 32, SEED));
    db.take_executed();

    let reran = reexecuted_after(&mut db, img, &all, target.addr, target.byte);
    for (what, set) in
        [("function_census", &reran.function_census), ("ssa_verdict", &reran.ssa_verdict)]
    {
        let strangers: Vec<u64> = set.iter().copied().filter(|e| !reran.cfg.contains(e)).collect();
        assert!(strangers.is_empty(), "{what} re-executed where cfg was not: {strangers:x?}");
        assert!(
            set.contains(&target.function),
            "{what} not re-executed for {:#x}",
            target.function
        );
    }
    // Перепись лифтера читает те же страницы, что `cfg`, — и пересчитывается
    // у тех же функций. Вердикт SSA до MEM-1a шёл через мемо `vir_low` и
    // пересчитывался только там, где изменился подъём (< 10 %); с MEM-1a он
    // строит Low/SSA транзитно («L1 не читает L2»: перепись не держит L2
    // всего образа) и пересчитывается у функций, читавших страницу, — не
    // больше, чем `cfg` (notepad x64: 108 из 525). Выше уже проверено, что
    // чужих среди них нет.
    assert!(
        reran.cfg.len() * 2 < all.len(),
        "cfg re-executed for {} of {}",
        reran.cfg.len(),
        all.len()
    );
    assert!(
        reran.ssa_verdict.len() <= reran.cfg.len(),
        "ssa_verdict re-executed for {} of {}, cfg for {}",
        reran.ssa_verdict.len(),
        all.len(),
        reran.cfg.len()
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
    assert_eq!(names, ["census", "ssa_census"], "the folds re-executed more than themselves");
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
