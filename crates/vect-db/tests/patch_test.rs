//! Патчи: меняется одна страница — пересчитывается только то, что её читало.
//!
//! Реальный образ — как в `pages_test`: тест пропускается, если файла нет на
//! хосте. Смысл набора — один: инкрементальность числом. После `vir_ssa` всех
//! функций и одного патча в теле функции `f` заново исполняются `cfg`, `vir_low`
//! и `vir_ssa` только тех функций, чей CFG читал патченную страницу, — и ни
//! одной другой; `functions` пересчитывается, но отдаёт прежний список.

use std::cell::RefCell;

use vect_analysis::{CodeSource, recover_cfg};
use vect_db::queries::{Function, cfg, disassembler, function_bounds, functions, vir_low, vir_ssa};
use vect_db::{Database, Db, HALO, ImageInput, PAGE, PageSource, PatchError, open, patch};
use vect_disasm::Flow;
use vect_ir::SsaFunc;

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn notepad() -> Option<Vec<u8>> {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return None;
    }
    Some(std::fs::read(NOTEPAD).unwrap())
}

/// Имя запроса из записи `executed`: `vir_ssa(Id(7))` → `vir_ssa`.
fn name(entry: &str) -> &str {
    entry.split('(').next().unwrap()
}

fn byte_at(db: &Database, img: ImageInput, addr: u64) -> u8 {
    PageSource::new(db, img).bytes_at(addr, 1).unwrap()[0]
}

/// Патч, который измеряется: адрес `a` внутри тела функции `f` и новый байт.
///
/// `a` — последний байт инструкции с `Flow::Next` длиной ≥ 2 в блоке длиной
/// ≥ 4: не первый байт функции и не последний байт блока. Что патч не меняет
/// ни графа `f`, ни списка функций, а SSA меняет, — проверяется на отдельной
/// базе (иначе граф законно менялся бы, но измерялось бы не то).
struct Target {
    entry: u64,
    addr: u64,
    byte: u8,
}

fn choose_target(file: &[u8], db: &Database, img: ImageInput, all: &[u64]) -> Target {
    let (mut scratch, simg) = open(file).unwrap();
    let dis = disassembler(img.parsed(db).bits());
    let src = PageSource::new(db, img);
    for &entry in all {
        let graph = cfg(db, img, Function::new(db, entry));
        for (_, block) in graph.blocks().filter(|(_, b)| b.end - b.start >= 4) {
            let mut at = block.start;
            while at < block.end {
                let Some(bytes) = src.bytes_at(at, 15) else { break };
                let d = dis.decode_at(&bytes, at);
                let addr = d.next_addr() - 1;
                at = d.next_addr();
                if d.flow != Flow::Next || d.len < 2 || addr == block.end - 1 {
                    continue;
                }
                let byte = byte_at(db, img, addr) ^ 0x01;
                patch(&mut scratch, addr, &[byte]).unwrap();
                let sf = Function::new(&scratch, entry);
                let f = Function::new(db, entry);
                let same_graph = cfg(&scratch, simg, sf) == graph;
                let same_list = functions(&scratch, simg) == all;
                let other_ssa = vir_ssa(&scratch, simg, sf) != vir_ssa(db, img, f);
                if same_graph && same_list && other_ssa {
                    return Target { entry, addr, byte };
                }
                patch(&mut scratch, addr, &[byte ^ 0x01]).unwrap();
            }
        }
    }
    panic!("no instruction whose last byte can be patched without touching the graph");
}

/// F24: после патча заново исполняется один обход (`discovery_split`) на
/// оба продукта; `functions` и `hole_functions` с прежним ответом
/// откатываются по дате и не исполняются.
const DISCOVERY: [&str; 1] = ["discovery_split"];

fn discovery_names(executed: &[String]) -> Vec<&str> {
    let mut names: Vec<&str> = executed.iter().map(|e| name(e)).collect();
    names.sort_unstable();
    names
}

/// Пересчёты после патча: `functions` — заново и с прежним результатом; потом
/// `vir_ssa` каждой функции по одной, и записи `executed` относятся к ней.
/// Возвращает, для каких функций исполнились `cfg`, `vir_low`, `vir_ssa`.
fn reexecuted_after(db: &mut Database, img: ImageInput, all: &[u64], patched: (u64, u8)) -> Reran {
    patch(db, patched.0, &[patched.1]).unwrap();

    // `functions` читает страницу и пересчитывается — но отдаёт прежний
    // список. Запросы по функциям от него не зависят.
    assert_eq!(functions(db, img), all);
    let executed = db.take_executed();
    assert_eq!(discovery_names(&executed), DISCOVERY, "{executed:?}");

    let mut reran = Reran::default();
    // Сначала `cfg`/`vir_low` каждой функции отдельно: с задачи 3b (B1)
    // `vir_ssa_raw(f)` через `call_purges(f)` → `stack_purge(g)` → `vir_low(g)`
    // тянет и подъём её вызываемых, и запись о `cfg(g)`/`vir_low(g)` легла
    // бы на `f`, а не на `g`. Чужая зависимость `cfg` одна — `is_noreturn`
    // вызываемых (неподвижная точка над образом, `cfg` при этом
    // пересчитывается, только если ответ сменился); их пересчёты по
    // функциям читаются честно только так.
    for &entry in all {
        vir_low(db, img, Function::new(db, entry));
        for e in db.take_executed() {
            match name(&e) {
                "cfg" => reran.cfg.push(entry),
                "vir_low" => reran.vir_low.push(entry),
                // `cfg` спрашивает `is_noreturn` своих вызываемых: неподвижная
                // точка над образом пересчитывается на патче (и откатывается
                // по дате, если набор не изменился).
                "noreturn_functions" | "handler_ranges" | "is_noreturn" | "functions"
                | "discovery_split" | "hole_functions" => {}
                other => panic!("{other} re-executed for {entry:#x} on the way to vir_low"),
            }
        }
    }
    for &entry in all {
        vir_ssa(db, img, Function::new(db, entry));
        for e in db.take_executed() {
            match name(&e) {
                "vir_ssa_raw" => reran.vir_ssa_raw.push(entry),
                "vir_ssa" => reran.vir_ssa.push(entry),
                // Таблица снятий (задача 3b): пересчитывается у функций,
                // чей `vir_low` заново, и у вызывающих патченной функции —
                // через `stack_effect` — и откатывается по дате, если снятие
                // не изменилось. Снятие наследуется по хвостам — через
                // `own_exits` звеньев (tail-stops), с тем же откатом по дате.
                "call_purges" | "stack_effect" | "own_exits" => {}
                // CS-3: SSA декомпиляции спрашивает полные сводки вызываемых
                // (L1) там, где сохранение меняет SSA; сводка — по локальным
                // итогам и графу вызовов, и откатывается по дате, если не
                // изменилась (раннее отсечение — `vir_ssa_raw` ниже судит
                // `assert_within`). Компоненты графа вызовов берут и хвосты —
                // прямые переходы на входы функций (`jump_sites`, по CFG).
                "summary"
                | "local_facts"
                | "call_sites"
                | "jump_sites"
                | "call_graph"
                | "call_sccs"
                | "functions"
                | "discovery_split"
                | "hole_functions"
                | "noreturn_functions"
                | "noreturn_calls"
                | "handler_ranges"
                | "is_noreturn"
                | "region_plausibility" => {}
                other => panic!("{other} re-executed for {entry:#x}"),
            }
        }
    }
    reran
}

#[derive(Default)]
struct Reran {
    cfg: Vec<u64>,
    vir_low: Vec<u64>,
    vir_ssa_raw: Vec<u64>,
    vir_ssa: Vec<u64>,
}

impl Reran {
    /// Ни одна функция вне `affected` не пересчитана, `entry` — пересчитана
    /// целиком, и каждый пересчёт тянет за собой нижние: `vir_ssa` заново
    /// только там, где заново `vir_ssa_raw`, тот — где заново `vir_low`, тот
    /// — только там, где заново `cfg`. CS-3: SSA декомпиляции читает полные
    /// сводки вызываемых, и `vir_ssa_raw` вправе исполниться заново у
    /// вызывающих патченной функции (`callers`, транзитивно; дизайн CS §8 —
    /// «её SCC и вызывающие»), не только у читателей страницы.
    fn assert_within(&self, affected: &[u64], callers: &[u64], entry: u64) {
        for (what, set) in [
            ("cfg", &self.cfg),
            ("vir_low", &self.vir_low),
            ("vir_ssa_raw", &self.vir_ssa_raw),
            ("vir_ssa", &self.vir_ssa),
        ] {
            let allowed = |e: &u64| {
                affected.contains(e) || (what.starts_with("vir_ssa") && callers.contains(e))
            };
            let strangers: Vec<u64> = set.iter().copied().filter(|e| !allowed(e)).collect();
            assert!(strangers.is_empty(), "{what} re-executed off the page: {strangers:x?}");
            assert!(set.contains(&entry), "{what} not re-executed for {entry:#x}");
        }
        assert!(
            self.vir_ssa.iter().all(|e| self.vir_ssa_raw.contains(e)),
            "{:x?} ⊄ {:x?}",
            self.vir_ssa,
            self.vir_ssa_raw
        );
        assert!(
            self.vir_ssa_raw.iter().all(|e| self.vir_low.contains(e) || callers.contains(e)),
            "{:x?} ⊄ {:x?}",
            self.vir_ssa_raw,
            self.vir_low
        );
        assert!(
            self.vir_low.iter().all(|e| self.cfg.contains(e)),
            "{:x?} ⊄ {:x?}",
            self.vir_low,
            self.cfg
        );
    }
}

/// Вызывающие функции `entry` по графу вызовов — транзитивно.
fn transitive_callers(db: &Database, img: ImageInput, entry: u64) -> Vec<u64> {
    let graph = vect_db::call_graph(db, img);
    let mut seen = vec![entry];
    let mut i = 0;
    while i < seen.len() {
        for &c in graph.callers.get(&seen[i]).map_or(&[][..], Vec::as_slice) {
            if !seen.contains(&c) {
                seen.push(c);
            }
        }
        i += 1;
    }
    seen
}

#[test]
fn patching_one_byte_reexecutes_ssa_only_for_the_functions_that_read_that_page() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    let all: Vec<u64> = functions(&db, img).clone();
    for &entry in &all {
        vir_ssa(&db, img, Function::new(&db, entry));
    }
    db.take_executed();

    let target = choose_target(&file, &db, img, &all);
    let f = Function::new(&db, target.entry);
    let graph_before = cfg(&db, img, f).clone();
    let ssa_before: Option<SsaFunc> = vir_ssa(&db, img, f).as_ref().ok().cloned();
    assert!(ssa_before.is_some(), "{:#x} has no SSA", target.entry);

    // Кто читал патченную страницу: блоки на ней, и `bytes_at` в `recover_cfg`
    // — таблица переходов в `.text` лежит вне блоков, но salsa зависит от
    // той страницы. Нахлёст предыдущей страницы — та же копия байтов.
    // Проба ImageBase (`MZ`) по `value_ref` в коде страницы не читает.
    let owned: Vec<(u64, u64)> =
        db.pages().pages_covering(target.addr).map(|p| (p.start(&db), p.end(&db))).collect();
    assert!(!owned.is_empty() && owned.len() <= 2, "{owned:x?}");
    let owned_starts: Vec<u64> = owned.iter().map(|&(lo, _)| lo).collect();
    let touches = |entry: u64, lo: u64, hi: u64| {
        cfg(&db, img, Function::new(&db, entry)).blocks().any(|(_, b)| b.start < hi && lo < b.end)
    };
    let reads_page = |entry: u64| {
        cfg_reads(&db, img, entry).iter().any(|&(a, n)| page_dep(&db, img, a, n, &owned_starts))
    };
    let affected: Vec<u64> = all
        .iter()
        .copied()
        .filter(|&e| owned.iter().any(|&(lo, hi)| touches(e, lo, hi)) || reads_page(e))
        .collect();
    assert!(affected.contains(&target.entry));
    assert!(affected.len() > 1, "a page with a single function measures nothing");
    assert!(affected.len() < all.len(), "a random function off the page must not rerun");

    // Первый патч: `cfg` и `vir_low` читателей страницы пересчитаны и
    // откачены по дате — `vir_ssa` заново только у `f`, чей `vir_low`
    // изменился. Уже при первом патче: байты страницы `MEDIUM` с рождения, и
    // отказ salsa откатывать значение, ставшее менее долговечным, не срабатывает.
    let callers = transitive_callers(&db, img, target.entry);
    let first = reexecuted_after(&mut db, img, &all, (target.addr, target.byte));
    first.assert_within(&affected, &callers, target.entry);
    assert_eq!(first.vir_ssa, [target.entry], "vir_ssa re-executed beyond the patched function");
    assert_ne!(
        vir_ssa(&db, img, Function::new(&db, target.entry)).as_ref().ok(),
        ssa_before.as_ref()
    );

    // Второй патч той же страницы (обратно) — та же картина.
    let second = reexecuted_after(&mut db, img, &all, (target.addr, target.byte ^ 0x01));
    second.assert_within(&affected, &callers, target.entry);
    assert_eq!(second.vir_ssa, [target.entry], "vir_ssa re-executed beyond the patched function");
    assert_eq!(second.cfg, first.cfg);

    eprintln!(
        "patch at {:#x} in {:#x}: {} functions, {} on the page(s); re-executed cfg / vir_low / vir_ssa: first {} / {} / {}, second {} / {} / {}",
        target.addr,
        target.entry,
        all.len(),
        affected.len(),
        first.cfg.len(),
        first.vir_low.len(),
        first.vir_ssa.len(),
        second.cfg.len(),
        second.vir_low.len(),
        second.vir_ssa.len(),
    );

    // Сам `f`: после первого патча граф тот же, SSA другая; после второго
    // — прежняя. Ручка — заново: прежняя жила заёмом базы, который патч прервал.
    let f = Function::new(&db, target.entry);
    assert_eq!(cfg(&db, img, f), &graph_before);
    assert_eq!(vir_ssa(&db, img, f).as_ref().ok(), ssa_before.as_ref());
}

#[test]
fn patching_the_first_bytes_of_a_page_updates_the_previous_pages_halo() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    let image = img.parsed(&db).clone();
    let code: Vec<_> = image.sections().iter().filter(|s| s.executable).collect();
    // Вторая страница первой секции — и первая страница каждой следующей
    // исполняемой секции, примыкающей к предыдущей: нахлёст последней
    // страницы `.text` хранит первые байты `fothk`.
    let mut starts = vec![code[0].start + PAGE];
    starts
        .extend(code[1..].iter().map(|s| s.start).filter(|&a| db.pages().page_at(a - 1).is_some()));
    assert!(starts.len() >= 2, "{starts:x?}");
    for start in starts {
        let page = db.pages().page_at(start).unwrap();
        let prev = db.pages().page_at(start - 1).unwrap();
        assert_eq!(page.start(&db), start);
        let addr = start + 3;
        assert!(prev.start(&db) + prev.bytes(&db).len() as u64 > addr, "{start:#x}");
        let byte = !byte_at(&db, img, addr);

        patch(&mut db, addr, &[byte]).unwrap();

        let src = PageSource::new(&db, img);
        let window = src.bytes_at(start - 2, 8).unwrap();
        assert_eq!(window[5], byte, "{start:#x}: {window:x?}");
        assert_eq!(src.bytes_at(addr, 1).unwrap()[0], byte);
        // Всё остальное на обеих страницах — как в образе.
        for a in prev.start(&db)..page.end(&db) {
            let expected = if a == addr { byte } else { image.bytes_at(a, 1).unwrap()[0] };
            assert_eq!(src.bytes_at(a, 1).unwrap()[0], expected, "{a:#x}");
        }
    }
}

#[test]
fn a_patch_outside_code_or_across_a_page_is_an_error() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    let image = img.parsed(&db).clone();
    let before_the_image = image.base() - 1;
    assert_eq!(patch(&mut db, before_the_image, &[0]), Err(PatchError::NotCode(before_the_image)));
    let data = image.sections().iter().find(|s| !s.executable).unwrap().start;
    assert_eq!(patch(&mut db, data, &[0]), Err(PatchError::NotCode(data)));

    let text = image.sections().iter().find(|s| s.executable).unwrap();
    let page = db.pages().page_at(text.start).unwrap();
    let last = page.end(&db) - 1;
    assert_eq!(patch(&mut db, last, &[0, 0]), Err(PatchError::CrossesPage(last, 2)));
    assert_eq!(patch(&mut db, last, &[0]), Ok(()));
    assert_eq!(byte_at(&db, img, last), 0);
}

#[test]
fn after_a_patch_the_page_is_low_durability_and_the_rest_stay_high() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    function_bounds(&db, img);
    let all = functions(&db, img).clone();
    db.take_executed();

    let addr = all[0] + 1;
    let byte = !byte_at(&db, img, addr);
    patch(&mut db, addr, &[byte]).unwrap();

    // `function_bounds` зависит только от `ImageInput.parsed` (HIGH) и после
    // патча страницы не пересчитывается; `functions` читал страницу — да.
    functions(&db, img);
    function_bounds(&db, img);
    let executed = db.take_executed();
    assert_eq!(discovery_names(&executed), DISCOVERY, "{executed:?}");
}

/// Патч, который ничего не меняет — те же байты или пустой, — сеттер не
/// зовёт: ревизия не растёт, и после него ни один запрос не исполняется
/// заново — даже `functions`, который иначе пересчитывается после любого
/// патча.
#[test]
fn a_patch_that_changes_nothing_reexecutes_nothing() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    let all = functions(&db, img).clone();
    for &entry in &all {
        vir_ssa(&db, img, Function::new(&db, entry));
    }
    db.take_executed();

    let addr = all[0] + 1;
    let same = byte_at(&db, img, addr);
    assert_eq!(patch(&mut db, addr, &[same]), Ok(()));
    assert_eq!(patch(&mut db, addr, &[]), Ok(()));
    functions(&db, img);
    for &entry in &all {
        vir_ssa(&db, img, Function::new(&db, entry));
    }
    assert_eq!(db.take_executed(), Vec::<String>::new());

    // Тот же патч, что и в образе, но по адресу не в коде, — всё равно ошибка.
    let data = img.parsed(&db).sections().iter().find(|s| !s.executable).unwrap().start;
    assert_eq!(patch(&mut db, data, &[]), Err(PatchError::NotCode(data)));

    // А настоящий патч по тому же адресу — меняет: короткое замыкание не
    // спутало «те же байты» с «любые байты».
    assert_eq!(patch(&mut db, addr, &[!same]), Ok(()));
    assert_eq!(byte_at(&db, img, addr), !same);
    functions(&db, img);
    let executed = db.take_executed();
    assert_eq!(discovery_names(&executed), DISCOVERY, "{executed:?}");
}

/// `bytes_at` во время `recover_cfg`: те же вызовы, что записывает salsa.
struct TraceSrc<'a> {
    inner: PageSource<'a>,
    reads: RefCell<Vec<(u64, usize)>>,
}

impl CodeSource for TraceSrc<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.reads.borrow_mut().push((addr, len));
        self.inner.bytes_at(addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.inner.is_executable(addr)
    }
}

/// Зависимость `cfg` от страницы: `PageSource` читает `page.bytes` только
/// если окно целиком или краем лежит в исполняемой секции и `locate(addr)`
/// нашёл владельца. Длина > HALO+1 и нулевая — `None` без страницы.
fn page_dep(db: &Database, img: ImageInput, addr: u64, len: usize, owned_starts: &[u64]) -> bool {
    if len == 0 || len > HALO + 1 {
        return false;
    }
    let Some(last) = addr.checked_add(len as u64 - 1) else {
        return false;
    };
    let image = img.parsed(db);
    if !image.is_executable(addr) && !image.is_executable(last) {
        return false;
    }
    db.pages().page_at(addr).is_some_and(|p| owned_starts.contains(&p.start(db)))
}

fn cfg_reads(db: &Database, img: ImageInput, entry: u64) -> Vec<(u64, usize)> {
    let src = TraceSrc { inner: PageSource::new(db, img), reads: RefCell::new(Vec::new()) };
    let limit = function_bounds(db, img).iter().find(|(b, _)| *b == entry).map(|(_, e)| *e);
    let dis = disassembler(img.parsed(db).bits());
    let _ = recover_cfg(&src, &dis, entry, limit);
    src.reads.into_inner()
}
