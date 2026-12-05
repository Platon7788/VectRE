//! Оракул кадра: каждое «SP + k» из `frame` равно `STACK + k` при исполнении
//! SSA на 8 состояниях — по всем функциям корпуса из PDB. И перечень
//! `FrameUnbalanced` по бинарям: ожидание — только динамические кадры,
//! фрагменты `.pdata` и вызовы того, что не возвращается.

mod common;
use common::corpus::*;

use vect_analysis::oracle2::{FUEL, STACK, seed_machine};
use vect_db::queries::{Function, image_map, vir_low, vir_ssa};
use vect_db::{ImageInput, frame};
use vect_decomp::DiagnosticKind;
use vect_decomp::frame::{Rel, check_frame};
use vect_symbols::{PdbFunction, pdb_modules};
use vect_vir_interp::states::states;

const STATES: usize = 8;

/// Верхняя граница числа несбалансированных функций корпуса (модули корпуса,
/// не CRT) на бинарь. Заполняется замером; регресс — красный.
///
/// Ни одной записи здесь не соответствует ошибка `check_frame` (несовпадение
/// оракула с исполнением) — только диагностики `FrameUnbalanced`. Задача 3
/// насчитала 308 по 16 бинарям; задача 3b закрыла две из трёх причин —
/// снятие аргументов вызываемым (`ret N` у CRT `_allmul` и любого stdcall
/// теперь доходит до SSA через `call_purges`: `bits-x86-*`, `calls-x86-*`,
/// `structs-x86-Od` — по нулям) и указатель на слот в цикле (`rep movs`:
/// `Known(k) ⊔ Indexed(k) = Indexed(k)`, `lua-x64-Od` 3 → 1), а хвостовой
/// `jmp` с SP входа стал сбалансированным выходом. Остаток — 280 функций
/// по 9 бинарям, причины (замер задачи 3b, по первой диагностике функции):
///
/// 1. **`.pdata`-фрагменты** (x64 -O2): `function_bounds` считает каждую
///    запись `UNW_FLAG_CHAININFO` отдельной функцией (известная неточность
///    B0), и CFG обрывается на границе фрагмента — либо переходом в
///    соседний фрагмент *той же* функции по PDB с SP внутри кадра («SP у
///    хвостового перехода смещён»: `arrays-x64-O2` `fill_squares`/`sum`,
///    `goto-x64-O2` `find_pair`, `recursion-x64-O2` `ackermann`, `lua-x64-O2`
///    108), либо провалом на границе без выхода вовсе («нет выхода»,
///    `lua-x64-O2` 14).
/// 2. **Вызываемый не возвращается** (`luaD_throw`, `luaG_runerror`,
///    `luaX_syntaxerror`, `lexerror`, …): компилятор не восстанавливает SP
///    после `call`, которого не переживёт, и CFG либо кончается на `int3`
///    за ним («нет выхода»: `lua-x64-O2` 22, `lua-x86-O2` 19), либо
///    проваливается в блок, куда другой путь приходит с другим SP — φ по SP
///    сливает `Known(a)` и `Known(b)` в `Lost`, и все доступы за ней
///    «потеряны» (`lua-x86-O2` 38, `lua-x86-Od` 43, `lua-x64-O2` 3). Нужен
///    межпроцедурный факт «не возвращается» — вне этой стадии.
/// 3. **Настоящие динамические кадры**: `and esp, -8` под `double`
///    (`lua-x86-O2` `dumpFunction`, `str_pack`, …: 5), `sub` указателя на
///    регистр (`lua-x64-O2` `dumpSize`).
/// 4. **Косвенный хвост / таблица переходов** (`jmp [r10+rax*8]` у
///    `fptr-x64-*` `apply`/`apply_ptr`, диспетчер `luaV_execute`) — у
///    `BranchInd` цели нет, это не хвост и не `Return`: «нет выхода».
/// 5. **stdcall через таблицу импорта** (`call [FreeLibrary]`,
///    `FormatMessageA` — `CallInd`, цели в `functions` нет, снятие
///    неизвестно): `lua-x86-Od` `lsys_unloadlib`, `lua-x86-O2` `pusherror`,
///    `lookforfunc`, `os_exit` — единицы.
///
/// `check_frame` по-прежнему без единого расхождения на всём корпусе: модель
/// не называет неверных `Known`, только отказывается называть смещение там,
/// где его нет.
///
/// Перезамер задачи 5b (рулинг R13, исходящий аргумент вместо всего, что
/// попало в окно): ни одно число не сдвинулось. Так и должно быть —
/// `stack_args` и обрезка окна нулём не участвуют ни в `rel`, ни в балансе
/// выхода; ворота перемерены, чтобы это было проверено, а не предположено.
///
/// Задача 7 добавила в корпус `conv.c` и с ней **шестую причину, на этот раз
/// законную**: функция, которая сама не возвращает. `die`
/// (`__declspec(noreturn)`, тело кончается `jmp $`) не имеет ни `Return`, ни
/// хвостового перехода — балансировать нечего, и кадр честно говорит «в
/// функции нет выхода». По одной такой функции на каждый из шести
/// `conv-*`; `signature` при этом отвечает `noreturn == true` и совпадает с
/// флагом PDB.
///
/// Стадия G проводит рёбра CFG от `BranchInd` к слотам таблицы внутри
/// функции. Это не ложный дисбаланс кадра: `check_frame` по-прежнему 0
/// расхождений, выход у новых функций сбалансирован (`balanced == true`).
/// На `lua-x86-Od` диспетчер `luaV_execute` и `loadConstants` перестали
/// быть «нет выхода» — руки таблицы содержат `Return`. Три функции, чей
/// `switch` раньше обрывался на `jmp [table]`, теперь в CFG целиком, и
/// это та же причина 2 (вызываемый не возвращается), только впервые
/// видимая: `read_string` (`lexerror` в кейсах EOZ/`\\n`, две таблицы),
/// `simpleexp` (`check_condition` на `...`), `luaT_trybinTM`
/// (`luaG_opinterror`). `read_long_string` сменила «нет выхода» на Lost
/// по тем же `lexerror`. Net 46 → 47; лишняя относительно старого
/// потолка — `read_string`. Потолок 47, чтобы 48-я краснела.
///
/// Модель `noreturn` (`vect-analysis::noreturn`) закрыла причину 2 и
/// шестую: CFG кончает блок на вызове того, что не возвращается (импорт
/// `longjmp`/`exit`/… или функция, выведенная неподвижной точкой), и
/// функция без выхода, чьи блоки без преемников все кончаются таким
/// вызовом или вечным циклом, сбалансирована по пустоте. `conv-*` `die` —
/// 1 → 0; `lua-x64-O2` 154 → 133 (остаток — `.pdata`-фрагменты),
/// `lua-x86-O2` 71 → 17, `lua-x86-Od` 47 → 1.
///
/// Подъём `lahf`/`sahf` (MSVC x86: `lahf; test ah, 44h` после сравнения
/// x87/SSE) впервые пустил в ворота `luaH_newkey` и `pushline` — раньше
/// лифтер их отказывал. Их дисбаланс — прежняя причина «адрес получен из
/// SP, но смещение потеряно» (phi аргумента-указателя и адреса локальной на
/// стеке), `check_frame` — 0 расхождений: `lua-x86-O2` 17 → 19.
///
/// F30c, `frames-*` (`corpus/src/frames.c`): кадры больше страницы видны
/// целиком (проба alloca сдвигает `esp` в Low, `sub rsp, rax` — вычитание
/// константы). Остаток — `_alloca` переменного размера в `both` и
/// `dynamic`: ниже пробы `esp` правда динамический (`eax = n*4+…`), и
/// «смещение потеряно» там честно; `check_frame` — 0 расхождений. Под
/// `/Od` `_alloca` кадр держит `ebp`/`rbp`, и потерь нет; под `/O2`
/// `dynamic` и `two_pages` векторизованы в AVX-512 — Low отказан (пробел
/// лифтера), в ворота они не входят.
///
/// x87 (2026-11-15): лифтер поднимает пересылки double x87 и впервые пустил
/// в ворота функции, которые отказывал на `fld`/`fstp`. Их дисбаланс —
/// прежние причины «смещение потеряно»: выравнивание стека `and esp, -64`
/// (`float-x86-O2` main, `math_sqrt`, `luaO_pushvfstring`, `str_format`,
/// `pmain`) и указатель, шагающий по локальному буферу; `check_frame` — 0
/// расхождений: `float-x86-O2` 0 → 1, `lua-x86-O2` 19 → 23. Модель
/// выровненного кадра вернёт их вниз.
///
/// Выровненный кадр (2026-11-17, `frame::Realign`): результат `and esp, -N`
/// — нижняя граница выровненного SP, локальные под ним — слоты; оракул
/// сверяет их по формуле выровненного SP (`check_frame` — 0 расхождений).
/// `float-x86-O2` 1 → 0, `lua-x86-O2` 23 → 15 (остаток — указатель, который
/// φ или `cmov` берёт то из адреса локальной, то из параметра, и
/// невозвратные хвосты). Потолки, давно ниже прежних чисел, опущены до
/// замера: `lua-x64-O2` 133 → 5 (`.pdata`-фрагменты сшиты раньше),
/// `arrays-x64-O2`, `fptr-x64-*`, `goto-x64-O2`, `recursion-x64-O2`,
/// `lua-x64-Od`, `lua-x86-Od` → 0.
/// Выбор адреса и шаг по буферу (2026-11-18, `frame::choice`,
/// `frame::induction`): `lua-x86-O2` 15 → 9, `lua-x64-O2` 5 → 1 (остаток —
/// указатель, шагающий вниз, `dumpSize`, и сдвиг SP перед `ret`).
///
/// `frames-*-O2` 1 → 2: `dynamic` (`_alloca`, as in `-O1`) was refused whole
/// for one `pmulld` and had no frame to count.
const UNBALANCED_CEILING: &[(&str, usize)] = &[
    ("frames-x64-O1.exe", 2),
    ("frames-x64-O2.exe", 2),
    ("frames-x86-O1.exe", 1),
    ("frames-x86-O2.exe", 2),
    ("lua-x64-O2.exe", 1),
    ("lua-x86-O2.exe", 9),
];

fn ceiling_of(name: &str) -> usize {
    UNBALANCED_CEILING.iter().find(|(n, _)| *n == name).map_or(0, |(_, c)| *c)
}

/// Правда корпуса: `Procedure`-символы PDB из модулей `.obj` этого бинаря —
/// то же самое множество, что судит `corpus_gate` (без CRT).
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

#[test]
fn every_frame_relative_value_is_sp_plus_k_when_executed() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut ceiling_violations: Vec<String> = Vec::new();
    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let is_trap = name.starts_with("traps-");

        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let truth = corpus_truth(&exe, &pdb_bytes, base);
        assert!(!truth.is_empty(), "{}: no corpus procedures in the PDB", exe.display());

        let mut functions = 0usize;
        let mut checked_values = 0usize;
        let mut unbalanced: Vec<String> = Vec::new();

        for pf in &truth {
            let f = Function::new(&db, pf.addr);
            let fr = frame(&db, img, f);
            // Пустой `rel` — функция отказана (лифтер или построитель SSA),
            // и оракулу нечего сверять: не её отказ проверяют эти ворота.
            if fr.value.rel.is_empty() {
                continue;
            }
            functions += 1;

            let ssa = vir_ssa(&db, img, f).as_ref().expect("непустой rel — SSA построена");
            let lifted = vir_low(&db, img, f);
            for st in &states()[..STATES] {
                let mut m = seed_machine(st, bits, Some(image_map(&db, img)));
                let (_, values) = m.run_ssa_values(ssa, lifted.entry, lifted.end, FUEL);
                checked_values += fr
                    .value
                    .rel
                    .iter()
                    .zip(values.iter())
                    .filter(|(r, v)| matches!(r, Rel::Known(_)) && v.is_some())
                    .count();
                let bad = check_frame(&fr.value, &values, STACK, bits);
                assert!(bad.is_empty(), "{name} {:#x}: {bad:?}", pf.addr);
            }

            let reasons: Vec<&str> = fr
                .diagnostics
                .iter()
                .filter(|d| d.kind == DiagnosticKind::FrameUnbalanced)
                .map(|d| d.message.as_str())
                .collect();
            if !reasons.is_empty() {
                unbalanced.push(format!("{} ({:#x}): {reasons:?}", pf.name, pf.addr));
            }
        }

        eprintln!(
            "{name}: functions {functions}, checked values {checked_values}, unbalanced {}: {unbalanced:?}",
            unbalanced.len()
        );
        if !is_trap {
            let ceiling = ceiling_of(&name);
            if unbalanced.len() > ceiling {
                ceiling_violations.push(format!(
                    "{name}: {} unbalanced > ceiling {ceiling}: {unbalanced:?}",
                    unbalanced.len()
                ));
            }
        }
    }
    assert!(ceiling_violations.is_empty(), "{ceiling_violations:#?}");
}
