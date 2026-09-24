//! Запросы — по одному на анализ (спек §5).
//!
//! Каждый — строчка: вытянуть вход, позвать ядро. Ядра не знают о salsa, а
//! запросы не знают об x86: всё, что здесь есть от архитектуры, — `bits`
//! образа, по которому создаются дизассемблер и лифтер.
//!
//! Все запросы — `returns(ref)`: результаты крупные, а потребители читают их,
//! не владея. Салса откатывает дату результата, когда пересчёт дал равное
//! значение, — для этого у каждого результата есть `PartialEq`.
//!
//! Запросы по функции берут `img` явно, а не из базы: у базы может быть
//! несколько образов (стадия D), и ключ запроса обязан уметь это уже сейчас.
//!
//! Единственная межпроцедурная зависимость (B1, задача 3b): SSA функции
//! зависит от Low её прямых вызываемых — через [`call_purges`] →
//! [`stack_purge`] → `vir_low(цель)`. Цикла нет и при рекурсии: Low
//! функции не зависит ни от кого, кроме её собственных страниц и CFG.

use rustc_hash::FxHashMap;
use vect_analysis::oracle2::ImageMap;
use vect_analysis::{
    LiftedFunc, SsaBuildError, build_ssa_with_purges, discover_functions_cancellable,
    lift_function, recover_cfg, run_passes, stack_purge as purge_of,
};
use vect_disasm::Disassembler;
use vect_ir::{Cfg, OpCode, Space, SsaFunc};
use vect_lift::x86::X86Lifter;

use crate::{Db, ImageInput, PageSource};

/// Функция — интернированный адрес входа: два `Function::new` с одним
/// `entry` дают одну и ту же ручку, и запросы по ней делят один кэш.
///
/// `'db` — как у всякой интернированной структуры salsa: ручка живёт, пока
/// жив заём базы, и в новой ревизии её создают заново (`new` по тому же
/// адресу — дёшево). Значение, интернированное вне запроса, salsa не
/// освобождает никогда; внутри запроса — наследует его длительность.
#[salsa::interned(debug)]
pub struct Function<'db> {
    #[returns(copy)]
    pub entry: u64,
}

/// Дизассемблер для образа с `bits` разрядами. Не запрос: он хранит только
/// `bits`, и создать его дешевле, чем найти в кэше.
///
/// `expect` безопасен: `bits` приходит из разобранного `Image::bits`, а тот
/// отдаёт только 32 или 64 — оба принимает `Disassembler::new`.
pub fn disassembler(bits: u32) -> Disassembler {
    Disassembler::new(bits).expect("a parsed image is 32- or 64-bit")
}

/// Границы функций из `.pdata`: `(start, end)` в порядке образа. У
/// 32-битного образа `.pdata` нет — список пуст.
///
/// Запись, заходящая за начало следующей, кончается на нём
/// ([`vect_analysis::clamp_overlapping_bounds`]): это предел обхода и в
/// обнаружении, и в [`cfg`]. На корректной `.pdata` — те же пары, что у
/// `Image::function_bounds` (он отдаёт записи как объявлены).
#[salsa::tracked(returns(ref))]
pub fn function_bounds(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let declared: Vec<(u64, u64)> =
        img.parsed(db).function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    vect_analysis::clamp_overlapping_bounds(&declared)
}

/// Память образа для оракула 2: секции как сегменты машины, один раз на
/// образ. Читает только `ImageInput.parsed` — байты как в файле, патчей
/// не замечает: патч меняет код, который исполнитель получает через
/// `vir_low`, а не читает из памяти; функция, читающая собственные байты,
/// увидела бы непатченные — и на живой, и на свежей базе одинаково.
#[salsa::tracked(returns(ref))]
pub fn image_map(db: &dyn Db, img: ImageInput) -> ImageMap {
    ImageMap::from(&**img.parsed(db))
}

/// Найденные функции: `discover_functions` над страницами, с теми же
/// семенами, что у `vect-cli` — адреса экспортов и точка входа.
#[salsa::tracked(returns(ref))]
pub fn functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let image = img.parsed(db);
    let mut seeds: Vec<u64> = image.exports_slice().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    // C3: семена из таблиц загрузчика. `GuardCFFunctionTable` перечисляет
    // все функции с взятым адресом (обычно 600–1000 записей на средний
    // MSVC-бинарь). TLS-callbacks, SafeSEH и __try/__finally funclet-ы
    // читает `rdex::pe_seeds` через `Image::seed_entries()`;
    // discover_functions дедуп берёт на себя. Точки возобновления
    // (EH-continuation, long-jump-targets, отделённые сегменты C++ EH) —
    // не начала функций (R7, расхождения 1–2): не сеются
    // (`SeedKind::starts_a_function`). Код за ними обход находит сам — это
    // продолжение функции, куда управление приходит и обычным путём.
    let loader_seeds = || image.seed_entries().iter().filter(|s| s.kind.starts_a_function());
    seeds.extend(loader_seeds().map(|s| s.addr));
    // C4: начала функций из `.pdata` — но НЕ фрагменты с `UNW_FLAG_CHAININFO`
    // (их семя дало бы отдельную функцию вместо продолжения родителя).
    // `discover_functions` больше не авто-сеет из `bounds`, поэтому этот
    // extend теперь обязателен. R7 расхождение 4: `BeginAddress` внутри
    // `int3`-заполнителя сеется с первого байта после него, запись из одного
    // заполнителя — не сеется вовсе (`pdata_start`, правило rdex); границы
    // остаются как объявлены.
    seeds.extend(image.function_bounds_slice().iter().filter(|b| b.parent.is_none()).filter_map(
        |b| {
            let len = usize::try_from((b.end - b.start).min(PDATA_START_WINDOW)).ok()?;
            let rva = b.start.checked_sub(image.base())?;
            match image.bytes_at(b.start, len) {
                Some(code) => pdata_start(code, rva, b.end - b.start, image.bits())
                    .map(|offset| b.start + offset),
                None => Some(b.start),
            }
        },
    ));
    // B9b: пользовательские семена «Make function here». В исполняемых
    // секциях (defense-in-depth: битый `.vectre` не должен уронить
    // discovery на чтении данных); дедуп берёт на себя `discover_functions`.
    seeds.extend(img.user_seeds(db).iter().copied().filter(|&addr| image.is_executable(addr)));
    // ANA-5: семена-эвристики (слоты таблиц указателей) — только через
    // проверку кода в discovery, если адреса нет ни в одном доверенном
    // источнике выше.
    let mut checked: Vec<u64> =
        loader_seeds().filter(|s| s.kind.needs_code_check()).map(|s| s.addr).collect();
    if !checked.is_empty() {
        // `seed_entries` без дублей по адресу, так что адрес семени-эвристики
        // встречается в `seeds` ещё раз, только если его назвал доверенный
        // источник (экспорт, вход, `.pdata`, пользователь).
        checked.sort_unstable();
        let mut hits: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for a in seeds.iter().filter(|a| checked.binary_search(a).is_ok()) {
            *hits.entry(*a).or_default() += 1;
        }
        checked.retain(|a| hits.get(a).copied().unwrap_or(0) <= 1);
        checked.dedup();
    }
    let dis = disassembler(image.bits());
    let found = discover_functions_cancellable(
        &PageSource::new(db, img),
        &dis,
        &seeds,
        &checked,
        function_bounds(db, img),
    );
    match found {
        Ok(found) => found,
        // UI-C-14: отмена обнаружения — отмена запроса в понятиях salsa.
        // Раскрутка с `salsa::Cancelled` в грузе: memo не пишется (следующий
        // вызов посчитает заново и целиком), а `catch_cancelled` у
        // вызывающего ловит ровно её — как отмену ревизии.
        Err(vect_analysis::DiscoveryCancelled) => {
            std::panic::resume_unwind(Box::new(salsa::Cancelled::Local))
        }
    }
}

/// Сколько байт записи `.pdata` [`pdata_start`] смотрит: заполнитель у rdex
/// — не длиннее 64 байт (`MAX_PDATA_FILLER_RUN`), а запись длиннее окна из
/// одного заполнителя не бывает (у rdex самая длинная такая — 8 байт на
/// Chromium x64). Окно ограничивает и цену враждебной `.pdata`.
const PDATA_START_WINDOW: u64 = 256;

/// Потолок серии `int3` в начале записи (`MAX_PDATA_FILLER_RUN` rdex).
const MAX_PDATA_FILLER_RUN: usize = 64;

/// Выравнивание, до которого компоновщик добивает `int3` между функциями.
const FILLER_ALIGNMENT: u64 = 16;

/// Где начинается код первичной записи `.pdata` (R7, расхождение 4) —
/// смещение от `BeginAddress`, или `None`, если запись от начала до конца —
/// заполнитель и функции в ней нет. Правило rdex
/// (`function_map::discovery::pdata_start`, задача PAD), в фасаде его нет —
/// здесь та же проверка байт; тест сверяет ответ с картой rdex:
///
/// - первый байт не `int3` → `Some(0)`;
/// - серия `int3` (не длиннее [`MAX_PDATA_FILLER_RUN`]) до конца записи —
///   `None`; упёрлась в потолок — `Some(0)` (не заполнитель);
/// - за серией только `nop`/`int3` до конца записи — `None`;
/// - серия кончается на границе 16 байт, выровненной строже, чем
///   `BeginAddress` (`trailing_zeros` по RVA), — начало после неё;
///   иначе `int3` — настоящая первая инструкция (`DbgBreakPoint` ntdll:
///   `int3; ret` по границе 16) → `Some(0)`.
///
/// `code` — байты записи с `BeginAddress`, не больше окна; `len` — длина
/// записи по таблице; `rva` — RVA `BeginAddress`. Запись длиннее окна,
/// которую окно не покрыло, считается кодом (как у rdex запись, на которую
/// не хватило бюджета).
fn pdata_start(code: &[u8], rva: u64, len: u64, bits: u32) -> Option<u64> {
    const INT3: u8 = 0xCC;
    if code.first() != Some(&INT3) {
        return Some(0);
    }
    let ceiling = code.len().min(MAX_PDATA_FILLER_RUN);
    let run = code[..ceiling].iter().take_while(|&&b| b == INT3).count();
    if run as u64 == len {
        return None;
    }
    match code.get(run) {
        None | Some(&INT3) => return Some(0),
        Some(_) => {}
    }
    if code.len() as u64 == len {
        let mut decoder = iced_x86::Decoder::with_ip(
            bits,
            &code[run..],
            rva + run as u64,
            iced_x86::DecoderOptions::NONE,
        );
        let mut filler = true;
        while decoder.can_decode() {
            let insn = decoder.decode();
            if insn.is_invalid()
                || !matches!(insn.mnemonic(), iced_x86::Mnemonic::Int3 | iced_x86::Mnemonic::Nop)
            {
                filler = false;
                break;
            }
        }
        // Инструкция, вылезшая за конец записи, — `can_decode` кончился
        // посреди неё: iced отдаёт её как `is_invalid`, и это «код».
        if filler {
            return None;
        }
    }
    let at = rva + run as u64;
    if at.is_multiple_of(FILLER_ALIGNMENT) && at.trailing_zeros() > rva.trailing_zeros() {
        Some(run as u64)
    } else {
        Some(0)
    }
}

/// Выполнить `f` с флагом отмены обнаружения функций на этом потоке
/// (UI-C-14). Пока `f` идёт, поднятый `flag` прерывает [`functions`] —
/// и всё, что его спрашивает, — раскруткой с `salsa::Cancelled`: частичный
/// список не запоминается, [`crate::catch_cancelled`] вокруг вызова даёт
/// `None`, а следующий вызов без поднятого флага считает список заново и
/// целиком. Флаг снимается с потока и при выходе раскруткой.
pub fn with_discovery_cancel<T>(
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    f: impl FnOnce() -> T,
) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            vect_analysis::clear_cancel();
        }
    }
    vect_analysis::install_cancel(flag);
    let _clear = Clear;
    f()
}

/// [`function_bounds`] по возрастанию начала, по одной записи на начало —
/// первой в порядке образа (как у прежнего линейного `find`). У PE `.pdata`
/// уже отсортирован, а у дампа границы модулей идут в порядке списка
/// модулей, поэтому сортировка своя. Поиск конца функции в [`cfg`] —
/// бинарный, а не проход по всей таблице на каждую функцию.
#[salsa::tracked(returns(ref))]
pub fn bounds_by_start(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let mut v = function_bounds(db, img).clone();
    // Устойчивая сортировка: среди равных начал первой остаётся запись,
    // что стояла первой в образе.
    v.sort_by_key(|&(start, _)| start);
    v.dedup_by_key(|&mut (start, _)| start);
    v
}

/// CFG функции `f`; предел — её конец по `.pdata`, если он там есть.
#[salsa::tracked(returns(ref))]
pub fn cfg<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Cfg {
    let entry = f.entry(db);
    let by_start = bounds_by_start(db, img);
    let limit = by_start.binary_search_by_key(&entry, |&(b, _)| b).ok().map(|i| by_start[i].1);
    let dis = disassembler(img.parsed(db).bits());
    recover_cfg(&PageSource::new(db, img), &dis, entry, limit)
}

/// VIR-Low функции `f`: подъём каждого блока её CFG.
#[salsa::tracked(returns(ref))]
pub fn vir_low<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> LiftedFunc {
    let bits = img.parsed(db).bits();
    let dis = disassembler(bits);
    lift_function(&PageSource::new(db, img), &dis, cfg(db, img, f), &X86Lifter::new(bits))
}

/// `ret imm` функции `f` по её Low: `imm`, если все её `Return` согласны,
/// `Some(0)` у простого `ret`, `None` — нет `Return` или они расходятся
/// ([`vect_analysis::stack_purge`]).
#[salsa::tracked(returns(copy))]
pub fn stack_purge<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Option<u32> {
    purge_of(vir_low(db, img, f))
}

/// Снятия аргументов вызываемыми по точкам вызова `f`: адрес `Call` с
/// константной целью из `functions` → [`stack_purge`] цели. Нули не
/// хранятся — таблица без записи и означает «только адрес возврата», и
/// у функции, все вызываемые которой `cdecl`, она пуста, как у x64 вообще.
/// Цель, которой нет среди `functions`, пропускается: у неё нет CFG, и
/// спрашивать её Low значило бы поднимать что попало.
#[salsa::tracked(returns(ref))]
pub fn call_purges<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FxHashMap<u64, u32> {
    let found = functions(db, img);
    let low = vir_low(db, img, f);
    let mut purges = FxHashMap::default();
    for (id, op) in low.ir.ops() {
        if op.code != OpCode::Call {
            continue;
        }
        let Some(target) = op.inputs.first().filter(|t| t.space == Space::Const) else { continue };
        if found.binary_search(&target.offset).is_err() {
            continue;
        }
        let purge = stack_purge(db, img, Function::new(db, target.offset)).unwrap_or(0);
        if purge != 0 {
            purges.insert(low.ir.addr_of(id), purge);
        }
    }
    purges
}

/// SSA функции `f` как её построил построитель — до проходов. `Err` —
/// законный результат запроса: функция, поднятая не целиком, не имеет SSA,
/// и это факт о ней, а не сбой.
///
/// Отдельный запрос, а не шаг внутри [`vir_ssa`]: переписи SSA нужны версии
/// на выходах блоков до проходов (рулинг R11), а `vectre ssa --raw`
/// печатает именно это.
///
/// Строится с таблицей [`call_purges`]: за вызовом stdcall-вызываемого SP
/// двигается на адрес возврата и его аргументы, и всё, что функция читает
/// из кадра после вызова, читается с верным смещением.
#[salsa::tracked(returns(ref))]
pub fn vir_ssa_raw<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let layout = X86Lifter::new(img.parsed(db).bits()).layout();
    build_ssa_with_purges(vir_low(db, img, f), cfg(db, img, f), &layout, call_purges(db, img, f))
}

/// SSA функции `f` после проходов (§6): копия [`vir_ssa_raw`] с прогнанными
/// проходами. Карта переименования из `run_passes` здесь никому не нужна.
#[salsa::tracked(returns(ref))]
pub fn vir_ssa<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let mut ssa = vir_ssa_raw(db, img, f).clone()?;
    run_passes(&mut ssa);
    Ok(ssa)
}

#[cfg(test)]
mod tests {
    use super::pdata_start;

    /// Таблица случаев rdex (`function_map` тест задачи PAD): запись
    /// `(RVA, байты)` → начало кода. `code` — все байты записи.
    fn start(rva: u64, code: &[u8]) -> Option<u64> {
        pdata_start(code, rva, code.len() as u64, 64)
    }

    #[test]
    fn a_pdata_begin_in_int3_filler_moves_to_the_code_after_it() {
        // Chromium x64: четыре `int3` до границы 16, затем `call rel32; ret`.
        assert_eq!(start(0x101c, &[0xCC, 0xCC, 0xCC, 0xCC, 0xE8, 0x5B, 0, 0, 0, 0xC3]), Some(4));
        // Не с `int3` — как в таблице.
        assert_eq!(start(0x1000, &[0x48, 0x83, 0xEC, 0x28, 0xC3]), Some(0));
    }

    #[test]
    fn an_entry_of_filler_alone_is_not_a_function() {
        assert_eq!(start(0x1040, &[0xCC; 8]), None);
        // Пять `int3`, `nop`, `66 90` — от начала до конца заполнитель.
        assert_eq!(start(0x10ac, &[0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x90, 0x66, 0x90]), None);
    }

    #[test]
    fn a_real_int3_first_instruction_stays() {
        // ntdll `DbgBreakPoint`: `int3; ret` по границе 16 — серия кончается
        // на `…1`, выровненном хуже начала.
        assert_eq!(start(0x1090, &[0xCC, 0xC3]), Some(0));
        // `int3; ret` по нечётному адресу: серия кончается не на границе 16.
        assert_eq!(start(0x10c1, &[0xCC, 0xC3]), Some(0));
        // Четыре `int3`, затем код по 8-байтной, но не 16-байтной границе.
        assert_eq!(
            start(
                0x10d4,
                &[0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x83, 0xEC, 0x28, 0xC3, 0xCC, 0xCC, 0xCC]
            ),
            Some(0)
        );
        // Серия длиннее потолка — не заполнитель.
        let mut long = vec![0xCC; 80];
        long.push(0xC3);
        assert_eq!(start(0x1000, &long), Some(0));
    }
}
