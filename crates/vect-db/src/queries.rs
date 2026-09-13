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

use vect_analysis::oracle2::ImageMap;
use vect_analysis::{
    LiftedFunc, SsaBuildError, build_ssa, discover_functions, lift_function, recover_cfg,
    run_passes,
};
use vect_disasm::Disassembler;
use vect_ir::{Cfg, SsaFunc};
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

/// Границы функций из `.pdata`: `(start, end)` по возрастанию, как их отдаёт
/// образ. У 32-битного образа `.pdata` нет — список пуст.
#[salsa::tracked(returns(ref))]
pub fn function_bounds(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    img.parsed(db).function_bounds().iter().map(|b| (b.start, b.end)).collect()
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
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    let dis = disassembler(image.bits());
    discover_functions(&PageSource::new(db, img), &dis, &seeds, function_bounds(db, img))
}

/// CFG функции `f`; предел — её конец по `.pdata`, если он там есть.
#[salsa::tracked(returns(ref))]
pub fn cfg<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Cfg {
    let entry = f.entry(db);
    let limit = function_bounds(db, img).iter().find(|(b, _)| *b == entry).map(|(_, e)| *e);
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

/// SSA функции `f` как её построил построитель — до проходов. `Err` —
/// законный результат запроса: функция, поднятая не целиком, не имеет SSA,
/// и это факт о ней, а не сбой.
///
/// Отдельный запрос, а не шаг внутри [`vir_ssa`]: переписи SSA нужны версии
/// на выходах блоков до проходов (рулинг R11), а `vectre ssa --raw`
/// печатает именно это.
#[salsa::tracked(returns(ref))]
pub fn vir_ssa_raw<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let layout = X86Lifter::new(img.parsed(db).bits()).layout();
    build_ssa(vir_low(db, img, f), cfg(db, img, f), &layout)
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
