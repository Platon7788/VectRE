//! Определённость чтений в напечатанном C (CS-0, C-01): каждое чтение
//! локальной переменной или слота кадра должно быть определено на **всех**
//! путях от входа функции.
//!
//! Проверка идёт по самому тексту, который отдаёт печать, а не по High:
//! разбор подмножества C, которое печатает [`crate::emit_c`] (оператор на
//! строке, блоки `if`/`while`/`do`/`for`/`switch`, метки и `goto`), граф
//! потока C из этого дерева и прямой анализ «определено на всех путях»
//! (пересечение по предшественникам — правило definite assignment). Так
//! проверка — независимый свидетель печати: то, что прочитал бы компилятор,
//! а не то, что печать собиралась напечатать.
//!
//! Определения: параметры, объявления с инициализатором
//! (`uint32_t s4 = a0;`, `uint64_t v7 = __vect_fs_base();`), присваивание
//! `x = …;` (после чтений правой части); массив кадра, чей адрес
//! `&__vect_frame_…[d]` — прямой аргумент вызова, который сам есть весь
//! оператор (пометка печати `/* may be written by callee */`; не под `&&`,
//! `||`, `?:`), — его байты `[d, top)` после этого оператора, где `top` —
//! верх кадра из объявления массива ([`FRAME_TOP`]), и только если массив
//! его покрывает: вызываемый пишет в тот же объект C или не пишет ничего,
//! и тогда исходная программа читает те же неопределённые байты (байты ниже
//! `d`, за `top` и соседний массив так не определяются). Чтение — любое имя
//! объявленной локальной или параметра в выражении, кроме поля после
//! `->`/`.`.
//! Недостижимый код (после `return`/`goto` без метки) не судится. Анализ
//! не различает коррелированные ветви: чтение, определённое только при
//! совпадении условий двух `if`, — «может быть неопределённым», как и у
//! компилятора (`-Wsometimes-uninitialized`).
//!
//! Строка, которую разбор не понимает, — не «всё хорошо», а
//! [`CheckSkip::Unparsed`]: печать и проверка обязаны совпадать по
//! грамматике, расхождение видно сразу (ворота `c_honesty_gate`).

mod flow;
mod lex;
mod parse;
mod shape;

pub use shape::{
    CFunctionHeader, CPrintedShape, CReadability, CShape, CShapeError, c_function_headers,
    c_function_shapes, c_printed_shape,
};
#[cfg(test)]
mod tests;

/// Чтение напечатанного C без определения на каком-то пути.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndefinedRead {
    /// Имя переменной или слота в C (`v24`, `s_m8`).
    pub name: String,
    /// 1-based строка первого такого чтения в тексте.
    pub line: u32,
}

/// An assignment to a parameter in the printed C (`a0 = v5;`).
///
/// A parameter name means the parameter's entry value wherever it appears:
/// the printer reads a bound argument slot as `aN`
/// and aliases never-reassigned copies of `aN` to it. A statement that
/// assigns `aN` gives one name two values, so the printed C never contains
/// one — the printer refuses when it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterWrite {
    /// The parameter's name (`a0`).
    pub name: String,
    /// 1-based line of the assignment.
    pub line: u32,
}

/// Почему проверка не вынесла вердикт.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckSkip {
    /// В тексте нет определения функции (`/* empty */`, пустой ответ).
    NoFunction,
    /// Печать оборвана пределом байт — тело неполно.
    Truncated,
    /// Граф × переменные больше [`CHECK_BITS`].
    Budget { bits: u64 },
    /// Строка вне грамматики печати: номер и текст.
    Unparsed { line: u32, text: String },
}

/// Предел `узлы графа × переменные` (биты множеств определённости): тот же
/// порядок, что у живости выхода из SSA (`LIVENESS_BITS`).
pub const CHECK_BITS: u64 = 1 << 28;

/// The PE32 ABI prelude reads a double object through this helper's pointer.
pub(crate) const PE32_ADDRESS_BITS: &str = "__vect_pe32_bits_at";

/// The note after `&frame[offset]` passed to a call whose callee writes the
/// bytes before it returns ([`crate::OutParam`]), followed by `N bytes */`:
/// those bytes are defined after the call statement.
pub const WRITTEN_BY_CALLEE: &str = "/* written by callee: ";

/// The note after a frame array declaration whose storage holds an escaped
/// local address, followed by `T */`: the array reaches frame offset `T`
/// (the return address or the nearest save slot above the escaped byte).
/// A call argument `&array[d]` defines bytes `[d, T - start)` only when the
/// declaration says so and covers them. An array widened only up to the
/// highest byte the function accesses (no known top: a realigned frame, an
/// incoming argument) carries a different note, and a call defines none of
/// its bytes.
pub const FRAME_TOP: &str = "/* frame top: ";

/// Frame arrays of `text` whose address some call statement passes as an
/// argument (the printer's call-argument note): bytes `[d, top)` of such an
/// array are defined after that call ([`undefined_reads`]).
pub(crate) fn arrays_passed_to_calls(text: &str) -> std::collections::HashSet<String> {
    text.lines().flat_map(parse::escaped_to_callee).map(|(name, _)| name).collect()
}

/// Чтения без определения на всех путях, по одному на имя (первое по
/// тексту), в порядке строк.
pub fn undefined_reads(text: &str) -> Result<Vec<UndefinedRead>, CheckSkip> {
    let func = parse::parse(text)?;
    flow::check(&func)
}

/// Every statement of the printed C that assigns a parameter
/// ([`ParameterWrite`]), in line order.
///
/// A parameter is a name of the header or the `uint64_t aN` the body
/// declares from a header `double aN_f` (`aN = __vect_f64_to_bits(aN_f);`):
/// that one initialising declaration is no write, any later definition is.
pub fn parameter_writes(text: &str) -> Result<Vec<ParameterWrite>, CheckSkip> {
    let func = parse::parse(text)?;
    let is_param = |d: usize, line: u32| {
        func.entry_defs.contains(&d) || func.body_params.iter().any(|&(p, at)| p == d && at != line)
    };
    let mut out = Vec::new();
    let mut stack: Vec<&[parse::S]> = vec![&func.body];
    while let Some(body) = stack.pop() {
        for s in body {
            match s {
                parse::S::Simple { def: Some(d), line, .. } if is_param(*d, *line) => {
                    out.push(ParameterWrite { name: func.names[*d].clone(), line: *line });
                }
                parse::S::If { then, els, .. } => {
                    stack.push(then);
                    stack.extend(els.as_deref());
                }
                parse::S::While { body, .. }
                | parse::S::DoWhile { body, .. }
                | parse::S::For { body, .. }
                | parse::S::Switch { body, .. } => stack.push(body),
                _ => {}
            }
        }
    }
    out.sort_by_key(|w| w.line);
    Ok(out)
}
