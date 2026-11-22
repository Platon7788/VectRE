//! Инвариант печати (CS-0, C-01): напечатанный C читает только значения,
//! определённые на всех путях. Проверка — по готовому тексту
//! ([`crate::undefined_reads`]); каждое чтение без определения названо
//! диагностикой [`DiagnosticKind::UndefinedRead`] с причиной, и ответ
//! перестаёт быть полным.
use super::*;
use crate::c_check::{CheckSkip, UndefinedRead, parameter_writes, undefined_reads};

/// Причина чтения массива кадра, чей адрес `&массив[d]` передан вызову:
/// после вызова определены байты `[d, верх)` (вызываемый пишет в тот же
/// объект C или не пишет ничего), значит байт либо читается раньше вызова
/// на каком-то пути, либо лежит ниже переданного адреса.
const BEFORE_CALL: &str = concat!(
    "адрес массива кадра передан вызову, но байт не определён: на каком-то пути ",
    "он читается до записи и до вызова либо лежит ниже переданного адреса"
);

/// Причина чтения массива кадра, чей адрес передан вызову, когда верх
/// объекта неизвестен: выровненный кадр (смещения не от SP входа) или адрес
/// не локала (входной аргумент, адрес возврата). Массив доходит до старшего
/// байта, которого касается сама функция, но не доказанно вмещает всё, что
/// может написать вызываемый, — вызов не определяет его байты.
const NO_TOP: &str = concat!(
    "адрес массива кадра передан вызову, но верх объекта не доказан ",
    "(выровненный кадр или слот не локала) — вызов не определяет байты массива: ",
    "вызываемый может писать и за ним"
);

/// Причина чтения слота, чей адрес печать вывела (`&слот`) не аргументом
/// вызова: в память, в переменную, в выражение.
const ESCAPED: &str = concat!(
    "адрес слота кадра уходит из функции не аргументом вызова (в память или ",
    "выражение), запись через него в C не доказана — может писать вызываемый"
);

/// Причина чтения адреса стека без доказанного смещения.
const LOST: &str = "адрес стека, смещение которого от SP входа кадр не доказал";

/// Сколько имён назвать с причиной; остальные — «и ещё N: имена».
const NAMED: usize = 8;

/// Сколько ещё имён перечислить без причины.
const LISTED: usize = 256;

pub(super) fn check(p: &mut Printer, high: &HighFunc) {
    if p.truncated {
        return;
    }
    let reads = match undefined_reads(&p.text) {
        Ok(r) => r,
        Err(CheckSkip::NoFunction | CheckSkip::Truncated) => return,
        Err(CheckSkip::Budget { bits }) => {
            p.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: p.func_addr,
                message: format!(
                    "печать C: проверка определённости чтений не сделана — граф × переменные \
                     {bits} > {}",
                    crate::c_check::CHECK_BITS
                ),
            });
            return;
        }
        Err(CheckSkip::Unparsed { line, text }) => {
            p.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::UndefinedRead,
                addr: p.func_addr,
                message: format!(
                    "печать C: проверка определённости чтений не разобрала строку {line} \
                     («{text}») — определённость не доказана"
                ),
            });
            return;
        }
    };
    if reads.is_empty() {
        return;
    }
    let mut assigned = HashSet::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, .. } | Stmt::Call { ret: Some(dst), .. } => {
                    assigned.insert(*dst);
                }
                _ => {}
            }
        }
    }
    let entry: HashMap<VarId, u64> = high.entry_values.iter().copied().collect();
    let by_name: HashMap<String, &Var> = high
        .vars
        .iter()
        .rev()
        .filter(|v| p.used_vars.contains(&v.id) || matches!(v.origin, VarOrigin::Frame { .. }))
        .map(|v| (var_c_name(v), v))
        .collect();
    let passed = crate::c_check::arrays_passed_to_calls(&p.text);
    let addr = first_addr(p, &reads).unwrap_or(p.func_addr);
    let mut parts: Vec<String> = reads
        .iter()
        .take(NAMED)
        .map(|r| {
            let taken = slot_offset(&r.name).filter(|k| {
                p.frame.taken.contains(k) || p.frame.memory.escaped(*k, &p.frame.taken)
            });
            let why = match (by_name.get(&r.name), slot_offset(&r.name)) {
                // Адрес массива передан вызову: после вызова массив определён
                // (проверка), так что чтение — раньше вызова на каком-то пути.
                // Адрес ушёл в память или выражение: что туда пишут, сводки
                // не доказывают — граница, не выдуманное определение.
                _ if taken.is_some() && passed_array(&passed, &r.name).is_some() => {
                    match passed_array(&passed, &r.name).and_then(|a| p.frame.memory.area_named(a))
                    {
                        Some(area) if area.top.is_some() => BEFORE_CALL.into(),
                        _ => NO_TOP.into(),
                    }
                }
                _ if taken.is_some() => ESCAPED.into(),
                _ if r.name.starts_with("__vect_frame_") => "байт кадра читается до записи".into(),
                // Адрес стека, смещение которого кадр потерял (вызов с
                // недоказанной очисткой, `and esp, -16`): `&слот` не назвать.
                (Some(v), _) if high.stack_rel(v.id) == Some(None) => LOST.into(),
                (Some(v), _) => reason(v, &p.abi, &assigned, &entry),
                (None, Some(k)) if p.frame.slots.contains_key(&k) => {
                    "слот кадра читается до записи".into()
                }
                (None, Some(_)) => "слот кадра без объявления".into(),
                (None, None) => "имя без объявления".into(),
            };
            format!("{} (строка {}) — {why}", r.name, r.line)
        })
        .collect();
    if reads.len() > NAMED {
        // Остальные — только по имени (до [`LISTED`]): каждое чтение без
        // определения названо, причина — у первых [`NAMED`].
        let rest: Vec<&str> =
            reads.iter().skip(NAMED).take(LISTED).map(|r| r.name.as_str()).collect();
        let more = reads.len() - NAMED - rest.len();
        let tail = if more > 0 { format!(" и ещё {more}") } else { String::new() };
        parts.push(format!("и ещё {}: {}{tail}", reads.len() - NAMED, rest.join(", ")));
    }
    p.diagnostics.push(Diagnostic {
        kind: DiagnosticKind::UndefinedRead,
        addr,
        message: format!("печать C: чтение без определения на каком-то пути: {}", parts.join("; ")),
    });
}

/// Second invariant of the printed text: no statement assigns a parameter
/// ([`crate::ParameterWrite`]). `aN` means the entry value wherever it is
/// printed — a bound argument slot, an alias of an unchanged copy — so an
/// assignment would give the one name two values. Out-of-SSA and the frame
/// never print one; if a statement does, the answer is refused rather than
/// read with the wrong meaning.
pub(super) fn check_parameter_writes(p: &mut Printer) {
    if p.truncated {
        return;
    }
    let Ok(writes) = parameter_writes(&p.text) else { return };
    let Some(first) = writes.first() else { return };
    let addr = p
        .spans
        .iter()
        .find(|s| s.line == first.line)
        .and_then(|s| s.addrs.first().copied())
        .unwrap_or(p.func_addr);
    let named: Vec<String> =
        writes.iter().take(NAMED).map(|w| format!("{} (строка {})", w.name, w.line)).collect();
    let more = writes.len().saturating_sub(NAMED);
    let tail = if more > 0 { format!(" и ещё {more}") } else { String::new() };
    p.diagnostics.push(Diagnostic {
        kind: DiagnosticKind::Refusal,
        addr,
        message: format!(
            "печать C: параметру присваивается значение — имя параметра значило бы и вход, \
             и присвоенное: {}{tail}",
            named.join(", ")
        ),
    });
}

/// The frame array of a byte read `NAME[k]`, if a call gets its address.
fn passed_array<'a>(passed: &HashSet<String>, name: &'a str) -> Option<&'a str> {
    name.split_once('[').map(|(array, _)| array).filter(|a| passed.contains(*a))
}

/// Смещение слота кадра по имени печати: `s_m16` → -16, `s8` → 8.
fn slot_offset(name: &str) -> Option<i64> {
    if let Some(rest) = name.strip_prefix("__vect_frame_") {
        let (base, byte) = rest.split_once('[')?;
        return slot_offset(base)?.checked_add(byte.strip_suffix(']')?.parse::<i64>().ok()?);
    }
    let digits = |x: &str| x.parse::<i64>().ok();
    match name.strip_prefix("s_m") {
        Some(r) => digits(r).map(|k| -k),
        None => name.strip_prefix('s').and_then(digits),
    }
}

/// Адрес инструкции первого чтения: спан на его строке.
fn first_addr(p: &Printer, reads: &[UndefinedRead]) -> Option<u64> {
    let line = reads.iter().map(|r| r.line).min()?;
    p.spans.iter().find(|s| s.line == line).and_then(|s| s.addrs.first().copied())
}

fn reason(v: &Var, abi: &Abi, assigned: &HashSet<VarId>, entry: &HashMap<VarId, u64>) -> String {
    let reg = |slot: u64| {
        [8u16, 16]
            .iter()
            .find_map(|&size| {
                abi.name(Varnode { space: vect_ir::Space::Register, offset: slot, size })
            })
            .map_or_else(|| format!("слот {slot}"), str::to_owned)
    };
    match v.origin {
        VarOrigin::Frame { .. } => "слот кадра читается до записи".into(),
        VarOrigin::LiveOut { slot } if entry.contains_key(&v.id) => {
            if abi.nonvolatile.iter().any(|n| n.offset == slot) {
                format!("значение сохраняемого регистра {} на входе", reg(slot))
            } else {
                format!("регистр {} на входе — ABI его не определяет", reg(slot))
            }
        }
        _ if assigned.contains(&v.id) => "определена не на всех путях".into(),
        VarOrigin::LiveOut { slot } => {
            format!("регистр {} без определения (испорчен вызовом или не писан)", reg(slot))
        }
        _ => "значение без определения".into(),
    }
}
