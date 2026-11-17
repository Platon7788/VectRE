//! Сигнатура и кадр (стадия B1): тексты `vectre signature` / `frame`.
//!
//! Обе формы печатаются здесь по той же причине, что и всё остальное в этом
//! крейте: `vectre signature` и инструмент MCP `signature` обязаны выдавать
//! одни и те же байты, и доказывает это `mirror_test`, а не дисциплина.
//!
//! Уверенность помечается значком, а не словом: `?` — гипотеза, `!` —
//! неизвестно, ничего — подтверждено. Значок стоит там, где стоит сам факт
//! (у параметра, у возврата, у соглашения), потому что уверенность у них
//! разная: соглашение может быть подтверждено, а третий параметр — только
//! предположен.

use std::fmt::Write as _;

use vect_decomp::signature::{Confidence, Param, ParamLoc, Return, Signature, ValueKind};
use vect_decomp::{Abi, CallSite, Convention, Diagnostic, Frame, Partial, Rel, Slot, SlotKind};

/// Значок уверенности: подтверждённое печатается без пометки, чтобы глаз
/// цеплялся за неподтверждённое, а не наоборот.
fn mark(c: Confidence) -> &'static str {
    match c {
        Confidence::Confirmed => "",
        Confidence::Hypothesis => " ?",
        Confidence::Unknown => " !",
    }
}

fn confidence_word(c: Confidence) -> &'static str {
    match c {
        Confidence::Confirmed => "confirmed",
        Confidence::Hypothesis => "hypothesis",
        Confidence::Unknown => "unknown",
    }
}

fn convention_word(c: Convention) -> &'static str {
    match c {
        Convention::Win64 => "win64",
        Convention::Cdecl => "cdecl",
        Convention::Stdcall => "stdcall",
        Convention::Fastcall => "fastcall",
        Convention::Thiscall => "thiscall",
        Convention::Vectorcall => "vectorcall",
        Convention::Unknown => "unknown",
    }
}

fn kind_word(k: ValueKind) -> &'static str {
    match k {
        ValueKind::Int => "int",
        ValueKind::Float => "float",
    }
}

/// Где лежит параметр. Регистр называет `Abi`, а не таблица в принтере:
/// имя регистра — свойство разрядности, и две копии таблицы разошлись бы.
pub fn param_location(loc: ParamLoc, abi: &Abi) -> String {
    match loc {
        ParamLoc::Reg(vn) => abi.name(vn).map_or_else(|| format!("{vn}"), str::to_owned),
        ParamLoc::Stack { offset } => {
            let sp = abi.name(abi.sp).unwrap_or("sp");
            format!("[{sp}{offset:+}]")
        }
    }
}

fn param_line(p: &Param, abi: &Abi) -> String {
    format!(
        "    {}: {} {}:{}{}\n",
        p.index,
        param_location(p.loc, abi),
        kind_word(p.kind),
        p.size,
        mark(p.confidence)
    )
}

fn return_text(r: Option<&Return>) -> String {
    match r {
        Some(r) => format!("{}:{}{}", kind_word(r.kind), r.size, mark(r.confidence)),
        None => "void".to_owned(),
    }
}

/// Диагностики — по строке на запись; `none`, когда их нет. Молча терять
/// диагностику нельзя: она и есть объяснение, почему ответ неполон.
pub(crate) fn diagnostics_text(ds: &[Diagnostic]) -> String {
    if ds.is_empty() {
        return "  diagnostics: none\n".to_owned();
    }
    let mut out = format!("  diagnostics: {}\n", ds.len());
    for d in ds {
        let _ = writeln!(out, "    {:?} @{:#x}: {}", d.kind, d.addr, d.message);
    }
    out
}

/// Текст подкоманды `signature`.
///
/// `params: N (min arity A, confirmed C)` — три разных числа: `N` — сколько
/// позиций у функции по нашему разбору; `A` — наименьшая доказанная арность
/// (единица плюс старшая подтверждённая позиция, гипотезы ниже неё —
/// «дыры»); `C` — сколько позиций подтверждены её собственным кодом,
/// остальные держатся на гипотезах вызывающих. Читателю нужны все, иначе
/// «три параметра» звучит одинаково уверенно и там, где трижды прочитан
/// регистр, и там, где прочитан только третий (MCP-02: `A` 3, `C` 1).
pub fn signature(path: &str, bits: u32, addr: u64, s: &Partial<Signature>, abi: &Abi) -> String {
    let v = &s.value;
    let mut out =
        format!("{path}: {bits}-bit, signature of {addr:#x} ({})\n", confidence_word(v.confidence));
    let _ = writeln!(
        out,
        "  convention: {}{}",
        convention_word(v.convention),
        mark(v.convention_confidence)
    );
    let _ = writeln!(
        out,
        "  params: {} (min arity {}, confirmed {})",
        v.count(),
        v.confirmed_count(),
        v.confirmed_params()
    );
    for p in &v.params {
        out.push_str(&param_line(p, abi));
    }
    let _ = writeln!(out, "  returns: {}", return_text(v.ret.as_ref()));
    let _ = writeln!(out, "  purge: {}", v.purge);
    let names: Vec<String> = v
        .preserved
        .iter()
        .map(|vn| abi.name(*vn).map_or_else(|| format!("{vn}"), str::to_owned))
        .collect();
    let _ = writeln!(
        out,
        "  preserved: {}",
        if names.is_empty() { "none".to_owned() } else { names.join(" ") }
    );
    let _ = writeln!(out, "  noreturn: {}", if v.noreturn { "yes" } else { "no" });
    out.push_str(&diagnostics_text(&s.diagnostics));
    out
}

/// Слово о смещении SP в точке выхода. `Known` печатается числом,
/// остальные элементы решётки — словом: «неизвестно» и «потеряно» — разные
/// вещи, и та разница сообщает, чему верить.
fn rel_text(r: Rel) -> String {
    match r {
        Rel::Known(k) => format!("sp {k:+}"),
        Rel::Indexed(k) => format!("sp {k:+}+index"),
        Rel::Lost => "sp lost".to_owned(),
        Rel::Top => "sp unknown".to_owned(),
        Rel::Bottom => "sp unreachable".to_owned(),
    }
}

pub fn slot_kind(k: &SlotKind, abi: &Abi) -> String {
    match k {
        SlotKind::ReturnAddress => "return address".to_owned(),
        SlotKind::Arg { index } => format!("arg {index}"),
        SlotKind::Home { index } => format!("home {index}"),
        SlotKind::Saved { reg } => {
            format!("saved {}", abi.name(*reg).map_or_else(|| format!("{reg}"), str::to_owned))
        }
        SlotKind::Cookie => "cookie".to_owned(),
        SlotKind::Outgoing => "outgoing".to_owned(),
        SlotKind::Local => "local".to_owned(),
    }
}

fn slot_line(s: &Slot, abi: &Abi) -> String {
    let span = format!("[{},{})", s.offset, s.offset + i64::from(s.size));
    format!(
        "    {span:<12} {:<18} r{} w{}{}\n",
        slot_kind(&s.kind, abi),
        s.reads,
        s.writes,
        if s.indexed { " indexed" } else { "" }
    )
}

fn call_line(c: &CallSite) -> String {
    let sp = c.sp.map_or_else(|| "sp ?".to_owned(), |k| format!("sp {k:+}"));
    let target = c.target.map_or_else(|| "-> indirect".to_owned(), |t| format!("-> {t:#x}"));
    let args: Vec<String> =
        c.stack_args.iter().map(|a| format!("{}:{}", a.index, a.size)).collect();
    format!(
        "    {:#x} {sp} {target} stack args [{}] cleanup {} purge {}\n",
        c.at,
        args.join(" "),
        c.cleanup,
        c.purge
    )
}

/// Текст подкоманды `frame`.
///
/// `balanced` значит, что SP на каждом выходе равен входному плюс снятый
/// адрес возврата и `purge`; несбалансированный кадр — не отказ, а факт со
/// своей диагностикой, и стековым слотам такой функции верить нельзя.
pub fn frame(path: &str, bits: u32, addr: u64, f: &Partial<Frame>, abi: &Abi) -> String {
    let v = &f.value;
    let mut out = format!(
        "{path}: {bits}-bit, frame of {addr:#x} ({}), purge {}\n",
        if v.balanced { "balanced" } else { "unbalanced" },
        v.purge.map_or_else(|| "unknown".to_owned(), |p| p.to_string())
    );
    let _ = writeln!(out, "  slots: {}", v.slots.len());
    for s in &v.slots {
        out.push_str(&slot_line(s, abi));
    }
    let _ = writeln!(out, "  calls: {}", v.calls.len());
    for c in &v.calls {
        out.push_str(&call_line(c));
    }
    let _ = writeln!(out, "  returns: {}", v.returns.len());
    for (at, r) in &v.returns {
        let _ = writeln!(out, "    {at:#x} {}", rel_text(*r));
    }
    let _ = writeln!(out, "  tails: {}", v.tails.len());
    for (at, r) in &v.tails {
        let _ = writeln!(out, "    {at:#x} {}", rel_text(*r));
    }
    out.push_str(&diagnostics_text(&f.diagnostics));
    out
}
