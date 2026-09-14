//! Принтеры VectRE — тот текст, что печатают подкоманды `vectre`, собранный
//! в функции, возвращающие `String`.
//!
//! `vect-cli` и MCP-сервер обязаны печатать одно и то же слово в слово; чтобы
//! это не держалось на дисциплине двух копий, текст живёт здесь, а каждый
//! потребитель лишь выводит возвращённую строку (`print!("{}", …)`). Ошибки
//! команд (`bail!`) остаются в CLI: они идут в stderr через `anyhow`, а не в
//! stdout, и к печати вывода отношения не имеют.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::time::Duration;

use vect_analysis::{CodeSource, Refusal};
use vect_db::{Census, SsaCensus};
use vect_disasm::Disassembler;
use vect_ir::{BasicBlock, Cfg};
use vect_lift::x86::X86Lifter;

/// Текст подкоманды `ssa` (тело) — расшифровка интринсиков и строка метрик
/// флагов поверх `Display` функции. Живёт в `vect-db` рядом с запросом.
pub use vect_db::render_ssa as ssa_body;

/// Текст подкоманды `functions`: заголовок с числом функций, затем по строке
/// на адрес.
pub fn functions(path: &str, bits: u32, base: u64, found: &[u64]) -> String {
    let mut s = format!("{path}: {bits}-bit, base {base:#x}, {} functions\n", found.len());
    for addr in found {
        let _ = writeln!(s, "  {addr:#018x}");
    }
    s
}

/// Текст подкоманды `cfg`: заголовок с числом блоков, затем по строке на
/// блок — `*` у входного, диапазон адресов и адреса преемников.
pub fn cfg(addr: u64, cfg: &Cfg) -> String {
    let mut out = format!("{addr:#x}: {} blocks\n", cfg.len());
    for (id, block) in cfg.blocks() {
        let succs: Vec<String> =
            block.succs.iter().map(|s| format!("{:#x}", cfg.block(*s).start)).collect();
        let marker = if Some(id) == cfg.entry() { "*" } else { " " };
        let _ = writeln!(
            out,
            "{marker} {:#x}..{:#x} -> [{}]",
            block.start,
            block.end,
            succs.join(", ")
        );
    }
    out
}

/// Текст подкоманды `vir` и счёт того, что в нём напечатано: сколько
/// операций и сколько отказов. Счёт идёт из того же обхода, что и текст,
/// — у сервера структура и текст не могут разойтись.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirText {
    pub text: String,
    /// Строк операций (`INTRINSIC` — тоже операция).
    pub ops: usize,
    /// Строк `ОТКАЗ:`.
    pub refused: usize,
}

/// Текст подкоманды `vir`: один базовый блок, инструкция за инструкцией,
/// парами «машинный текст — операции, которые он породил».
///
/// Обход блока (декод → лифт → печать) живёт здесь целиком: расхождение
/// видно только рядом с породившей инструкцией, и держать этот обход в одном
/// месте — вся причина, по которой у `vir` такая подпись.
pub fn vir(
    path: &str,
    bits: u32,
    block: &BasicBlock,
    src: &dyn CodeSource,
    dis: &Disassembler,
    lifter: &X86Lifter,
) -> String {
    vir_counted(path, bits, block, src, dis, lifter).text
}

/// То же, что [`vir`], вместе со счётом напечатанного ([`VirText`]).
pub fn vir_counted(
    path: &str,
    bits: u32,
    block: &BasicBlock,
    src: &dyn CodeSource,
    dis: &Disassembler,
    lifter: &X86Lifter,
) -> VirText {
    let mut out = format!("{path}: {bits}-bit, блок {:#x}..{:#x}\n", block.start, block.end);
    let (mut ops, mut refused) = (0, 0);

    let mut at = block.start;
    while at < block.end {
        // Инструкция у границы секции может не поместиться целиком — тогда
        // байт для разбора просто нет, и это конец обхода, а не ошибка.
        // Байты — из страниц: те же, что читают запросы.
        let Some(bytes) = src.bytes_at(at, dis.max_insn_len()) else { break };
        let decoded = dis.decode_at(bytes, at);

        let _ = writeln!(out, "{at:#018x}  {}", decoded.text);

        let mut ir = vect_ir::FuncIr::new();
        match lifter.lift_bytes(bytes, at, &mut ir) {
            Ok(_) if ir.is_empty() => {
                let _ = writeln!(out, "      (без операций)");
            }
            Ok(_) => {
                for (_, op) in ir.ops() {
                    ops += 1;
                    // Номер интринсика человеку ничего не говорит, а его имя
                    // знает только лифтер: `vect-ir` печатает `INTRINSIC#n`,
                    // расшифровку добавляет тот, кто знает таблицу.
                    match op.code {
                        vect_ir::OpCode::Intrinsic(id) => {
                            let name =
                                X86Lifter::intrinsic_name(id).unwrap_or_else(|| "?".to_owned());
                            let _ = writeln!(out, "      {op}  ; {name}");
                        }
                        _ => {
                            let _ = writeln!(out, "      {op}");
                        }
                    }
                }
            }
            // Отказ печатается, а не прерывает обход: в блоке из двадцати
            // инструкций полезно увидеть все девятнадцать поднятых и ровно
            // ту одну, что стадии пока не по зубам.
            Err(e) => {
                refused += 1;
                let _ = writeln!(out, "      ОТКАЗ: {e}");
            }
        }

        at = decoded.next_addr();
        if at <= decoded.addr {
            break;
        }
    }
    VirText { text: out, ops, refused }
}

/// Заголовок подкоманды `ssa` — строка перед телом ([`ssa_body`]).
pub fn ssa_header(path: &str, bits: u32, addr: u64, end: u64, blocks: usize, raw: bool) -> String {
    format!(
        "{path}: {bits}-bit, функция {addr:#x}..{end:#x}, {blocks} блоков{}\n",
        if raw { ", до проходов" } else { "" }
    )
}

/// Строки «ОТКАЗ», которые `ssa` печатает перед `bail`, когда функция
/// поднята не целиком: адрес и причина отказа лифтера.
pub fn ssa_refusals(refused: &[Refusal]) -> String {
    let mut out = String::new();
    for r in refused {
        let _ = writeln!(out, "{:#018x}  ОТКАЗ: {}", r.addr, r.error);
    }
    out
}

/// Текст подкоманды `census`: перепись покрытия лифтера по всему образу.
pub fn census(path: &str, bits: u32, c: &Census, top: usize, intrinsics: bool) -> String {
    let mut out = format!(
        "{path}: {bits}-bit, {} функций, {} блоков, {} инструкций\n",
        c.functions, c.blocks, c.insns
    );
    let _ = writeln!(
        out,
        "  поднято {:.2}% (честно {}, INTRINSIC {} = {:.2}%), отказов {}",
        100.0 * c.lifted_share(),
        c.lifted,
        c.intrinsic,
        100.0 * c.intrinsic_share(),
        c.refused
    );
    let refusals = c.refusals();
    if refusals.is_empty() {
        // Пустой заголовок без строк читается как оборванный вывод, а не
        // как хорошая новость: печатаем «нет», а не молчим.
        let _ = writeln!(out, "  отказы по кодировке: нет");
    } else {
        let _ = writeln!(out, "  отказы по кодировке:");
    }
    for (code, t) in refusals.into_iter().take(top) {
        let _ = writeln!(
            out,
            "    {:<40} {:>7}  {:>5.2}%",
            format!("{code:?}"),
            t.refused,
            100.0 * t.refused as f64 / c.insns as f64
        );
    }
    if intrinsics {
        let _ = writeln!(out, "  интринсики по кодировке:");
        for (code, t) in c.intrinsics().into_iter().take(top) {
            let _ = writeln!(out, "    {:<40} {:>7}", format!("{code:?}"), t.intrinsic);
        }
    }
    out
}

/// Текст подкоманды `ssa-census`: перепись SSA по всему образу.
///
/// Строка времени печатается только при `Some(elapsed)`: у MCP-сервера
/// времени нет, и с `None` эта — и только эта — строка опускается.
pub fn ssa_census(path: &str, bits: u32, c: &SsaCensus, elapsed: Option<Duration>) -> String {
    let mut out =
        format!("{path}: {bits}-bit, {} функций, состояний на функцию {}\n", c.functions, c.states);
    let _ = writeln!(
        out,
        "  поднято целиком {}, согласны {}, по отказу {}, расходятся {}",
        c.complete,
        c.same,
        c.same_error,
        c.diverged.len()
    );
    let removed = c.flags.low_flag_ops.saturating_sub(c.flags.ssa_flag_ops);
    let _ = writeln!(
        out,
        "  флаговых операций: в Low {}, в SSA {} (удалено {removed}, {:.1}%), чтений флагов осталось {}",
        c.flags.low_flag_ops,
        c.flags.ssa_flag_ops,
        100.0 * removed as f64 / c.flags.low_flag_ops.max(1) as f64,
        c.flags.ssa_flag_reads
    );
    // Пустой заголовок без строк читается как оборванный вывод: «нет» —
    // и это лучшая из строк переписи.
    if c.diverged.is_empty() {
        let _ = writeln!(out, "  расходятся: нет");
    } else {
        let _ = writeln!(out, "  расходятся:");
        for (addr, what) in c.diverged.iter().take(10) {
            let _ = writeln!(out, "    {addr:#018x}  {what}");
        }
    }
    if c.liveness_violations.is_empty() {
        let _ = writeln!(out, "  нарушений живости у вызовов в слияниях: нет");
    } else {
        let _ = writeln!(
            out,
            "  нарушений живости у вызовов в слияниях: {}",
            c.liveness_violations.len()
        );
        for (addr, what) in c.liveness_violations.iter().take(10) {
            let _ = writeln!(out, "    {addr:#018x}  {what}");
        }
    }
    for (title, table) in
        [("по отказу", &c.error_reasons), ("не дошли до сравнения", &c.incomplete_reasons)]
    {
        if table.is_empty() {
            let _ = writeln!(out, "  {title}: нет");
            continue;
        }
        let _ = writeln!(out, "  {title}:");
        let mut reasons: Vec<_> = table.iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (why, n) in reasons.into_iter().take(10) {
            let _ = writeln!(out, "    {n:>6}  {why}");
        }
    }
    if let Some(elapsed) = elapsed {
        let _ = writeln!(out, "  время {:.1} с", elapsed.as_secs_f64());
    }
    out
}

// ── Сигнатура и кадр (стадия B1) ─────────────────────────────────────────────
//
// Обе формы печатаются здесь по той же причине, что и всё остальное в этом
// крейте: `vectre signature` и инструмент MCP `signature` обязаны выдавать
// одни и те же байты, и доказывает это `mirror_test`, а не дисциплина.
//
// Уверенность помечается значком, а не словом: `?` — гипотеза, `!` —
// неизвестно, ничего — подтверждено. Значок стоит там, где стоит сам факт
// (у параметра, у возврата, у соглашения), потому что уверенность у них
// разная: соглашение может быть подтверждено, а третий параметр — только
// предположен.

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
fn diagnostics_text(ds: &[Diagnostic]) -> String {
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
/// `params: N (confirmed M)` — два разных числа: `N` — сколько позиций у
/// функции по нашему разбору, `M` — сколько из них подтверждены её
/// собственным кодом; остальные держатся на гипотезах вызывающих. Читателю
/// нужны оба, иначе «три параметра» звучит одинаково уверенно и там, где
/// три раза прочитан регистр, и там, где вызывающий трижды что-то положил.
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
    let _ = writeln!(out, "  params: {} (confirmed {})", v.count(), v.confirmed_count());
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
