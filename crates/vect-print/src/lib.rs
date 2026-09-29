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
use vect_ir::{BasicBlock, BlockId, Cfg, OpCode, Space, Varnode};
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

/// Имя функции при открытом проекте: overlay ?? export ?? pdb ?? `sub_{addr}`.
/// Живёт в `vect-db` рядом со свёрткой имён ([`vect_db::fold_names`]), общей
/// для CLI и сервера.
pub use vect_db::folded_function_name;

/// Текст `functions` с именами: адрес и имя, когда проект открыт.
pub fn functions_named(path: &str, bits: u32, base: u64, found: &[(u64, String)]) -> String {
    let mut s = format!("{path}: {bits}-bit, base {base:#x}, {} functions\n", found.len());
    for (addr, name) in found {
        let _ = writeln!(s, "  {addr:#018x}  {name}");
    }
    s
}

/// Текст подкоманды `search`: адрес и preview каждой находки. `truncated`
/// — находок больше, чем показано ([`vect_db::search_bounded`]): число в
/// заголовке — нижняя граница, и заголовок это говорит (RV-H 22).
pub fn search(
    path: &str,
    mode: vect_db::SearchMode,
    query: &str,
    hits: &[vect_db::SearchHit],
    truncated: bool,
) -> String {
    let n = hits.len();
    let mut out = if truncated {
        format!("{path}: {n} hits ({mode} {query:?}), truncated: more than {n} match\n")
    } else {
        format!("{path}: {n} hits ({mode} {query:?})\n")
    };
    for h in hits {
        let _ = writeln!(out, "  {:#018x}  {}", h.addr, h.preview);
    }
    out
}

/// Кодовый xref: адрес функции и свёрнутое имя. Данных (dw в .rdata) нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xref {
    pub addr: u64,
    pub name: String,
}

/// Текст подкоманды `xrefs`: callers (`from`) и callees (`to`) по
/// `call_graph`. Заголовок честно говорит «code xrefs».
pub fn xrefs(addr: u64, from: &[Xref], to: &[Xref]) -> String {
    let mut out = format!("code xrefs of {addr:#x}\n");
    write_xrefs_side(&mut out, "from", from);
    write_xrefs_side(&mut out, "to", to);
    out
}

fn write_xrefs_side(out: &mut String, side: &str, items: &[Xref]) {
    let _ = writeln!(out, "  {side} ({}):", items.len());
    for x in items {
        let _ = writeln!(out, "    {:#018x}  {}", x.addr, x.name);
    }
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
        let bytes: &[u8] = &bytes;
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

use vect_decomp::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::signature::{Confidence, Param, ParamLoc, Return, Signature, ValueKind};
use vect_decomp::{
    Abi, CallSite, Convention, Decompiled, Diagnostic, Frame, Partial, Region, RegionId, Rel, Slot,
    SlotKind, Structured, SwitchArm,
};
use vect_types::{Type, TypeId, TypeStore};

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

// ── VIR-High (стадия B2) ─────────────────────────────────────────────────────
//
// Текст `vectre high` и инструмента MCP `high` — одни и те же байты, как у
// `signature`/`frame`. Деревья, не линейная SSA; C-синтаксиса (`if`/`while`)
// нет — структурирование это B3.

/// Происхождение переменной High: `param 0`, `live rax`, `frame -40`, `scratch`.
pub fn high_origin(origin: VarOrigin, abi: &Abi) -> String {
    match origin {
        VarOrigin::Param { index } => format!("param {index}"),
        VarOrigin::Frame { offset } => format!("frame {offset}"),
        VarOrigin::LiveOut { slot } => format!("live {}", live_name(abi, slot)),
        VarOrigin::Scratch => "scratch".to_owned(),
    }
}

/// Намёк на тип: `uint:8`, `int:4`, `ptr:8`, `unk:8`.
pub fn high_hint(hint: TypeHint) -> String {
    match hint {
        TypeHint::Unsigned { size } => format!("uint:{size}"),
        TypeHint::Signed { size } => format!("int:{size}"),
        TypeHint::Pointer { size } => format!("ptr:{size}"),
        TypeHint::Unknown { size } => format!("unk:{size}"),
    }
}

fn live_name(abi: &Abi, slot: u64) -> String {
    for size in [8u16, 16] {
        let vn = Varnode { space: Space::Register, offset: slot, size };
        if let Some(n) = abi.name(vn) {
            return n.to_owned();
        }
    }
    format!("{slot}")
}

fn block_start(h: &HighFunc, id: BlockId) -> u64 {
    h.blocks.iter().find(|b| b.id == id).map(|b| b.start).unwrap_or(0)
}

/// Глубже этого печать дерева выражений или регионов не спускается —
/// ставит `…`. Деревья строит декомпилятор с бюджетом, но печать не должна
/// зависеть от того, что бюджет соблюдён: рекурсия без предела на
/// вырожденном дереве — переполнение стека потока, то есть смерть процесса.
pub const MAX_PRINT_DEPTH: usize = 256;

/// Знак обрезанного по [`MAX_PRINT_DEPTH`] поддерева.
const ELIDED: &str = "…";

fn expr_text(h: &HighFunc, e: ExprId, paren: bool) -> String {
    expr_text_at(h, e, paren, 0)
}

fn expr_text_at(h: &HighFunc, e: ExprId, paren: bool, depth: usize) -> String {
    if depth > MAX_PRINT_DEPTH {
        return ELIDED.to_owned();
    }
    match h.expr(e) {
        ExprKind::Const { value, size } => format!("{value}:{size}"),
        ExprKind::Var(id) => h.vars[id.index()].name.clone(),
        ExprKind::Load { addr, size, .. } => {
            let t = format!("[{}]:{size}", expr_text_at(h, *addr, false, depth + 1));
            if paren { format!("({t})") } else { t }
        }
        ExprKind::Op { code, args, size } => {
            let t = op_text(h, *code, args, *size, depth + 1);
            if paren { format!("({t})") } else { t }
        }
    }
}

fn op_text(h: &HighFunc, code: OpCode, args: &[ExprId], size: u16, depth: usize) -> String {
    let expr_text = |h: &HighFunc, e: ExprId, paren: bool| expr_text_at(h, e, paren, depth);
    let a = |i: usize, paren: bool| {
        args.get(i).map(|e| expr_text(h, *e, paren)).unwrap_or_else(|| "?".to_owned())
    };
    match code {
        OpCode::Copy => a(0, false),
        OpCode::IntAdd => format!("{} + {}", a(0, true), a(1, true)),
        OpCode::IntSub => format!("{} - {}", a(0, true), a(1, true)),
        OpCode::IntMult => format!("{} * {}", a(0, true), a(1, true)),
        OpCode::IntNegate => format!("-{}", a(0, true)),
        OpCode::IntNot => format!("~{}", a(0, true)),
        OpCode::IntAnd => format!("{} & {}", a(0, true), a(1, true)),
        OpCode::IntOr => format!("{} | {}", a(0, true), a(1, true)),
        OpCode::IntXor => format!("{} ^ {}", a(0, true), a(1, true)),
        OpCode::IntLeft => format!("{} << {}", a(0, true), a(1, true)),
        OpCode::IntRight => format!("{} >> {}", a(0, true), a(1, true)),
        OpCode::IntSRight => format!("{} s>> {}", a(0, true), a(1, true)),
        OpCode::IntDiv => format!("{} / {}", a(0, true), a(1, true)),
        OpCode::IntSDiv => format!("{} s/ {}", a(0, true), a(1, true)),
        OpCode::IntRem => format!("{} % {}", a(0, true), a(1, true)),
        OpCode::IntSRem => format!("{} s% {}", a(0, true), a(1, true)),
        OpCode::IntEqual => format!("{} == {}", a(0, true), a(1, true)),
        OpCode::IntNotEqual => format!("{} != {}", a(0, true), a(1, true)),
        OpCode::IntLess => format!("{} < {}", a(0, true), a(1, true)),
        OpCode::IntSLess => format!("{} s< {}", a(0, true), a(1, true)),
        OpCode::IntLessEqual => format!("{} <= {}", a(0, true), a(1, true)),
        OpCode::IntSLessEqual => format!("{} s<= {}", a(0, true), a(1, true)),
        OpCode::IntCarry => format!("carry({}, {})", a(0, false), a(1, false)),
        OpCode::IntSCarry => format!("scarry({}, {})", a(0, false), a(1, false)),
        OpCode::IntSBorrow => format!("sborrow({}, {})", a(0, false), a(1, false)),
        OpCode::IntZExt => format!("zext({}):{size}", a(0, false)),
        OpCode::IntSExt => format!("sext({}):{size}", a(0, false)),
        OpCode::SubPiece => format!("subpiece({}, {}):{size}", a(0, false), a(1, false)),
        OpCode::Piece => format!("piece({}, {}):{size}", a(0, false), a(1, false)),
        OpCode::BoolAnd => format!("band({}, {})", a(0, false), a(1, false)),
        OpCode::BoolOr => format!("bor({}, {})", a(0, false), a(1, false)),
        OpCode::BoolNot => format!("bnot({})", a(0, false)),
        OpCode::Intrinsic(id) => {
            let inner: Vec<String> = args.iter().map(|e| expr_text(h, *e, false)).collect();
            format!("intrinsic#{}({}):{size}", id.0, inner.join(", "))
        }
        other => {
            let inner: Vec<String> = args.iter().map(|e| expr_text(h, *e, false)).collect();
            format!("{other:?}({}):{size}", inner.join(", "))
        }
    }
}

/// Один оператор блока High — тем же текстом, что строка тела `vectre high`.
pub fn high_stmt(h: &HighFunc, stmt: &Stmt) -> String {
    match stmt {
        Stmt::Assign { dst, src, .. } => {
            format!("{} = {}", h.vars[dst.index()].name, expr_text(h, *src, false))
        }
        Stmt::Store { addr, val, .. } => {
            format!("[{}] = {}", expr_text(h, *addr, false), expr_text(h, *val, false))
        }
        Stmt::Call { target, args, ret, .. } => {
            let t = match target {
                CallTarget::Direct(a) => format!("{a:#x}"),
                CallTarget::Indirect(e) => format!("*{}", expr_text(h, *e, true)),
            };
            let args: Vec<String> = args.iter().map(|e| expr_text(h, *e, false)).collect();
            let call = format!("call {t}({})", args.join(", "));
            match ret {
                Some(v) => format!("{} = {call}", h.vars[v.index()].name),
                None => call,
            }
        }
        Stmt::Branch { cond, taken, fall, leave, .. } => {
            let dest = match *leave {
                Some(a) => format!("leave {a:#x}"),
                None => format!("{:#x}", block_start(h, *taken)),
            };
            match cond {
                None if leave.is_some() => dest,
                None => format!("goto {dest}"),
                Some(c) => {
                    let mut s = format!("cbranch {} {dest}", expr_text(h, *c, false));
                    if let Some(f) = *fall {
                        s.push_str(&format!(" {:#x}", block_start(h, f)));
                    }
                    s
                }
            }
        }
        Stmt::Return { val, .. } => match val {
            Some(e) => format!("return {}", expr_text(h, *e, false)),
            None => "return".to_owned(),
        },
        Stmt::JumpInd { target, .. } => format!("jump *{}", expr_text(h, *target, false)),
    }
}

/// Текст подкоманды `high`.
///
/// `complete` / `partial` — из `done`: отказ разбора это ответ, а не ошибка.
/// Диагностики — `none`, когда их нет. Операторы — деревья, не C.
pub fn high(path: &str, bits: u32, addr: u64, h: &Partial<HighFunc>) -> String {
    let abi = Abi::for_bits(bits);
    let v = &h.value;
    let mut out = format!(
        "{path}: {bits}-bit, high of {addr:#x} ({})\n",
        if h.done { "complete" } else { "partial" }
    );
    let _ = writeln!(out, "  vars: {}", v.vars.len());
    for var in &v.vars {
        let _ = writeln!(
            out,
            "    {} {} {}",
            var.name,
            high_origin(var.origin, &abi),
            high_hint(var.hint)
        );
    }
    for b in &v.blocks {
        let _ = writeln!(out, "  {:#x}:", b.start);
        for s in &b.stmts {
            let _ = writeln!(out, "    {}", high_stmt(v, s));
        }
    }
    out.push_str(&diagnostics_text(&h.diagnostics));
    out
}

// ── Дерево регионов (стадия B3) ──────────────────────────────────────────────
//
// Текст `vectre structure` и инструмента MCP `structure` — одни и те же байты.
// Слова `if`/`while`/`switch` — узлы дерева, не компилируемый C (это B4).
// Выражения печатаются тем же текстом, что High, поэтому кроме дерева нужна
// функция, из которой взяты `ExprId`.

/// Одна строка региона — для `StructureOut.regions` и отладки. Не C.
pub fn structure_region(h: &HighFunc, r: &Region) -> String {
    match r {
        Region::Seq(xs) => format!("seq {}", xs.len()),
        Region::If { cond, .. } => format!("if {}", expr_text(h, *cond, false)),
        Region::While { cond, .. } => format!("while {}", expr_text(h, *cond, false)),
        Region::DoWhile { cond, .. } => format!("do-while {}", expr_text(h, *cond, false)),
        Region::For { init, cond, step, .. } => {
            format!(
                "for {}; {}; {}",
                opt_expr(h, *init),
                expr_text(h, *cond, false),
                opt_expr(h, *step)
            )
        }
        Region::Switch { val, .. } => format!("switch {}", expr_text(h, *val, false)),
        Region::Break => "break".to_owned(),
        Region::Continue => "continue".to_owned(),
        Region::Return { val } => match val {
            Some(e) => format!("return {}", expr_text(h, *e, false)),
            None => "return".to_owned(),
        },
        Region::JumpInd { target } => format!("jump *{}", expr_text(h, *target, false)),
        Region::Goto(label) => format!("goto L{}", label.0),
        Region::Leaf(id) => format!("leaf {:#x}", block_start(h, *id)),
        Region::Opaque { reason, .. } => format!("opaque {reason:?}"),
    }
}

fn opt_expr(h: &HighFunc, e: Option<ExprId>) -> String {
    e.map(|id| expr_text(h, id, false)).unwrap_or_default()
}

fn leaf_stmts(h: &HighFunc, id: vect_ir::BlockId) -> Vec<&Stmt> {
    h.blocks
        .iter()
        .find(|b| b.id == id)
        .map(|b| b.stmts.iter().filter(|s| !s.is_terminator()).collect())
        .unwrap_or_default()
}

fn is_simple(st: &Structured, h: &HighFunc, id: RegionId, depth: usize) -> bool {
    if depth > MAX_PRINT_DEPTH {
        return true;
    }
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => is_simple(st, h, xs[0], depth + 1),
        Region::Return { .. }
        | Region::JumpInd { .. }
        | Region::Break
        | Region::Continue
        | Region::Goto(_)
        | Region::Opaque { .. } => true,
        Region::Leaf(bid) => leaf_stmts(h, *bid).len() <= 1,
        _ => false,
    }
}

fn region_inline(st: &Structured, h: &HighFunc, id: RegionId, depth: usize) -> String {
    if depth > MAX_PRINT_DEPTH {
        return ELIDED.to_owned();
    }
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => region_inline(st, h, xs[0], depth + 1),
        Region::Return { val } => match val {
            Some(e) => format!("return {}", expr_text(h, *e, false)),
            None => "return".to_owned(),
        },
        Region::JumpInd { target } => format!("jump *{}", expr_text(h, *target, false)),
        Region::Break => "break".to_owned(),
        Region::Continue => "continue".to_owned(),
        Region::Goto(label) => format!("goto L{}", label.0),
        Region::Leaf(bid) => match leaf_stmts(h, *bid).as_slice() {
            [] => "leaf".to_owned(),
            [s] => high_stmt(h, s),
            // `is_simple` сюда составной лист не пускает; на всякий случай —
            // первая строка, не паника.
            [s, ..] => high_stmt(h, s),
        },
        Region::Opaque { reason, .. } => format!("opaque {reason:?}"),
        other => structure_region(h, other),
    }
}

fn switch_arm(arm: &SwitchArm) -> String {
    match arm {
        SwitchArm::Dense(v) => format!("{v}"),
        SwitchArm::Range { lo, hi } => format!("{lo}..{hi}"),
        SwitchArm::Cluster(xs) => xs.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", "),
    }
}

fn arm_block(
    st: &Structured,
    h: &HighFunc,
    label: &str,
    body: RegionId,
    indent: usize,
    depth: usize,
) -> String {
    let pad = " ".repeat(indent.min(2 * MAX_PRINT_DEPTH));
    if is_simple(st, h, body, depth) {
        format!("{pad}{label}: {}\n", region_inline(st, h, body, depth))
    } else {
        format!("{pad}{label}:\n{}", region_text_at(st, h, body, indent + 2, depth + 1))
    }
}

fn region_text(st: &Structured, h: &HighFunc, id: RegionId, indent: usize) -> String {
    region_text_at(st, h, id, indent, 0)
}

fn region_text_at(
    st: &Structured,
    h: &HighFunc,
    id: RegionId,
    indent: usize,
    depth: usize,
) -> String {
    // Отступ растёт с глубиной, но не шире предела: вложенность в сотни
    // уровней иначе дала бы строки из килобайтов пробелов.
    let pad = " ".repeat(indent.min(2 * MAX_PRINT_DEPTH));
    if depth > MAX_PRINT_DEPTH {
        return format!("{pad}{ELIDED}\n");
    }
    let region_text = |st: &Structured, h: &HighFunc, id: RegionId, indent: usize| {
        region_text_at(st, h, id, indent, depth + 1)
    };
    let arm_block = |st: &Structured, h: &HighFunc, label: &str, body: RegionId, indent: usize| {
        arm_block(st, h, label, body, indent, depth + 1)
    };
    // Цепочка блоков — это `Seq[leaf, Seq[leaf, …]]` любой длины (DEC-3):
    // последний ребёнок `Seq` печатается в этом же кадре, как у
    // `c_print::emit_region`, иначе глубина рекурсии равна длине цепочки.
    // Текст тот же: `Seq` — склейка текстов детей с тем же отступом.
    let mut id = id;
    let mut out = String::new();
    while let Region::Seq(xs) = st.region(id) {
        let Some((&last, init)) = xs.split_last() else {
            return out;
        };
        for &child in init {
            out.push_str(&region_text(st, h, child, indent));
        }
        id = last;
    }
    out.push_str(&match st.region(id) {
        // Цикл выше разобрал все `Seq`.
        Region::Seq(_) => String::new(),
        Region::If { cond, then, els } => {
            let mut out = format!("{pad}if {}\n", expr_text(h, *cond, false));
            out.push_str(&arm_block(st, h, "then", *then, indent + 2));
            if let Some(e) = els {
                out.push_str(&arm_block(st, h, "else", *e, indent + 2));
            }
            out
        }
        Region::While { cond, body } => {
            format!(
                "{pad}while {}\n{}",
                expr_text(h, *cond, false),
                region_text(st, h, *body, indent + 2)
            )
        }
        Region::DoWhile { cond, body } => {
            format!(
                "{pad}do\n{}{pad}while {}\n",
                region_text(st, h, *body, indent + 2),
                expr_text(h, *cond, false)
            )
        }
        Region::For { init, cond, step, body } => {
            format!(
                "{pad}for {}; {}; {}\n{}",
                opt_expr(h, *init),
                expr_text(h, *cond, false),
                opt_expr(h, *step),
                region_text(st, h, *body, indent + 2)
            )
        }
        Region::Switch { val, cases, default, dispatch: _ } => {
            let mut out = format!("{pad}switch {}\n", expr_text(h, *val, false));
            for (arm, body) in cases {
                out.push_str(&arm_block(
                    st,
                    h,
                    &format!("case {}", switch_arm(arm)),
                    *body,
                    indent + 2,
                ));
            }
            if let Some(d) = default {
                out.push_str(&arm_block(st, h, "default", *d, indent + 2));
            }
            out
        }
        Region::Break => format!("{pad}break\n"),
        Region::Continue => format!("{pad}continue\n"),
        Region::Return { val } => match val {
            Some(e) => format!("{pad}return {}\n", expr_text(h, *e, false)),
            None => format!("{pad}return\n"),
        },
        Region::JumpInd { target } => format!("{pad}jump *{}\n", expr_text(h, *target, false)),
        Region::Goto(label) => format!("{pad}goto L{}\n", label.0),
        Region::Leaf(bid) => {
            let stmts = leaf_stmts(h, *bid);
            if stmts.is_empty() {
                String::new()
            } else {
                stmts.iter().map(|s| format!("{pad}{}\n", high_stmt(h, s))).collect()
            }
        }
        Region::Opaque { reason, .. } => format!("{pad}opaque {reason:?}\n"),
    });
    out
}

/// Текст подкоманды `structure`.
///
/// `complete` / `partial` — из `done`: отказ разбора это ответ, а не ошибка.
/// Диагностики — `none`, когда их нет. Слова дерева, не C.
pub fn structure(
    path: &str,
    bits: u32,
    addr: u64,
    s: &Partial<Structured>,
    h: &HighFunc,
) -> String {
    let mut out = format!(
        "{path}: {bits}-bit, structure of {addr:#x} ({})\n",
        if s.done { "complete" } else { "partial" }
    );
    if let Some(root) = s.value.root {
        out.push_str(&region_text(&s.value, h, root, 2));
    }
    out.push_str(&diagnostics_text(&s.diagnostics));
    out
}

// ── Печать C (стадия B4) ─────────────────────────────────────────────────────
//
// Текст `vectre decompile` и инструмента MCP `decompile` — одни и те же байты.
// Ядро C живёт в `vect_decomp::emit_c`; здесь только заголовок CLI и диагностики.
// Спаны в stdout не валятся (спек §6).

/// Текст подкоманды `decompile`.
///
/// `complete` / `partial` — из `done`: отказ разбора это ответ, а не ошибка.
/// Тело — C из [`Decompiled::text`]; слова дерева B3 (`then:`) сюда не попадают.
pub fn decompile_text(path: &str, bits: u32, addr: u64, d: &Partial<Decompiled>) -> String {
    let mut out = format!(
        "{path}: {bits}-bit, decompile of {addr:#x} ({})\n",
        if d.done { "complete" } else { "partial" }
    );
    out.push_str(&d.value.text);
    if !d.value.text.is_empty() && !d.value.text.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&diagnostics_text(&d.diagnostics));
    out
}

// ── Деобф (стадия G) ─────────────────────────────────────────────────────────
//
// Текст `vectre deobf` и инструмента MCP `deobf` — одни и те же байты.
// Отдельного salsa-запроса нет: `high()` уже зовёт ядро, `decompile`
// пробивает. Явный запрос печатает диагностики recovered и краткий C.

/// Виды диагностик, в сообщении которых есть `recovered`.
pub fn deobf_recovered(ds: &[Diagnostic]) -> Vec<String> {
    ds.iter().filter(|d| d.message.contains("recovered")).map(|d| format!("{:?}", d.kind)).collect()
}

/// Текст подкоманды `deobf`.
///
/// Диагностики (`recovered` / Flattening / OpaquePredicate / VmDispatcher)
/// и краткий C. `complete` / `partial` — из `done`, как у `decompile`.
pub fn deobf_text(path: &str, bits: u32, addr: u64, d: &Partial<Decompiled>) -> String {
    let mut out = format!(
        "{path}: {bits}-bit, deobf of {addr:#x} ({})\n",
        if d.done { "complete" } else { "partial" }
    );
    out.push_str(&diagnostics_text(&d.diagnostics));
    out.push_str(&d.value.text);
    if !d.value.text.is_empty() && !d.value.text.ends_with('\n') {
        out.push('\n');
    }
    out
}

// ── Типы (стадия C) ──────────────────────────────────────────────────────────
//
// Текст `vectre types` и инструмента MCP `types` — одни и те же байты.
// Полный TPI не валится: только пользовательские и выведенные `T_N`.

/// Одна строка структуры — для `TypesOut.structs` и отладки.
pub fn type_struct_line(store: &TypeStore, id: TypeId) -> Option<String> {
    let Type::Struct { name, size, fields } = store.get(id) else {
        return None;
    };
    if !printable_struct_name(name) {
        return None;
    }
    let fields: Vec<String> = fields
        .iter()
        .map(|f| format!("{} @{} {}", f.name, f.offset, type_name(store, f.ty)))
        .collect();
    Some(format!("struct {name} size {size} {{ {} }}", fields.join("; ")))
}

/// Текст подкоманды `types`.
///
/// `complete` / `partial` — из `done`. Нет PDB — выведенные `T_N`, не ошибка.
pub fn types(path: &str, bits: u32, addr: u64, t: &Partial<TypeStore>) -> String {
    let mut lines: Vec<String> =
        t.value.iter().filter_map(|(id, _)| type_struct_line(&t.value, id)).collect();
    lines.sort();
    let mut out = format!(
        "{path}: {bits}-bit, types of {addr:#x} ({})\n",
        if t.done { "complete" } else { "partial" }
    );
    let _ = writeln!(out, "  structs: {}", lines.len());
    for line in &lines {
        let _ = writeln!(out, "    {line}");
    }
    out.push_str(&diagnostics_text(&t.diagnostics));
    out
}

fn printable_struct_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if let Some(rest) = name.strip_prefix("T_") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// C type name for a [`TypeId`] — shared by `types` text and Local Types.
pub fn type_c_name(store: &TypeStore, id: TypeId) -> String {
    type_name(store, id)
}

/// Byte size of a type. Arrays without a count are 0 — we do not invent a length.
pub fn type_byte_size(store: &TypeStore, id: TypeId) -> u32 {
    match store.get(id) {
        Type::Int { size, .. } | Type::Float { size } | Type::Unknown { size } => u32::from(*size),
        Type::Ptr { size, .. } => u32::from(*size),
        Type::Void => 0,
        Type::Struct { size, .. } => *size,
        Type::Array { elem, count } => {
            count.unwrap_or(0).saturating_mul(type_byte_size(store, *elem))
        }
    }
}

/// IDA-like C definition for a named struct: offsets, field types, honest padding.
///
/// No XREF comments — this crate does not have type xrefs. Other kinds (ints,
/// pointers interned as dependencies) return `None`; they are not Local Types.
pub fn type_c_definition(store: &TypeStore, id: TypeId) -> Option<String> {
    let Type::Struct { name, size, fields } = store.get(id) else {
        return None;
    };
    if name.is_empty() {
        return None;
    }
    Some(format_struct_definition(store, name, *size, fields))
}

/// Named structs in the arena, in `TypeId` order. Empty-name / non-struct
/// entries are omitted — those are interned dependents, not a parallel list.
pub fn local_type_entries(store: &TypeStore) -> Vec<(TypeId, String, u32, String)> {
    store
        .iter()
        .filter_map(|(id, ty)| {
            let Type::Struct { name, size, .. } = ty else {
                return None;
            };
            if name.is_empty() {
                return None;
            }
            let def = type_c_definition(store, id)?;
            Some((id, name.clone(), *size, def))
        })
        .collect()
}

fn format_struct_definition(
    store: &TypeStore,
    name: &str,
    size: u32,
    fields: &[vect_types::Field],
) -> String {
    let mut fields: Vec<&vect_types::Field> = fields.iter().collect();
    fields.sort_by_key(|f| f.offset);
    let mut out = String::new();
    let _ = writeln!(out, "{:08X} struct {name}  // sizeof={size:#x}", 0u32);
    let _ = writeln!(out, "{{");
    let mut cursor = 0u32;
    for field in fields {
        if field.offset > cursor {
            emit_padding(&mut out, cursor, field.offset - cursor);
        }
        let ty = type_name(store, field.ty);
        let _ = writeln!(out, "{:08X}   {ty} {};", field.offset, field.name);
        cursor = cursor.max(field.offset.saturating_add(type_byte_size(store, field.ty)));
    }
    if size > cursor {
        emit_padding(&mut out, cursor, size - cursor);
    }
    let _ = writeln!(out, "}};");
    out
}

fn emit_padding(out: &mut String, offset: u32, len: u32) {
    if len == 0 {
        return;
    }
    if len == 1 {
        let _ = writeln!(out, "{offset:08X}   // padding byte");
    } else {
        let _ = writeln!(out, "{offset:08X}   // padding {len} bytes");
    }
}

fn type_name(store: &TypeStore, id: TypeId) -> String {
    match store.get(id) {
        Type::Int { signed: true, size: 1 } => "int8_t".to_owned(),
        Type::Int { signed: true, size: 2 } => "int16_t".to_owned(),
        Type::Int { signed: true, size: 4 } => "int32_t".to_owned(),
        Type::Int { signed: true, size: 8 } => "int64_t".to_owned(),
        Type::Int { signed: false, size: 1 } => "uint8_t".to_owned(),
        Type::Int { signed: false, size: 2 } => "uint16_t".to_owned(),
        Type::Int { signed: false, size: 4 } => "uint32_t".to_owned(),
        Type::Int { signed: false, size: 8 } => "uint64_t".to_owned(),
        Type::Int { signed, size } => {
            format!("{}int{}_t", if *signed { "" } else { "u" }, size.saturating_mul(8))
        }
        Type::Float { size } if *size == 4 => "float".to_owned(),
        Type::Float { .. } => "double".to_owned(),
        Type::Ptr { pointee, .. } => format!("{} *", type_name(store, *pointee)),
        Type::Struct { name, .. } => format!("struct {name}"),
        Type::Void => "void".to_owned(),
        Type::Unknown { size } => format!("unk:{size}"),
        Type::Array { elem, count } => match count {
            Some(n) => format!("{}[{n}]", type_name(store, *elem)),
            None => format!("{}[]", type_name(store, *elem)),
        },
    }
}
