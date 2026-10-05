//! Имена кадра в операндах (LST-2): `mov eax, [ebp+arg_4]`,
//! `lea ecx, [esp+18h+var_8]` — как у IDA, но только там, где кадр
//! ([`crate::frame`]) это доказал.
//!
//! **Откуда смещение.** Для инструкции с явным операндом памяти на базе
//! `esp`/`ebp` (`rsp`/`rbp`) берутся операции SSA с её адресом: чтение
//! операнда — `Load`, запись — `Store`, чтение-запись — оба, `lea` —
//! последняя операция с выходом-адресом. Их адрес по кадру —
//! `Known(k)` / `Indexed(k)`, то есть «SP на входе + k». Явный ли это
//! операнд или неявное обращение (`push [ebp+8]` читает операнд и пишет в
//! `[esp-4]`; `call` кладёт адрес возврата), решает доступ операнда
//! (`vect_disasm::MemOperand::access`), а не текст. Имя даётся, только если
//! все подходящие обращения сходятся на одном `k`; иначе — операнд как
//! есть. Кадр, который не досчитан (`BudgetExhausted`) или не построен
//! (отказ лифтера/SSA), имён не даёт вовсе.
//!
//! **Имена — правило IDA.** База кадра `base` — `-ptr`, если функция держит
//! указатель кадра на сохранённом `ebp` (`push ebp; mov ebp, esp`: какой-то
//! операнд с базой `ebp` видит её как «SP на входе − ptr»), иначе `0`.
//! Аргумент — `arg_N`, `N = k − ptr` (первый стековый — `arg_0`); локальная
//! — `var_N`, `N = base − k`; адрес возврата и сохранённый `ebp`
//! (`base ≤ k < ptr`) имени не получают. Числа — hex без суффикса. Операнд
//! внутри слота кадра — имя слота и смещение (`var_28+8`). Показ:
//! `[reg + остаток + имя]`, где остаток `base − (reg относительно входа)` —
//! `[ebp+arg_4]` (остаток 0), `[esp+18h+var_8]`.
//!
//! Пользовательских имён переменных кадра в VectRE нет (правки проекта —
//! имена функций и комментарии), поэтому имена только автоматические.

mod tokens;

use std::collections::BTreeMap;

use vect_analysis::CodeSource;
use vect_decomp::DiagnosticKind;
use vect_decomp::frame::Rel;
use vect_disasm::{MemAccess, MemBase};
use vect_ir::{OpCode, Operand, Space};

use crate::decomp_query::transient::transient;
use crate::queries::{Function, cfg, disassembler, functions, stack_purge};
use crate::{Db, ImageInput, PageSource, frame_facts};

pub use tokens::{FramedKind, FramedTok, frame_named};

/// Операнд инструкции, адрес которого кадр знает.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StackOperand {
    /// Адрес инструкции.
    pub addr: u64,
    /// Адрес операнда относительно SP на входе (без индекса).
    pub offset: i64,
    /// Смещение операнда в коде (`[ebp+0Ch]` — 12).
    pub disp: i64,
    /// База — указатель кадра (`ebp`/`rbp`), а не стека.
    pub fp: bool,
}

impl StackOperand {
    /// Базовый регистр относительно SP на входе.
    pub fn reg(&self) -> i64 {
        self.offset - self.disp
    }
}

/// Переменная кадра, на которую ссылается хоть один операнд.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameVar {
    /// Начало относительно SP на входе.
    pub offset: i64,
    /// Ширина: слот кадра, иначе ширина доступа (`0` — не известна, `lea`).
    pub size: u32,
}

/// Имена кадра функции для листинга (см. модуль).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct FrameRefs {
    /// База имён относительно SP на входе: `-ptr` или `0`.
    pub base: i64,
    pub ptr: u8,
    /// По адресу инструкции.
    pub ops: Vec<StackOperand>,
    /// По возрастанию `offset`, без пересечений.
    pub vars: Vec<FrameVar>,
}

/// Как показать операнд: что стоит в коде и что поставить вместо смещения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameOperand {
    /// Смещение операнда в коде — сверка с текстом.
    pub disp: i64,
    /// Число перед именем (`[esp+18h+var_8]` — `0x18`; `0` — нет).
    pub residual: i64,
    pub name: String,
    /// Смещение внутри переменной (`var_28+8` — 8).
    pub extra: i64,
}

impl FrameRefs {
    /// Имя переменной, начатой на `offset`; `None` — адрес возврата или
    /// сохранённый указатель кадра.
    pub fn name_of(&self, offset: i64) -> Option<String> {
        let ptr = i64::from(self.ptr);
        if offset >= ptr {
            Some(format!("arg_{:X}", offset - ptr))
        } else if offset < self.base {
            Some(format!("var_{:X}", self.base - offset))
        } else {
            None
        }
    }

    /// Переменная, в которой лежит `offset`.
    pub fn var_at(&self, offset: i64) -> Option<&FrameVar> {
        let i = self.vars.partition_point(|v| v.offset <= offset).checked_sub(1)?;
        let v = &self.vars[i];
        (offset < v.offset + i64::from(v.size.max(1))).then_some(v)
    }

    /// Операнд инструкции `addr` с именем; `None` — имени нет.
    pub fn operand(&self, addr: u64) -> Option<FrameOperand> {
        let i = self.ops.binary_search_by_key(&addr, |o| o.addr).ok()?;
        let op = &self.ops[i];
        let var = self.var_at(op.offset)?;
        Some(FrameOperand {
            disp: op.disp,
            residual: self.base - op.reg(),
            name: self.name_of(var.offset)?,
            extra: op.offset - var.offset,
        })
    }

    /// Определение переменной для заголовка функции, как у IDA: `dword
    /// ptr -8` (смещение — от базы имён); `None` — у неё нет имени.
    pub fn definition(&self, v: &FrameVar) -> Option<String> {
        self.name_of(v.offset)?;
        Some(format!("{} ptr {}", size_word(v.size), signed(v.offset - self.base)))
    }
}

/// Слово ширины IDA: массив и неизвестная ширина — `byte`.
fn size_word(size: u32) -> &'static str {
    match size {
        2 => "word",
        4 => "dword",
        8 => "qword",
        10 => "tbyte",
        16 => "xmmword",
        32 => "ymmword",
        _ => "byte",
    }
}

/// Число как его пишет NASM-форматтер iced: до 9 — десятичное, дальше —
/// hex с `h` (и `0` перед буквой).
pub fn nasm_number(v: u64) -> String {
    if v <= 9 {
        return v.to_string();
    }
    let hex = format!("{v:X}h");
    if hex.starts_with(|c: char| c.is_ascii_alphabetic()) { format!("0{hex}") } else { hex }
}

/// [`nasm_number`] со знаком: `-8`, `0Ch`.
fn signed(v: i64) -> String {
    if v < 0 { format!("-{}", nasm_number(v.unsigned_abs())) } else { nasm_number(v as u64) }
}

/// Обращения к кадру операций одной инструкции.
#[derive(Default)]
struct Seen {
    loads: Vec<i64>,
    stores: Vec<i64>,
    /// Последний выход-адрес не-`Load`/`Store` операции (`lea`).
    address: Option<i64>,
}

fn frame_offset(rel: &[Rel], op: &Operand) -> Option<i64> {
    let Operand::Value(v) = op else { return None };
    match rel.get(v.index()) {
        Some(Rel::Known(k) | Rel::Indexed(k)) => Some(*k),
        _ => None,
    }
}

/// Одно `k` на все обращения, иначе `None`.
fn single(ks: impl IntoIterator<Item = i64>) -> Option<i64> {
    let mut it = ks.into_iter();
    let first = it.next()?;
    it.all(|k| k == first).then_some(first)
}

/// Имена кадра функции `f` (см. модуль) — L1: десятки записей на функцию,
/// а кадр и SSA только своей функции строит транзитно и мемо L2 не
/// оставляет (MEM-1a), как [`crate::frame_facts`].
#[salsa::tracked(returns(ref))]
pub fn frame_refs<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FrameRefs {
    let _prof = prof_core::profile_scope!("db::frame_refs", "{:#x}", f.entry(db));
    let t = transient(db, img, f);
    let fr = t.frame(db, img, f);
    if fr.value.rel.is_empty()
        || fr.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted)
    {
        return FrameRefs::default();
    }
    let Ok(ssa) = &t.ssa else { return FrameRefs::default() };
    let rel = &fr.value.rel;
    let mut seen: BTreeMap<u64, Seen> = BTreeMap::new();
    for b in &ssa.blocks {
        for (i, op) in b.ops.iter().enumerate() {
            match op.code {
                OpCode::Load => {
                    if let Some(k) = op.inputs.first().and_then(|a| frame_offset(rel, a)) {
                        seen.entry(op.addr).or_default().loads.push(k);
                    }
                }
                OpCode::Store => {
                    // Адрес возврата кладёт сам вызов — не операнд.
                    let ret_addr = b.ops.get(i + 1).is_some_and(|n| {
                        matches!(n.code, OpCode::Call | OpCode::CallInd) && n.addr == op.addr
                    });
                    if !ret_addr
                        && let Some(k) = op.inputs.first().and_then(|a| frame_offset(rel, a))
                    {
                        seen.entry(op.addr).or_default().stores.push(k);
                    }
                }
                _ => {
                    if let Some(k) = op.output.and_then(|o| frame_offset(rel, &Operand::Value(o))) {
                        seen.entry(op.addr).or_default().address = Some(k);
                    }
                }
            }
        }
    }
    let parsed = img.parsed(db);
    // LST-4: кадр x86 не сошёлся — за вызовом, чьей очистки стека мы не
    // знаем (косвенный — импорт stdcall, цель вне `functions`), смещение SP
    // взято в предположении «вызываемый не чистит» и может быть неверным
    // (`Engine.dll`: `[esp+14h+arg_8]` у IDA и `var_8` у нас после
    // `call RegOpenKeyExA`). Такие операнды — «не доказано», без имени.
    let unsure = if parsed.bits() == 32 && !fr.value.balanced {
        after_unknown_purge(db, img, f, &t.low)
    } else {
        Unsure::default()
    };
    seen.retain(|&addr, _| !unsure.covers(addr));
    let ptr = (parsed.bits() / 8) as u8;
    let dis = disassembler(parsed.bits());
    let src = PageSource::new(db, img);
    let mut ops: Vec<StackOperand> = Vec::new();
    let mut sizes: Vec<(i64, u16)> = Vec::new();
    for (&addr, s) in &seen {
        let Some(bytes) = (1..=dis.max_insn_len()).rev().find_map(|n| src.bytes_at(addr, n)) else {
            continue;
        };
        let Some(m) = dis.mem_operand(&bytes, addr) else { continue };
        // LST-4: `lea rbp,[rsp-27h]` — кадр ставится, переменной там нет
        // (сверка с IDA на `powrprof.dll`: 17 таких «var_N» у VectRE).
        if m.frame_setup {
            continue;
        }
        let fp = match m.base {
            MemBase::Sp => false,
            MemBase::Fp => true,
            MemBase::Other | MemBase::None => continue,
        };
        let offset = match m.access {
            MemAccess::Read => single(s.loads.iter().copied()),
            MemAccess::Write => single(s.stores.iter().copied()),
            MemAccess::ReadWrite => single(s.loads.iter().chain(&s.stores).copied()),
            MemAccess::Address => s.address,
        };
        let Some(offset) = offset else { continue };
        ops.push(StackOperand { addr, offset, disp: m.disp, fp });
        sizes.push((offset, m.size));
    }
    let p = i64::from(ptr);
    let base = if ops.iter().any(|o| o.fp && o.reg() == -p) { -p } else { 0 };
    let nameable = |k: i64| k >= p || k < base;
    ops.retain(|o| nameable(o.offset));
    // Переменные: слот кадра, где лежит операнд, иначе сам операнд.
    let slots = &fr.value.slots;
    let mut vars: Vec<FrameVar> = Vec::new();
    for &(k, size) in &sizes {
        if !nameable(k) {
            continue;
        }
        let slot = slots.iter().find(|s| s.offset <= k && k < s.offset + i64::from(s.size.max(1)));
        let var = match slot {
            Some(s) if nameable(s.offset) => FrameVar { offset: s.offset, size: s.size },
            _ => FrameVar { offset: k, size: u32::from(size) },
        };
        vars.push(var);
    }
    vars.sort_by_key(|v| (v.offset, std::cmp::Reverse(v.size)));
    vars.dedup_by_key(|v| v.offset);
    // Пересечения (операнд без слота внутри другого) — внутренний уходит:
    // его операнд назовётся `внешний+N`.
    let mut kept: Vec<FrameVar> = Vec::with_capacity(vars.len());
    for v in vars {
        match kept.last() {
            Some(last) if v.offset < last.offset + i64::from(last.size) => {}
            _ => kept.push(v),
        }
    }
    FrameRefs { base, ptr, ops, vars: kept }
}

/// Где SP функции может быть неверен: за вызовом с неизвестной очисткой
/// стека — остаток его блока и всё, что достижимо из блока дальше.
#[derive(Default)]
struct Unsure {
    /// Блоки целиком: `(start, end)`.
    blocks: Vec<(u64, u64)>,
    /// Хвосты блоков: от адреса за вызовом до конца блока.
    tails: Vec<(u64, u64)>,
}

impl Unsure {
    fn covers(&self, addr: u64) -> bool {
        let inside = |&(s, e): &(u64, u64)| s <= addr && addr < e;
        self.blocks.iter().any(inside) || self.tails.iter().any(inside)
    }
}

fn after_unknown_purge<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    low: &vect_analysis::LiftedFunc,
) -> Unsure {
    let found = functions(db, img);
    let graph = cfg(db, img, f);
    let mut out = Unsure::default();
    let mut stack = Vec::new();
    let mut reached = std::collections::BTreeSet::new();
    for (id, op) in low.ir.ops() {
        let known = match op.code {
            OpCode::Call => {
                // Очистка доказана, если кадр вызываемого сошёлся:
                // `__alloca_probe` двигает ESP на EAX — его `ret` ничего не
                // говорит (`Engine.dll`: кадр 0xD5050 байт, `arg_D5064`).
                op.inputs.first().filter(|t| t.space == Space::Const).is_some_and(|t| {
                    let callee = Function::new(db, t.offset);
                    found.binary_search(&t.offset).is_ok()
                        && stack_purge(db, img, callee).is_some()
                        && frame_facts(db, img, callee).sp_balanced
                })
            }
            OpCode::CallInd => false,
            _ => continue,
        };
        if known {
            continue;
        }
        let at = low.ir.addr_of(id);
        let Some(b) = graph.block_at(at) else { continue };
        let block = graph.block(b);
        out.tails.push((at + 1, block.end));
        stack.extend(block.succs.iter().copied());
    }
    while let Some(b) = stack.pop() {
        if !reached.insert(b) {
            continue;
        }
        let block = graph.block(b);
        out.blocks.push((block.start, block.end));
        stack.extend(block.succs.iter().copied());
    }
    out
}
