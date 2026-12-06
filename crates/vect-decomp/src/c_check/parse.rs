//! Разбор напечатанного C в дерево операторов: ровно та грамматика, которую
//! печатает `emit_c` (оператор на строке, блок открывается ` {` в конце
//! строки и закрывается строкой `}`).
use std::collections::HashMap;

use super::CheckSkip;
mod abi_tail;
mod frame_memory;
pub(super) use frame_memory::escaped_to_callee;

/// Чтение: (номер имени, строка).
pub(super) type Reads = Vec<(usize, u32)>;

/// Функция: имена, объявленные ли они, тело.
pub(super) struct Func {
    /// Номер → имя (параметры, объявленные локальные, затем необъявленные,
    /// похожие на локальные: `v12`, `s0`, `s_m8`, `a3`).
    pub names: Vec<String>,
    /// Объявлено ли имя (параметр или объявление в начале тела).
    pub declared: Vec<bool>,
    /// Определены на входе: параметры (объявления с инициализатором — первые
    /// операторы `body`).
    pub entry_defs: Vec<usize>,
    /// Parameters the body declares: a `double aN_f` of the header becomes
    /// `uint64_t aN = __vect_f64_to_bits(aN_f);` (`c_print` `fp`), and `aN`
    /// is the parameter's name from then on — `(name, line of that
    /// declaration)`.
    pub body_params: Vec<(usize, u32)>,
    pub body: Vec<S>,
}

/// Оператор C.
pub(super) enum S {
    /// A byte-memory store reads its value once, then defines each byte.
    MemoryStore {
        reads: Reads,
        defs: Vec<usize>,
        line: u32,
    },
    /// A call defines the frame bytes above an address it is given.
    CalleeWrites(std::ops::Range<usize>),
    /// Простой оператор: чтения, затем определение; `ends` — дальше по
    /// этому пути управление не идёт (`return`, переход без возврата).
    Simple {
        reads: Reads,
        def: Option<usize>,
        ends: bool,
        line: u32,
    },
    If {
        cond: Cond,
        then: Vec<S>,
        els: Option<Vec<S>>,
    },
    While {
        cond: Cond,
        body: Vec<S>,
    },
    DoWhile {
        body: Vec<S>,
        cond: Cond,
    },
    For {
        init: Reads,
        cond: Cond,
        step: Reads,
        body: Vec<S>,
    },
    Switch {
        val: Reads,
        body: Vec<S>,
        default: bool,
    },
    /// `case N:` или `default:` в теле `switch`.
    Case,
    Label(String),
    Goto(String),
    Break,
    Continue,
}

/// Условие: чтения и, если это целая константа, её истинность (`while (16)`
/// — бесконечный цикл с выходом по `break`, ветви «ложь» нет).
pub(super) struct Cond {
    pub reads: Reads,
    pub known: Option<bool>,
}

/// Истинность условия-константы: скобки, касты к целому и число.
fn const_truth(expr: &str) -> Option<bool> {
    let mut t: String =
        expr.chars().filter(|c| !c.is_whitespace() && *c != '(' && *c != ')').collect();
    loop {
        let before = t.len();
        for ty in [
            "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t",
            "int64_t",
        ] {
            if let Some(r) = t.strip_prefix(ty) {
                t = r.to_owned();
            }
        }
        if t.len() == before {
            break;
        }
    }
    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.bytes().any(|b| b != b'0'))
}

/// Чем кончился блок.
enum Closer {
    Brace,
    Else,
    DoWhile(Cond),
    End,
}

struct Parser {
    lines: Vec<(u32, String)>,
    pos: usize,
    index: HashMap<String, usize>,
    names: Vec<String>,
    declared: Vec<bool>,
    frame_arrays: HashMap<String, usize>,
    /// Имена `#define` перед функцией (данные образа: `aFoo` — адрес
    /// строки, `dword_X` — `(*(uint32_t *)X)`): не переменные — ни чтения,
    /// ни определения.
    macros: std::collections::HashSet<String>,
    /// Bytes call statements define through their arguments, by line
    /// ([`frame_memory::written_by_callee`]).
    callee_writes: HashMap<u32, Vec<(String, String, usize)>>,
    /// Frame arrays whose address a call statement passes, by line
    /// ([`frame_memory::escaped_to_callee`]).
    callee_escapes: HashMap<u32, Vec<(String, usize)>>,
    /// Frame array → the frame offset its declaration says it reaches
    /// ([`crate::c_check::FRAME_TOP`]).
    frame_tops: HashMap<String, i64>,
    /// Array → the lowest byte some call defines, and that byte's number.
    passed_bytes: HashMap<String, (usize, usize)>,
}

const KEYWORDS: &[&str] = &[
    "return", "goto", "break", "continue", "case", "default", "if", "while", "do", "for", "switch",
];

pub(super) fn parse(text: &str) -> Result<Func, CheckSkip> {
    let all: Vec<&str> = text.lines().collect();
    if all.iter().any(|l| l.contains("печать C прервана")) {
        return Err(CheckSkip::Truncated);
    }
    let header = all
        .iter()
        .rposition(|l| {
            !l.starts_with(' ')
                && !l.starts_with("static ")
                && l.ends_with(") {")
                && l.contains('(')
        })
        .ok_or(CheckSkip::NoFunction)?;
    if let Some(i) = abi_tail::bad_helper(&all, header) {
        return Err(CheckSkip::Unparsed { line: i as u32 + 1, text: all[i].into() });
    }
    let mut p = Parser {
        lines: Vec::new(),
        pos: 0,
        index: HashMap::new(),
        names: Vec::new(),
        declared: Vec::new(),
        frame_arrays: HashMap::new(),
        macros: all[..header].iter().filter_map(|l| macro_name(l)).map(str::to_owned).collect(),
        callee_writes: HashMap::new(),
        callee_escapes: HashMap::new(),
        frame_tops: HashMap::new(),
        passed_bytes: HashMap::new(),
    };
    let mut entry_defs = Vec::new();
    for name in params(all[header]) {
        let i = p.declare(&name);
        entry_defs.push(i);
    }
    let mut end = all.len();
    for (k, l) in all.iter().enumerate().skip(header + 1) {
        if *l == "}" {
            end = k;
            break;
        }
    }
    if all[header].starts_with("__declspec(naked)") {
        if !abi_tail::valid(&all, header, end) {
            let line = header + 2;
            let text = all.get(header + 1).copied().unwrap_or_default().into();
            return Err(CheckSkip::Unparsed { line: line as u32, text });
        }
        let body =
            vec![S::Simple { reads: Vec::new(), def: None, ends: true, line: header as u32 + 2 }];
        return Ok(Func {
            names: p.names,
            declared: p.declared,
            entry_defs,
            body_params: Vec::new(),
            body,
        });
    }
    for (k, l) in all.iter().enumerate().take(end).skip(header + 1) {
        let writes = frame_memory::written_by_callee(l);
        if !writes.is_empty() {
            p.callee_writes.insert(k as u32 + 1, writes);
        }
        if let Some((name, top)) = frame_memory::frame_top(l) {
            p.frame_tops.insert(name, top);
        }
        let escapes = frame_memory::escaped_to_callee(l);
        if !escapes.is_empty() {
            p.callee_escapes.insert(k as u32 + 1, escapes);
        }
        p.lines.push((k as u32 + 1, strip_comments(l)));
    }
    // Объявления — подряд в начале тела, отступ ровно 4.
    let mut body = Vec::new();
    let mut body_params = Vec::new();
    while p.pos < p.lines.len() {
        let (no, ref raw) = p.lines[p.pos];
        if let Some((name, size)) = frame_memory::array_declaration(raw) {
            let name = name.to_owned();
            p.declare(&name);
            p.frame_arrays.insert(name.clone(), size);
            p.number_passed_bytes(&name);
            p.pos += 1;
            continue;
        }
        let Some((name, init)) = declaration(raw) else { break };
        let name = name.to_owned();
        let init = init.map(str::to_owned);
        p.pos += 1;
        let i = p.declare(&name);
        if init.as_deref().is_some_and(|init| float_param_entry(&name, init, &p, &entry_defs)) {
            body_params.push((i, no));
        }
        if let Some(init) = init {
            let reads = p.reads(&init, no);
            body.push(S::Simple { reads, def: Some(i), ends: false, line: no });
        }
    }
    let (rest, closer) = p.block()?;
    if !matches!(closer, Closer::End) {
        let (no, text) = p.lines.get(p.pos.saturating_sub(1)).cloned().unwrap_or_default();
        return Err(CheckSkip::Unparsed { line: no, text });
    }
    body.extend(rest);
    Ok(Func { names: p.names, declared: p.declared, entry_defs, body_params, body })
}

/// `NAME = __vect_f64_to_bits(NAME_f)` with `NAME_f` a header parameter and
/// `NAME` a parameter name `aN`: the entry bits of a `double` parameter
/// ([`Func::body_params`]).
fn float_param_entry(name: &str, init: &str, p: &Parser, entry_defs: &[usize]) -> bool {
    let is_param_name = name
        .strip_prefix('a')
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
    let float = format!("{name}_f");
    let bits = |n: u32| init == format!("__vect_f{n}_to_bits({float})");
    is_param_name
        && (bits(64) || bits(32))
        && p.index.get(&float).is_some_and(|i| entry_defs.contains(i))
}

/// Имена параметров: последний идентификатор каждого элемента последнего
/// сбалансированного списка `( … )` перед ` {`.
fn params(header: &str) -> Vec<String> {
    let bytes = header.as_bytes();
    let Some(close) = header.rfind(')') else { return Vec::new() };
    let mut depth = 0i32;
    let mut open = None;
    for k in (0..=close).rev() {
        match bytes[k] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    open = Some(k);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(open) = open else { return Vec::new() };
    header[open + 1..close]
        .split(',')
        .filter_map(|piece| {
            let piece = piece.trim();
            let name: String = piece
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            (!name.is_empty() && name != "void" && name.len() < piece.len()).then_some(name)
        })
        .collect()
}

/// Объявление `TYPE NAME[ = INIT];` с отступом 4 → (имя, инициализатор).
fn declaration(line: &str) -> Option<(&str, Option<&str>)> {
    let t = line.strip_prefix("    ")?;
    if t.starts_with(' ') {
        return None;
    }
    let t = t.strip_suffix(';')?;
    let (left, init) = match t.split_once(" = ") {
        Some((l, r)) => (l, Some(r)),
        None => (t, None),
    };
    if left.contains('(') || !left.contains(' ') {
        return None;
    }
    let first = left.split(' ').next()?;
    if KEYWORDS.contains(&first) {
        return None;
    }
    let name = left.rsplit([' ', '*']).next()?;
    (is_ident(name) && name.len() < left.len()).then_some((name, init))
}

fn is_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Имя похоже на локальную печати: `vN…`, `aN`, `sN`, `s_mN`.
fn local_like(s: &str) -> bool {
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    if let Some(r) = s.strip_prefix("s_m") {
        return digits(r);
    }
    if let Some(r) = s.strip_prefix('s').or_else(|| s.strip_prefix('a')) {
        return digits(r);
    }
    s.strip_prefix('v').is_some_and(|r| {
        let head: String = r.chars().take_while(char::is_ascii_digit).collect();
        !head.is_empty()
    })
}

fn strip_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(k) = rest.find("/*") {
        out.push_str(&rest[..k]);
        match rest[k + 2..].find("*/") {
            Some(e) => rest = &rest[k + 2 + e + 2..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out.trim_end().to_owned()
}

impl Parser {
    fn declare(&mut self, name: &str) -> usize {
        let i = self.name_index(name);
        self.declared[i] = true;
        i
    }

    fn name_index(&mut self, name: &str) -> usize {
        if let Some(&i) = self.index.get(name) {
            return i;
        }
        let i = self.names.len();
        self.index.insert(name.to_owned(), i);
        self.names.push(name.to_owned());
        self.declared.push(false);
        i
    }

    /// Имена локальных и параметров в выражении (поле после `->`/`.` — нет).
    fn reads(&mut self, expr: &str, line: u32) -> Reads {
        let b = expr.as_bytes();
        let mut out = Vec::new();
        let mut k = 0;
        while k < b.len() {
            let c = b[k];
            if c.is_ascii_digit() {
                while k < b.len() && (b[k].is_ascii_alphanumeric() || b[k] == b'_') {
                    k += 1;
                }
                continue;
            }
            if !(c.is_ascii_alphabetic() || c == b'_') {
                k += 1;
                continue;
            }
            let start = k;
            while k < b.len() && (b[k].is_ascii_alphanumeric() || b[k] == b'_') {
                k += 1;
            }
            let before = expr[..start].trim_end();
            if before.ends_with("->") || before.ends_with('.') {
                continue;
            }
            // `&s_m16` — адрес, не чтение значения: печать ставит унарный
            // `&` вплотную к имени, бинарные `&`/`&&` — с пробелами.
            if start > 0
                && b[start - 1] == b'&'
                && (start < 2 || b[start - 2] != b'&')
                && !abi_tail::reads_address_operand(before, &expr[k..])
            {
                continue;
            }
            let word = &expr[start..k];
            if let Some((end, reads)) = self.frame_load(expr, start, k, line) {
                out.extend(reads);
                k = end;
                continue;
            }
            if self.macros.contains(word) {
                continue;
            }
            if self.index.contains_key(word) || local_like(word) {
                let i = self.name_index(word);
                out.push((i, line));
            }
        }
        out
    }

    fn cond(&mut self, expr: &str, line: u32) -> Cond {
        let known = if expr.trim().is_empty() { Some(true) } else { const_truth(expr) };
        Cond { reads: self.reads(expr, line), known }
    }

    fn unparsed(&self, no: u32, text: &str) -> CheckSkip {
        CheckSkip::Unparsed { line: no, text: text.to_owned() }
    }

    /// Операторы до закрывающей строки блока (или конца тела).
    fn block(&mut self) -> Result<(Vec<S>, Closer), CheckSkip> {
        let mut out = Vec::new();
        while self.pos < self.lines.len() {
            let (no, line) = self.lines[self.pos].clone();
            self.pos += 1;
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if t == "}" {
                return Ok((out, Closer::Brace));
            }
            if t == "} else {" {
                return Ok((out, Closer::Else));
            }
            if let Some(c) = t.strip_prefix("} while ").and_then(|r| r.strip_suffix(';')) {
                let cond = self.cond(c, no);
                return Ok((out, Closer::DoWhile(cond)));
            }
            out.push(self.statement(no, t)?);
            out.extend(self.callee_writes(no));
        }
        Ok((out, Closer::End))
    }

    fn closed(&mut self, no: u32, t: &str) -> Result<Vec<S>, CheckSkip> {
        match self.block()? {
            (body, Closer::Brace) => Ok(body),
            _ => Err(self.unparsed(no, t)),
        }
    }

    fn statement(&mut self, no: u32, t: &str) -> Result<S, CheckSkip> {
        if let Some(c) = t.strip_prefix("if ").and_then(|r| r.strip_suffix(" {")) {
            let cond = self.cond(c, no);
            let (then, closer) = self.block()?;
            let els = match closer {
                Closer::Brace => None,
                Closer::Else => Some(self.closed(no, t)?),
                _ => return Err(self.unparsed(no, t)),
            };
            return Ok(S::If { cond, then, els });
        }
        if let Some(c) = t.strip_prefix("while ").and_then(|r| r.strip_suffix(" {")) {
            let cond = self.cond(c, no);
            let body = self.closed(no, t)?;
            return Ok(S::While { cond, body });
        }
        if t == "do {" {
            return match self.block()? {
                (body, Closer::DoWhile(cond)) => Ok(S::DoWhile { body, cond }),
                _ => Err(self.unparsed(no, t)),
            };
        }
        if let Some(h) = t.strip_prefix("for (").and_then(|r| r.strip_suffix(") {")) {
            let parts = split_top(h, ';');
            if parts.len() != 3 {
                return Err(self.unparsed(no, t));
            }
            let init = self.reads(parts[0], no);
            let cond = self.cond(parts[1], no);
            let step = self.reads(parts[2], no);
            let body = self.closed(no, t)?;
            return Ok(S::For { init, cond, step, body });
        }
        if let Some(v) = t.strip_prefix("switch ").and_then(|r| r.strip_suffix(" {")) {
            let val = self.reads(v, no);
            let body = self.closed(no, t)?;
            let default = body.iter().any(|s| matches!(s, S::Label(l) if l == "default"));
            let body = body
                .into_iter()
                .map(|s| match s {
                    S::Label(l) if l == "default" => S::Case,
                    s => s,
                })
                .collect();
            return Ok(S::Switch { val, body, default });
        }
        if t == "default:" {
            return Ok(S::Label("default".into()));
        }
        if t.starts_with("case ") && t.ends_with(':') {
            return Ok(S::Case);
        }
        if let Some(l) = t.strip_suffix(':').filter(|l| l.starts_with("L_") && is_ident(l)) {
            return Ok(S::Label(l.to_owned()));
        }
        if let Some(l) = t.strip_prefix("goto ").and_then(|r| r.strip_suffix(';')) {
            return Ok(S::Goto(l.to_owned()));
        }
        if t == "break;" {
            return Ok(S::Break);
        }
        if t == "continue;" {
            return Ok(S::Continue);
        }
        let Some(body) = t.strip_suffix(';') else {
            return Err(self.unparsed(no, t));
        };
        if body.starts_with("__vect_frame_store") {
            return self.frame_store(body, no).ok_or_else(|| self.unparsed(no, t));
        }
        if body.starts_with("memset(__vect_frame_") {
            return self.frame_zero16(body, no).ok_or_else(|| self.unparsed(no, t));
        }
        let ends = body == "return"
            || body.starts_with("return ")
            || body.ends_with("; return")
            || body.starts_with("__vect_transfer_");
        if ends || !body.contains(" = ") {
            let expr = body.strip_prefix("return").unwrap_or(body);
            let reads = self.reads(expr, no);
            return Ok(S::Simple { reads, def: None, ends, line: no });
        }
        let (lhs, rhs) = body.split_once(" = ").expect("checked above");
        let mut reads = self.reads(rhs, no);
        let lhs = lhs.trim();
        let def = if is_ident(lhs) && !self.macros.contains(lhs) {
            Some(self.name_index(lhs))
        } else {
            reads.extend(self.reads(lhs, no));
            None
        };
        Ok(S::Simple { reads, def, ends: false, line: no })
    }
}

/// Имя `#define NAME …` (без параметров макроса).
fn macro_name(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("#define ")?;
    let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// Разбить по `sep` вне скобок.
fn split_top(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (k, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            c if c == sep && depth == 0 => {
                out.push(&s[start..k]);
                start = k + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}
