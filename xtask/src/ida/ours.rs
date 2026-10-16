//! Сторона VectRE: функции, их тела, инструкции, ссылки кода и имена кадра —
//! из тех же запросов `vect-db`, что видит пользователь (листинг функции —
//! `vect_db::listing`, кадр — `vect_db::frame_refs`, источник функции —
//! `vect_db::function_sources`).

use std::collections::{BTreeMap, BTreeSet};

use vect_db::queries::{Function, disassembler};
use vect_db::{FunctionSource, ImageInput};
use vect_disasm::{Flow, TokKind};

use super::export::OpKind;

/// Функция VectRE.
#[derive(Debug, Clone)]
pub struct OurFunc {
    /// Тело — блоки CFG, слитые в полуинтервалы по возрастанию; на начале
    /// своего куска `.pdata` интервал рвётся, даже если кусок прилегает
    /// (основное тело PDB кончается там же).
    pub ranges: Vec<(u64, u64)>,
    /// Кто назвал начало.
    pub source: FunctionSource,
}

impl OurFunc {
    /// Конец непрерывного куска от начала (как основной кусок IDA).
    pub fn main_end(&self, start: u64) -> u64 {
        self.ranges.iter().find(|&&(s, e)| s <= start && start < e).map_or(start, |&(_, e)| e)
    }
}

/// Инструкция VectRE.
#[derive(Debug, Clone)]
pub struct OurInsn {
    pub len: u8,
    /// Мнемоника NASM (без префиксов `rep`/`lock`).
    pub mnem: String,
    /// Явные операнды — их виды.
    pub kinds: Vec<OpKind>,
    pub flow: Flow,
}

/// Всё, что сверяется со стороны VectRE.
pub struct Ours {
    pub bits: u32,
    pub funcs: BTreeMap<u64, OurFunc>,
    /// Инструкции CFG всех функций (общий код — один раз).
    pub insns: BTreeMap<u64, OurInsn>,
    /// Ссылки кода: `(откуда, куда, вид)`, вид `p` — вызов, `j` — переход
    /// (и ветви таблицы `switch`).
    pub code_xrefs: BTreeSet<(u64, u64, char)>,
    /// Имена кадра в операндах (`arg_4`, `var_C`) по адресу инструкции —
    /// только где кадр доказал смещение (LST-2).
    pub frame_names: BTreeMap<u64, Vec<String>>,
    /// Функции, для которых кадр посчитан (`--limit` ограничивает).
    pub framed_funcs: BTreeSet<u64>,
}

impl Ours {
    /// Инструкция, покрывающая `addr` (не обязательно начинающаяся в нём).
    pub fn insn_covering(&self, addr: u64) -> Option<(u64, &OurInsn)> {
        let (&a, i) = self.insns.range(..=addr).next_back()?;
        (addr < a + u64::from(i.len)).then_some((a, i))
    }
}

/// Покрытие тел: адрес → функция, по возрастанию начала куска, для
/// поиска двоичным поиском (`func_covering` выше — линейный, для отчёта).
pub struct Coverage(Vec<(u64, u64, u64)>);

impl Coverage {
    pub fn of(ours: &Ours) -> Self {
        let mut v: Vec<(u64, u64, u64)> = ours
            .funcs
            .iter()
            .flat_map(|(&f, of)| of.ranges.iter().map(move |&(s, e)| (s, e, f)))
            .collect();
        v.sort_unstable();
        Self(v)
    }

    /// Функция (не `except`), чьё тело покрывает `addr`.
    pub fn owner(&self, addr: u64, except: u64) -> Option<u64> {
        let i = self.0.partition_point(|&(s, _, _)| s <= addr);
        self.0[..i]
            .iter()
            .rev()
            .take(64)
            .find(|&&(s, e, f)| s <= addr && addr < e && f != except)
            .map(|&(_, _, f)| f)
    }
}

/// Мнемоника и виды явных операндов по токенам NASM.
pub fn shape(tokens: &[vect_disasm::Tok]) -> (String, Vec<OpKind>) {
    let mut mnem = String::new();
    let mut ops: Vec<Vec<&vect_disasm::Tok>> = Vec::new();
    let mut depth = 0i32;
    let mut started = false;
    for t in tokens {
        match t.kind {
            TokKind::Mnemonic if mnem.is_empty() => {
                mnem = t.text.trim().to_ascii_lowercase();
                continue;
            }
            TokKind::Prefix if mnem.is_empty() => continue,
            _ => {}
        }
        if mnem.is_empty() {
            continue;
        }
        if t.kind == TokKind::Punct {
            match t.text.trim() {
                "[" => depth += 1,
                "]" => depth -= 1,
                "," if depth == 0 => {
                    ops.push(Vec::new());
                    continue;
                }
                _ => {}
            }
        }
        if !started && t.text.trim().is_empty() {
            continue;
        }
        if !started {
            started = true;
            ops.push(Vec::new());
        }
        if let Some(last) = ops.last_mut() {
            last.push(t);
        }
    }
    let kinds = ops
        .iter()
        .filter(|op| op.iter().any(|t| !t.text.trim().is_empty()))
        .map(|op| {
            if op.iter().any(|t| t.kind == TokKind::Punct && t.text.trim() == "[") {
                OpKind::Mem
            } else if op
                .iter()
                .any(|t| matches!(t.kind, TokKind::LabelAddress | TokKind::FunctionAddress))
            {
                OpKind::Branch
            } else if op.iter().any(|t| t.kind == TokKind::Register) {
                OpKind::Reg
            } else if op.iter().any(|t| t.kind == TokKind::Number) {
                OpKind::Imm
            } else {
                OpKind::Other
            }
        })
        .collect();
    (mnem, kinds)
}

/// Слить блоки в полуинтервалы и разрезать их на `cuts` (начала кусков):
/// блок проходит в прилегающий кусок насквозь (`traps-x64-Od` 0x140002aa0 —
/// блок `[2aa0, 2add)` поперёк начала куска 2aab).
fn merge(mut v: Vec<(u64, u64)>, cuts: &[u64]) -> Vec<(u64, u64)> {
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    let mut cut = Vec::with_capacity(out.len() + cuts.len());
    for (mut s, e) in out {
        let mut inside: Vec<u64> = cuts.iter().copied().filter(|&c| s < c && c < e).collect();
        inside.sort_unstable();
        for c in inside {
            cut.push((s, c));
            s = c;
        }
        cut.push((s, e));
    }
    cut
}

/// Собрать сторону VectRE. `framed` — для каких функций считать кадр (SSA —
/// самое дорогое здесь).
pub fn collect(db: &vect_db::Database, img: ImageInput, framed: &BTreeSet<u64>) -> Ours {
    let image = img.parsed(db);
    let bits = image.bits();
    let dis = disassembler(bits);
    let mut funcs = BTreeMap::new();
    let mut insns = BTreeMap::new();
    let mut code_xrefs = BTreeSet::new();
    let chunks = vect_db::queries::function_chunks(db, img);
    for (start, source) in vect_db::function_sources(db, img) {
        let listing = vect_db::listing(db, img, Function::new(db, start));
        let cuts: Vec<u64> = chunks.of(start).iter().map(|&(s, _)| s).collect();
        let ranges = merge(listing.blocks.iter().map(|b| (b.start, b.end)).collect(), &cuts);
        for b in &listing.blocks {
            for (k, i) in b.insns.iter().enumerate() {
                let d = dis.decode_at(&i.bytes, i.addr);
                match (d.flow, d.target) {
                    (Flow::Call, Some(t)) => {
                        code_xrefs.insert((i.addr, t, 'p'));
                    }
                    (Flow::Jump | Flow::CondJump, Some(t)) => {
                        code_xrefs.insert((i.addr, t, 'j'));
                    }
                    (Flow::IndirectJump, _) if k + 1 == b.insns.len() => {
                        for &s in &b.succs {
                            code_xrefs.insert((i.addr, s, 'j'));
                        }
                    }
                    _ => {}
                }
                if insns.contains_key(&i.addr) {
                    continue;
                }
                let (mnem, kinds) = shape(&d.tokens);
                insns.insert(i.addr, OurInsn { len: d.len, mnem, kinds, flow: d.flow });
            }
        }
        funcs.insert(start, OurFunc { ranges, source });
    }
    let mut frame_names = BTreeMap::new();
    for &f in framed.iter().filter(|f| funcs.contains_key(f)) {
        for (addr, names) in frame_names_of(db, img, f, &dis) {
            frame_names.insert(addr, names);
        }
    }
    Ours { bits, funcs, insns, code_xrefs, frame_names, framed_funcs: framed.clone() }
}

/// Имена кадра в операндах функции `f`: текст с подстановкой
/// `vect_db::frame_named`, из него — слова `arg_N` / `var_N`.
fn frame_names_of(
    db: &vect_db::Database,
    img: ImageInput,
    f: u64,
    dis: &vect_disasm::Disassembler,
) -> Vec<(u64, Vec<String>)> {
    let refs = vect_db::frame_refs(db, img, Function::new(db, f));
    if refs.ops.is_empty() {
        return Vec::new();
    }
    let listing = vect_db::listing(db, img, Function::new(db, f));
    let mut out = Vec::new();
    for i in listing.blocks.iter().flat_map(|b| b.insns.iter()) {
        let Some(op) = refs.operand(i.addr) else { continue };
        let tokens = dis.decode_at(&i.bytes, i.addr).tokens;
        if let Some(pieces) = vect_db::frame_named(&tokens, &op) {
            let text: String = pieces.iter().map(|p| p.text.as_str()).collect();
            let names = frame_words(&text);
            if !names.is_empty() {
                out.push((i.addr, names));
            }
        }
    }
    out
}

/// Слова `arg_N` / `var_N` (hex) в тексте операндов — по порядку.
pub fn frame_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i < bytes.len() {
        let rest = &text[i..];
        let at_word_start = i == 0 || !word(bytes[i - 1]);
        if at_word_start && (rest.starts_with("arg_") || rest.starts_with("var_")) {
            let n = rest[4..].bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            let end = 4 + n;
            if n > 0 && rest.as_bytes().get(end).is_none_or(|&b| !word(b)) {
                out.push(rest[..end].to_owned());
                i += end;
                continue;
            }
        }
        i += 1;
    }
    out
}
