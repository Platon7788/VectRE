//! Имена в операндах: что листинг VectRE пишет на месте адреса (в каждой
//! форме имени — короткой, полной, искажённой) против текста IDA.
//!
//! Файл общий с `vect-ui` (`#[path]`): тест-ворота имён там строят наши
//! строки из настоящего листинга (`OurLine`), здесь — читает дамп листинга.
//! Поэтому здесь только `std`, `serde` и соседи `export.rs`, `proof.rs`.
//!
//! Вердикт расхождения — по байтам ([`Proof`]), а не «как у IDA»:
//! - число или адрес у непосредственного операнда — релокация внутри
//!   инструкции (у образа с релокациями её отсутствие — доказательство
//!   числа);
//! - `off_X` (по `X` лежит указатель) — релокация слота `X`;
//! - строка `aFoo` — байты `X` — строка;
//! - имя функции — PDB (правда о именах; VectRE открывает бинарь без PDB,
//!   как и IDA, так что имя из сигнатур FLIRT у IDA — её заслуга).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::export::{Export, Op};
use super::proof::{Proof, Verdict};

/// Ссылка в операнде нашей строки листинга: адрес и имя во всех формах.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OurRef {
    pub to: u64,
    pub short: String,
    pub full: String,
    pub mangled: String,
}

/// Строка инструкции нашего листинга.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OurLine {
    pub ea: u64,
    pub len: u8,
    /// Код строки в короткой форме имён (для примеров).
    pub text: String,
    pub refs: Vec<OurRef>,
}

/// Чья правда.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Who {
    Ida,
    Ours,
    Both,
    Undecided,
}

/// Класс расхождений имён.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NameClass {
    pub count: usize,
    pub ida_right: usize,
    pub ours_right: usize,
    pub both: usize,
    pub undecided: usize,
    /// `(адрес, IDA, VectRE, заметка)`.
    pub examples: Vec<(u64, String, String, String)>,
}

/// Итог сверки имён.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NameStats {
    /// Инструкции по одному адресу и одной длины у обеих сторон.
    pub insns: usize,
    /// Адреса в операндах, которые называют обе стороны.
    pub compared: usize,
    pub same_mangled: usize,
    pub same_short: usize,
    pub same_full: usize,
    /// «VectRE честно показывает число, IDA утверждает адрес — и байты
    /// говорят, что это число» — выигрыш надёжности.
    pub honest_unknown_wins: usize,
    pub classes: BTreeMap<String, NameClass>,
}

impl NameStats {
    fn add(
        &mut self,
        class: &str,
        who: Who,
        cap: usize,
        ex: impl FnOnce() -> (u64, String, String, String),
    ) {
        let c = self.classes.entry(class.to_owned()).or_default();
        c.count += 1;
        match who {
            Who::Ida => c.ida_right += 1,
            Who::Ours => c.ours_right += 1,
            Who::Both => c.both += 1,
            Who::Undecided => c.undecided += 1,
        }
        if c.examples.len() < cap {
            c.examples.push(ex());
        }
    }
}

/// Семейство имени: автоимя IDA по префиксу, строка, искажённое C++,
/// остальное — «имя».
pub fn family(name: &str) -> &'static str {
    const AUTO: [&str; 22] = [
        "sub_", "loc_", "off_", "dword_", "byte_", "word_", "qword_", "unk_", "xmmword_", "tbyte_",
        "stru_", "asc_", "jpt_", "def_", "nullsub_", "j_", "SEH_", "unwind_", "flt_", "dbl_",
        "locret_", "algn_",
    ];
    if let Some(p) = AUTO.iter().find(|p| name.starts_with(**p)) {
        return p;
    }
    let b = name.as_bytes();
    if b.len() > 1 && b[0] == b'a' && (b[1].is_ascii_uppercase() || b[1].is_ascii_digit()) {
        return "a<string>";
    }
    if name.ends_with("_SEH") {
        return "<function>_SEH (IDA EH label)";
    }
    if name.starts_with('?') {
        return "c++ mangled";
    }
    "named"
}

/// Что имя утверждает об адресе, который называет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// `off_X`: по `X` лежит указатель.
    Pointer,
    /// `aFoo` / `aFoo+4h`: строка начинается в `start`.
    String { start: u64 },
    /// `dword_X`, `unk_X`, `flt_X`, …: данные без утверждения о смысле.
    Data,
    /// Метка кода, функция, имя пользователя, искажённое C++.
    Other,
}

/// Смещение внутри строки в имени `aFoo+1Ah`.
pub(super) fn interior_offset(name: &str) -> u64 {
    name.rsplit_once('+')
        .and_then(|(_, off)| u64::from_str_radix(off.strip_suffix('h')?, 16).ok())
        .unwrap_or(0)
}

fn claim(name: &str, to: u64) -> Claim {
    match family(name) {
        "off_" => Claim::Pointer,
        "a<string>" => Claim::String { start: to.wrapping_sub(interior_offset(name)) },
        "dword_" | "byte_" | "word_" | "qword_" | "unk_" | "xmmword_" | "tbyte_" | "stru_"
        | "flt_" | "dbl_" | "asc_" => Claim::Data,
        _ => Claim::Other,
    }
}

/// Держится ли утверждение на байтах.
fn holds(b: &Proof<'_>, c: Claim, to: u64) -> Verdict {
    match c {
        Claim::Pointer if b.pointer_is_text(to) => Verdict::False,
        Claim::Pointer => b.pointer_slot(to),
        Claim::String { start } => match b.claimed_string_len(start) {
            Ok(Some(n)) if to.wrapping_sub(start) < n as u64 => Verdict::True,
            Ok(_) => Verdict::False,
            Err(()) => Verdict::Unknown,
        },
        Claim::Data | Claim::Other => Verdict::Unknown,
    }
}

/// Чья правда, когда у адреса `to` два разных имени: что каждое имя
/// утверждает (указатель, строка с началом там-то, просто данные) и держится
/// ли это на байтах. Две строки с разным началом — права та, что начинается
/// на самом `to` (код ссылается на начало строки), если она держится.
pub fn judge_pair(b: &Proof<'_>, to: u64, ida_name: &str, our_name: &str) -> Who {
    let (ci, co) = (claim(ida_name, to), claim(our_name, to));
    match (ci, co) {
        (Claim::String { start: si }, Claim::String { start: so }) if si != so => {
            let exact = if si == to {
                Who::Ida
            } else if so == to {
                Who::Ours
            } else {
                Who::Undecided
            };
            let c = if si == to { ci } else { co };
            if exact != Who::Undecided && holds(b, c, to) == Verdict::True {
                exact
            } else {
                Who::Undecided
            }
        }
        (Claim::Data | Claim::Other, Claim::Data | Claim::Other) => Who::Both,
        _ if ci == co => Who::Both,
        _ => match (holds(b, ci, to), holds(b, co, to)) {
            (Verdict::True, Verdict::True) => Who::Both,
            (Verdict::True, Verdict::False) => Who::Ida,
            (Verdict::False, Verdict::True) => Who::Ours,
            (Verdict::False, Verdict::False) => Who::Undecided,
            // Доказанное утверждение против «просто данных» — богаче и верно;
            // опровергнутое — «просто данные» правы.
            (Verdict::True, Verdict::Unknown) if co == Claim::Data => Who::Ida,
            (Verdict::Unknown, Verdict::True) if ci == Claim::Data => Who::Ours,
            (Verdict::False, Verdict::Unknown) if co == Claim::Data => Who::Ours,
            (Verdict::Unknown, Verdict::False) if ci == Claim::Data => Who::Ida,
            _ => Who::Undecided,
        },
    }
}

fn ida_op_text(ops: &[Op]) -> String {
    ops.iter().map(|o| o.text.as_str()).collect::<Vec<_>>().join(", ")
}

/// Сверить имена в операндах. `known` — ручные вердикты по сырому имени
/// (демангл: `?m_pLastAttrName@FL2XMLNode@@0PB_WB` — правда у VectRE).
/// Совпадает ли имя стороны (сырое или короткое) с одним из имён PDB.
fn named_as(raw: &str, short: &str, truth: &[String]) -> bool {
    truth.iter().any(|t| t == raw || t == short)
}

/// Чья правда по PDB, если у адреса есть имя в PDB и ему отвечает ровно
/// одна сторона.
fn by_pdb(truth: Option<&Vec<String>>, ida: (&str, &str), ours: (&str, &str)) -> Option<Who> {
    let t = truth?;
    match (named_as(ida.0, ida.1, t), named_as(ours.0, ours.1, t)) {
        (true, false) => Some(Who::Ida),
        (false, true) => Some(Who::Ours),
        (true, true) => Some(Who::Both),
        (false, false) => None,
    }
}

pub fn compare(
    export: &Export,
    ours: &[OurLine],
    bytes: &Proof<'_>,
    known: &BTreeMap<String, Who>,
    pdb_names: &BTreeMap<u64, Vec<String>>,
    cap: usize,
) -> NameStats {
    let mut st = NameStats::default();
    let by_ea: BTreeMap<u64, &OurLine> = ours.iter().map(|l| (l.ea, l)).collect();
    for x in &export.insns {
        let Some(line) = by_ea.get(&x.ea) else { continue };
        if line.len != x.len {
            continue;
        }
        st.insns += 1;
        let ida_targets: Vec<u64> = x.ops.iter().filter_map(|o| o.to).collect();
        for op in &x.ops {
            let (Some(to), Some(raw)) = (op.to, op.name.as_deref()) else { continue };
            let ida_short = op.short.as_deref().unwrap_or(raw);
            let ida_full = op.long.as_deref().unwrap_or(ida_short);
            let ifam = family(raw);
            let Some(r) = line.refs.iter().find(|r| r.to == to) else {
                let who = if op.k == "imm" {
                    match bytes.address_in_insn(x.ea, x.len) {
                        Verdict::True => Who::Ida,
                        Verdict::False => Who::Ours,
                        Verdict::Unknown => Who::Undecided,
                    }
                } else {
                    Who::Ida
                };
                if who == Who::Ours {
                    st.honest_unknown_wins += 1;
                }
                st.add(&format!("name: IDA names {ifam}, VectRE shows no name"), who, cap, || {
                    (
                        x.ea,
                        format!("{} {}", x.mnem, ida_op_text(&x.ops)),
                        line.text.clone(),
                        String::new(),
                    )
                });
                continue;
            };
            st.compared += 1;
            st.same_mangled += usize::from(r.mangled == raw);
            st.same_short += usize::from(r.short == ida_short);
            st.same_full += usize::from(r.full == ida_full);
            if r.mangled == raw {
                if r.short != ida_short {
                    // Демангл — вопрос написания; ручной вердикт — где правда
                    // установлена свидетелем (компилятором).
                    let who = known.get(raw).copied().unwrap_or(Who::Both);
                    st.add("demangle: same name, short form differs", who, cap, || {
                        (to, ida_short.to_owned(), r.short.clone(), raw.to_owned())
                    });
                }
                continue;
            }
            let ofam = family(&r.mangled);
            let who = by_pdb(pdb_names.get(&to), (raw, ida_short), (&r.mangled, &r.short))
                .unwrap_or_else(|| judge_pair(bytes, to, raw, &r.mangled));
            let class = if ifam == ofam {
                format!("name: both {ifam}, different text")
            } else {
                format!("name: IDA {ifam} vs VectRE {ofam}")
            };
            st.add(&class, who, cap, || {
                (x.ea, raw.to_owned(), r.mangled.clone(), format!("-> {to:#x}"))
            });
        }
        for r in line.refs.iter().filter(|r| !ida_targets.contains(&r.to)) {
            let ofam = family(&r.mangled);
            let who = match bytes.address_in_insn(x.ea, x.len) {
                Verdict::True => Who::Ours,
                Verdict::False => Who::Ida,
                Verdict::Unknown => Who::Undecided,
            };
            st.add(&format!("name: VectRE names {ofam}, IDA shows a number"), who, cap, || {
                (
                    x.ea,
                    format!("{} {}", x.mnem, ida_op_text(&x.ops)),
                    line.text.clone(),
                    format!("-> {:#x}", r.to),
                )
            });
        }
    }
    st
}
