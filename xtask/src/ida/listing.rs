//! Инструкции, виды операндов, имена кадра и ссылки кода: где обе стороны
//! видят код, и где одна видит код, а другая — данные или ничего.
//!
//! Правда для «код или данные» — тела функций PDB (полная правда): байт
//! внутри процедуры — код (кроме таблиц переходов в коде), вне всех
//! процедур — не код; без полной правды — «не проверено». Длина и
//! мнемоника одной и той же инструкции правдой не решаются (оба —
//! декодеры одних байтов): расхождение — «оба правдоподобны», с примерами.

use std::collections::BTreeSet;

use super::export::{Export, Insn, OpKind};
use super::ours::{Ours, frame_words};
use super::report::{Classes, Example, Report, Section, Side, fmt_share, share};
use super::truth::{FuncTruth, Level, Verdict};

/// Мнемоника IDA и NASM к одному написанию (`retn` = `ret`, `jz` = `je`).
pub fn canon(m: &str) -> String {
    let m = m.trim().to_ascii_lowercase();
    let cc = |s: &str| -> String {
        match s {
            "z" => "e".into(),
            "nz" => "ne".into(),
            "nb" | "nc" => "ae".into(),
            "c" | "nae" => "b".into(),
            "na" => "be".into(),
            "nbe" => "a".into(),
            "nge" => "l".into(),
            "nl" => "ge".into(),
            "ng" => "le".into(),
            "nle" => "g".into(),
            "pe" => "p".into(),
            "po" => "np".into(),
            other => other.into(),
        }
    };
    // Строковые: IDA пишет `movs`, NASM — с размером (`movsd`); SSE
    // `movsd`/`cmpsd` у обоих одинаковы и сводятся так же.
    for s in ["movs", "stos", "lods", "scas", "cmps", "ins", "outs"] {
        if let Some(size) = m.strip_prefix(s)
            && matches!(size, "" | "b" | "w" | "d" | "q")
        {
            return s.into();
        }
    }
    match m.as_str() {
        "retn" => return "ret".into(),
        "icebp" => return "int1".into(),
        "xlat" => return "xlatb".into(),
        "pusha" => return "pushad".into(),
        "popa" => return "popad".into(),
        "pushf" => return "pushfd".into(),
        "popf" => return "popfd".into(),
        _ => {}
    }
    for p in ["cmov", "set", "j"] {
        if let Some(rest) = m.strip_prefix(p)
            && !rest.is_empty()
            && !matches!(rest, "mp" | "ecxz" | "rcxz" | "cxz")
            && (p != "set" || rest.len() <= 3)
        {
            return format!("{p}{}", cc(rest));
        }
    }
    m
}

pub struct Ctx<'a> {
    pub export: &'a Export,
    pub ours: &'a Ours,
    pub truth: &'a FuncTruth,
    pub examples: usize,
    /// Функции (общие начала), где сверяются инструкции; пусто — все.
    pub only: &'a BTreeSet<u64>,
}

impl Ctx<'_> {
    fn in_scope(&self, x: &Insn) -> bool {
        self.only.is_empty() || x.func.is_some_and(|f| self.only.contains(&f))
    }

    /// Правда о «здесь код»: внутри процедуры — да, вне всех (полная
    /// правда) — нет.
    fn code_truth(&self, addr: u64) -> Verdict {
        if self.truth.covers(addr) {
            Verdict::True
        } else if self.truth.level == Level::Full {
            Verdict::False
        } else {
            Verdict::Unknown
        }
    }
}

fn ida_text(x: &Insn) -> String {
    let ops: Vec<&str> = x.ops.iter().map(|o| o.text.as_str()).collect();
    format!("{} {}", x.mnem, ops.join(", ")).trim().to_owned()
}

/// Мнемоника и виды операндов IDA к виду NASM: `int 3` — это `int3`.
fn ida_shape(x: &Insn) -> (String, Vec<OpKind>) {
    if x.mnem == "int" && x.ops.len() == 1 && x.ops[0].text == "3" {
        return ("int3".into(), Vec::new());
    }
    (canon(&x.mnem), x.ops.iter().map(|o| o.kind()).collect())
}

fn kinds_text(k: &[OpKind]) -> String {
    let v: Vec<&str> = k.iter().map(|k| k.key()).collect();
    format!("[{}]", v.join(","))
}

/// Инструкции и операнды.
pub fn insns(c: &Ctx<'_>, rep: &mut Report) -> Section {
    let mut s = Section::new("instructions and operands");
    let mut cls = Classes::new(c.examples);
    let (mut both, mut same_len, mut same_mnem, mut ops_same, mut ops_n) = (0, 0, 0, 0, 0);
    let mut ida_code = 0usize;
    for x in c.export.insns.iter().filter(|x| c.in_scope(x)) {
        ida_code += 1;
        let Some(o) = c.ours.insns.get(&x.ea) else {
            let (name, side) = if c.ours.insn_covering(x.ea).is_some() {
                ("code: IDA instruction inside a VectRE instruction", Side::Undecided)
            } else {
                let v = c.code_truth(x.ea);
                ("code: IDA code VectRE does not reach", Side::of_ida_claim(v))
            };
            cls.add(name, side, || Example {
                addr: x.ea,
                ida: ida_text(x),
                ours: c
                    .ours
                    .insn_covering(x.ea)
                    .map_or("—".into(), |(a, i)| format!("{a:#x} {}", i.mnem)),
                note: x.func.map_or("outside IDA functions".into(), |f| format!("in IDA {f:#x}")),
            });
            continue;
        };
        both += 1;
        if o.len != x.len {
            // `wait` + `fnstcw` у IDA — одна `fstcw`: одни байты, два
            // написания.
            let name = if o.mnem == "wait" && x.mnem.starts_with('f') {
                "decode: IDA folds wait + fn* into one instruction"
            } else if o.mnem.is_empty() {
                "decode: VectRE reads invalid bytes where IDA decodes"
            } else {
                "decode: length differs"
            };
            cls.add(name, Side::Both, || Example {
                addr: x.ea,
                ida: format!("{} ({} bytes)", ida_text(x), x.len),
                ours: format!("{} ({} bytes)", o.mnem, o.len),
                note: String::new(),
            });
            continue;
        }
        same_len += 1;
        let (im, ik) = ida_shape(x);
        let om = canon(&o.mnem);
        if im != om {
            cls.add(&format!("decode: mnemonic {im} vs {om}"), Side::Both, || Example {
                addr: x.ea,
                ida: ida_text(x),
                ours: o.mnem.clone(),
                note: String::new(),
            });
            continue;
        }
        same_mnem += 1;
        ops_n += 1;
        // x87: IDA пишет стек явно (`fmul st, st(1)`, `fmulp st(1), st`),
        // NASM опускает `st0` и пару по умолчанию — регистры не сравнить.
        let x87 = im.starts_with('f');
        let regless = |k: &[OpKind]| -> Vec<OpKind> {
            k.iter().copied().filter(|&k| !(x87 && k == OpKind::Reg)).collect()
        };
        if ik == o.kinds {
            ops_same += 1;
        } else if x87 && regless(&ik) == regless(&o.kinds) {
            ops_same += 1;
            cls.add("operands: x87 stack registers spelled differently", Side::Both, || Example {
                addr: x.ea,
                ida: ida_text(x),
                ours: format!("{} {}", o.mnem, kinds_text(&o.kinds)),
                note: String::new(),
            });
        } else {
            let name = if ik.len() != o.kinds.len() {
                format!("operands: count {} vs {}", ik.len(), o.kinds.len())
            } else {
                format!("operands: kinds {} vs {}", kinds_text(&ik), kinds_text(&o.kinds))
            };
            cls.add(&name, Side::Both, || Example {
                addr: x.ea,
                ida: ida_text(x),
                ours: format!("{} {}", o.mnem, kinds_text(&o.kinds)),
                note: String::new(),
            });
        }
    }
    // Наш код там, где у IDA не код.
    let mut ours_code = 0usize;
    let mut scope: Vec<(u64, u64)> = c
        .ours
        .funcs
        .iter()
        .filter(|(f, _)| c.only.contains(f))
        .flat_map(|(_, of)| of.ranges.iter().copied())
        .collect();
    scope.sort_unstable();
    let in_scope = |a: u64| {
        let i = scope.partition_point(|&(s, _)| s <= a);
        scope[..i].iter().rev().take(64).any(|&(s, e)| s <= a && a < e)
    };
    for (&a, o) in &c.ours.insns {
        if !c.only.is_empty() && !in_scope(a) {
            continue;
        }
        ours_code += 1;
        if c.export.insn_at(a).is_some() {
            continue;
        }
        let (name, side) = if c.export.insn_covering(a).is_some() {
            ("code: VectRE instruction inside an IDA instruction", Side::Undecided)
        } else if c.export.data_covering(a).is_some_and(|d| d.kind == "align")
            && matches!(o.mnem.as_str(), "int3" | "nop")
        {
            ("padding: VectRE decodes int3/nop that IDA marks align", Side::Both)
        } else if c.export.data_covering(a).is_some() {
            ("code: VectRE code where IDA has data", Side::of_our_claim(c.code_truth(a)))
        } else {
            ("code: VectRE code IDA left unexplored", Side::of_our_claim(c.code_truth(a)))
        };
        cls.add(name, side, || Example {
            addr: a,
            ida: c.export.data_covering(a).map_or("—".into(), |d| {
                format!("{} {} at {:#x}", d.kind, d.name.as_deref().unwrap_or(""), d.ea)
            }),
            ours: o.mnem.clone(),
            note: String::new(),
        });
    }
    s.line(
        "instructions",
        format!("IDA {ida_code}, VectRE {ours_code}, at the same address {both}"),
    );
    s.line(
        "  same length / same mnemonic",
        format!("{} / {}", fmt_share(share(same_len, both)), fmt_share(share(same_mnem, same_len))),
    );
    s.line("  operand kinds agree", fmt_share(share(ops_same, ops_n)));
    rep.metric("insns.both", Some(both as f64));
    rep.metric("insns.same_len", share(same_len, both));
    rep.metric("insns.same_mnem", share(same_mnem, same_len));
    rep.metric("insns.op_kinds", share(ops_same, ops_n));
    s.classes = cls.into_sorted();
    // Против правды (тела PDB): «код или нет» — чья правда.
    let code = s.classes.iter().filter(|c| c.name.starts_with("code:"));
    let (ida_right, ours_right) =
        code.fold((0, 0), |(i, o), c| (i + c.verdicts.ida_right, o + c.verdicts.ours_right));
    rep.metric("code.ida_right", Some(ida_right as f64));
    rep.metric("code.ours_right", Some(ours_right as f64));
    s
}

/// Имена кадра (`arg_N`/`var_N`) в функциях, у которых общее начало и
/// посчитан наш кадр.
pub fn frames(c: &Ctx<'_>, rep: &mut Report) -> Section {
    let mut s = Section::new("frame names (arg_N / var_N)");
    let mut cls = Classes::new(c.examples);
    let (mut agree, mut compared) = (0, 0);
    // «Разные имена» — после прохода: тот же слот под другим началом отсчёта
    // (сдвиг `var_N` один на всю функцию) или другой слот.
    let mut differing: Vec<(u64, &Insn, Vec<String>, Vec<String>)> = Vec::new();
    let mut shifts: std::collections::BTreeMap<u64, BTreeSet<i64>> = Default::default();
    for x in &c.export.insns {
        let Some(f) = x.func else { continue };
        if !c.ours.framed_funcs.contains(&f) || !c.ours.funcs.contains_key(&f) {
            continue;
        }
        let stk: Vec<&str> = x.ops.iter().filter(|o| o.stkvar).map(|o| o.text.as_str()).collect();
        let ida: Vec<String> = stk.iter().flat_map(|t| frame_words(t)).collect();
        let ours = c.ours.frame_names.get(&x.ea).cloned().unwrap_or_default();
        if stk.is_empty() && ours.is_empty() {
            continue;
        }
        if !stk.is_empty() && ida.is_empty() {
            cls.add(
                "frame: IDA user-named or typed stack variable (not compared)",
                Side::Undecided,
                || Example {
                    addr: x.ea,
                    ida: ida_text(x),
                    ours: ours.join(","),
                    note: String::new(),
                },
            );
            continue;
        }
        compared += 1;
        if ida == ours {
            agree += 1;
            continue;
        }
        let name = match (ida.is_empty(), ours.is_empty()) {
            (false, true) => "frame: only IDA names it (VectRE: offset not proven, honest unknown)",
            (true, false) => "frame: only VectRE names it",
            _ => {
                if let Some(s) = var_shift(&ida, &ours) {
                    shifts.entry(f).or_default().insert(s);
                }
                differing.push((f, x, ida, ours));
                continue;
            }
        };
        cls.add(name, Side::Both, || Example {
            addr: x.ea,
            ida: ida_text(x),
            ours: ours.join(","),
            note: format!("in {f:#x}"),
        });
    }
    for (f, x, ida, ours) in differing {
        // Один сдвиг на функцию — одна и та же ячейка у каждой стороны
        // называется одинаково; разное только начало отсчёта (IDA — под
        // сохранёнными регистрами, VectRE — SP на входе): обе правы.
        let shift = var_shift(&ida, &ours);
        let one = shifts.get(&f).is_some_and(|s| s.len() == 1);
        let (name, side) = match shift {
            Some(_) if one => {
                ("frame: same slot, var_N origin shifted by a constant per function", Side::Both)
            }
            _ => ("frame: different names (slot differs)", Side::Undecided),
        };
        cls.add(name, side, || Example {
            addr: x.ea,
            ida: ida_text(x),
            ours: ours.join(","),
            note: format!("in {f:#x}, shift {shift:?}"),
        });
    }
    s.line(
        "operands compared / agree",
        format!("{compared} / {}", fmt_share(share(agree, compared))),
    );
    rep.metric("frames.agree", share(agree, compared));
    s.classes = cls.into_sorted();
    s
}

/// Сдвиг `ours − ida` у пар `var_N` операнда, если он один на все пары
/// (`arg_N` у обеих сторон — от адреса возврата, и в сдвиг не входит).
pub(super) fn var_shift(ida: &[String], ours: &[String]) -> Option<i64> {
    if ida.len() != ours.len() {
        return None;
    }
    let n = |w: &str| i64::from_str_radix(w.strip_prefix("var_")?, 16).ok();
    let mut shift = None;
    for (i, o) in ida.iter().zip(ours) {
        let s = n(o)? - n(i)?;
        if shift.is_some_and(|x| x != s) {
            return None;
        }
        shift = Some(s);
    }
    shift
}

/// Ссылки кода (вызовы и переходы) из инструкций, которые обе стороны видят
/// как код.
pub fn xrefs(c: &Ctx<'_>, rep: &mut Report) -> Section {
    let mut s = Section::new("code xrefs");
    let mut cls = Classes::new(c.examples);
    let mut ida: BTreeSet<(u64, u64, char)> = BTreeSet::new();
    for x in c.export.insns.iter().filter(|x| c.in_scope(x) && c.ours.insns.contains_key(&x.ea)) {
        for (to, k) in &x.xrefs {
            if let Some(k @ ('p' | 'j')) = k.chars().next() {
                ida.insert((x.ea, *to, k));
            }
        }
    }
    let ours: BTreeSet<(u64, u64, char)> = c
        .ours
        .code_xrefs
        .iter()
        .filter(|(from, _, _)| c.export.insn_at(*from).is_some_and(|x| c.in_scope(x)))
        .copied()
        .collect();
    // `rep movsd` — у нас переход на себя (цикл); у IDA ссылки нет.
    let ours: BTreeSet<(u64, u64, char)> = ours.into_iter().filter(|&(f, t, _)| f != t).collect();
    let both = ida.intersection(&ours).count();
    let edge = |s: &BTreeSet<(u64, u64, char)>, f: u64, t: u64| {
        s.range((f, t, '\0')..=(f, t, char::MAX)).next().is_some()
    };
    for &(from, to, k) in ida.difference(&ours) {
        if edge(&ours, from, to) {
            cls.add("xref: same edge, IDA and VectRE disagree call vs jump", Side::Both, || {
                Example {
                    addr: from,
                    ida: format!("{k} -> {to:#x}"),
                    ours: c.export.insn_at(from).map_or("—".into(), ida_text),
                    note: String::new(),
                }
            });
            continue;
        }
        let indirect = c.ours.insns.get(&from).is_some_and(|i| {
            matches!(i.flow, vect_disasm::Flow::IndirectJump | vect_disasm::Flow::IndirectCall)
        });
        let name = match (k, indirect) {
            ('j', true) => "xref: IDA-only jump from an indirect jump (switch table)",
            ('p', true) => "xref: IDA-only call through an indirect call",
            ('j', false) => "xref: IDA-only jump",
            _ => "xref: IDA-only call",
        };
        cls.add(name, Side::Undecided, || Example {
            addr: from,
            ida: format!("{k} -> {to:#x}"),
            ours: c.ours.insns.get(&from).map_or("—".into(), |i| i.mnem.clone()),
            note: String::new(),
        });
    }
    for &(from, to, k) in ours.difference(&ida) {
        if edge(&ida, from, to) {
            continue;
        }
        let name = if k == 'j' { "xref: VectRE-only jump" } else { "xref: VectRE-only call" };
        cls.add(name, Side::Undecided, || Example {
            addr: from,
            ida: c.export.insn_at(from).map_or("—".into(), ida_text),
            ours: format!("{k} -> {to:#x}"),
            note: String::new(),
        });
    }
    s.line("calls and jumps", format!("IDA {}, VectRE {}, both {both}", ida.len(), ours.len()));
    rep.metric("xrefs.ida_found_by_ours", share(both, ida.len()));
    rep.metric("xrefs.ours_found_by_ida", share(both, ours.len()));
    s.classes = cls.into_sorted();
    s
}
