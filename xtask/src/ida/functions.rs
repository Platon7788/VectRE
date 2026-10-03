//! Функции: начала у обоих / только у IDA / только у VectRE, точность и
//! полнота каждой стороны против правды, границы при общем начале, классы
//! «почему у нас нет» с доказательствами по байтам и потоку.
//!
//! Доказательства для начала, которого правда не знает (дамп):
//! - **вход достижим** — его вызывает код, который сам в функции (нашей
//!   или IDA), или на него указывает слот с релокацией или слот vftable
//!   (RTTI, факт rdex), или он — обработчик исключений;
//! - **поток цел** — CFG от начала (тот же `vect_db::cfg`) не пуст, без
//!   недекодируемых и «странных» инструкций, каждый выход — `ret`, переход,
//!   ловушка или невозвратный вызов;
//! - **не внутри чужого тела** — не посреди нашей инструкции и не в теле
//!   нашей функции.
//!
//! Оценка: достижим + поток цел + не посреди инструкции — «вероятно
//! функция»; поток не цел или посреди нашей инструкции — «вероятно не
//! функция»; остальное — «правдоподобно» (код без ссылок: мёртвый код или
//! эвристика пролога).

use std::collections::{BTreeMap, BTreeSet};

use vect_db::ImageInput;
use vect_db::queries::{Function, disassembler};
use vect_disasm::Flow;

use super::export::{Export, Func};
use super::ours::{Coverage, Ours};
use super::proof::Proof;
use super::report::{Classes, Example, Report, Section, Side, fmt_share, share};
use super::truth::{FuncTruth, Level, Verdict};

/// Доказательства для одного начала.
#[derive(Debug, Clone, Copy, Default)]
pub struct StartProof {
    pub reach: bool,
    pub flow: bool,
    /// Посреди нашей инструкции.
    pub mid_insn: bool,
}

impl StartProof {
    /// Оценка по доказательствам: `True` — вероятно функция, `False` —
    /// вероятно нет, `Unknown` — правдоподобно.
    pub fn estimate(self) -> Verdict {
        if !self.flow || self.mid_insn {
            Verdict::False
        } else if self.reach {
            Verdict::True
        } else {
            Verdict::Unknown
        }
    }

    fn tag(self) -> String {
        format!(
            "[reach {} flow {}{}]",
            yn(self.reach),
            yn(self.flow),
            if self.mid_insn { " mid-insn" } else { "" }
        )
    }
}

fn yn(b: bool) -> &'static str {
    if b { "+" } else { "-" }
}

/// Поток от `start` цел (см. шапку модуля).
pub fn flow_ok(db: &vect_db::Database, img: ImageInput, start: u64) -> bool {
    let listing = vect_db::listing(db, img, Function::new(db, start));
    if listing.blocks.is_empty() {
        return false;
    }
    let dis = disassembler(img.parsed(db).bits());
    for b in &listing.blocks {
        let mut last = None;
        for i in &b.insns {
            let d = dis.decode_insn(&i.bytes, i.addr);
            if d.odd || d.flow == Flow::Invalid {
                return false;
            }
            last = Some(d.flow);
        }
        if b.succs.is_empty()
            && !matches!(
                last,
                Some(
                    Flow::Return
                        | Flow::Jump
                        | Flow::IndirectJump
                        | Flow::Trap
                        | Flow::Call
                        | Flow::IndirectCall
                )
            )
        {
            return false;
        }
    }
    true
}

/// Всё, что нужно разделу.
pub struct Ctx<'a> {
    pub db: &'a vect_db::Database,
    pub img: ImageInput,
    pub export: &'a Export,
    pub ours: &'a Ours,
    pub truth: &'a FuncTruth,
    pub proof: &'a Proof<'a>,
    /// Значения слотов с релокацией (таблицы указателей) — факт о байтах.
    pub pointers: &'a BTreeSet<u64>,
    /// Цели слотов vftable по RTTI (rdex).
    pub vtables: &'a BTreeSet<u64>,
    pub examples: usize,
}

fn name_of(f: &Func) -> String {
    f.short.clone().or_else(|| f.name.clone()).unwrap_or_else(|| format!("sub_{:X}", f.start))
}

/// Точность и полнота одной стороны против правды.
fn score(rep: &mut Report, s: &mut Section, side: &str, found: &BTreeSet<u64>, t: &FuncTruth) {
    if t.level == Level::None {
        return;
    }
    let (mut tp, mut fp, mut unk) = (0, 0, 0);
    for &a in found {
        match t.start(a) {
            Verdict::True => tp += 1,
            Verdict::False => fp += 1,
            Verdict::Unknown => unk += 1,
        }
    }
    let recall = share(t.starts.intersection(found).count(), t.starts.len());
    let precision = share(tp, tp + fp);
    s.line(
        &format!("{side} vs truth"),
        format!(
            "recall {} ({} of {}), precision {} ({tp} true, {fp} false, {unk} unverified)",
            fmt_share(recall),
            t.starts.intersection(found).count(),
            t.starts.len(),
            fmt_share(precision)
        ),
    );
    rep.metric(&format!("functions.{side}.recall"), recall);
    rep.metric(&format!("functions.{side}.precision"), precision);
    rep.metric(&format!("functions.{side}.false"), Some(fp as f64));
}

pub fn section(c: &Ctx<'_>, rep: &mut Report) -> Section {
    let mut s = Section::new("functions");
    let ida: BTreeSet<u64> = c.export.funcs.iter().map(|f| f.start).collect();
    let ours: BTreeSet<u64> = c.ours.funcs.keys().copied().collect();
    let both = ida.intersection(&ours).count();
    s.line(
        "counts",
        format!(
            "VectRE {}  IDA {}  both {}  IDA only {}  VectRE only {}",
            ours.len(),
            ida.len(),
            both,
            ida.len() - both,
            ours.len() - both
        ),
    );
    rep.metric("functions.ours.count", Some(ours.len() as f64));
    rep.metric("functions.ida.count", Some(ida.len() as f64));
    rep.metric("functions.both", Some(both as f64));
    score(rep, &mut s, "ours", &ours, c.truth);
    score(rep, &mut s, "ida", &ida, c.truth);
    provenance(c, &mut s);
    boundaries(c, &mut s, rep);
    let (mut classes, (t, f, u)) = ida_only(c, &ours);
    rep.metric("functions.ida_only.likely_true", Some(t as f64));
    rep.metric("functions.ida_only.likely_false", Some(f as f64));
    if t + f + u > 0 {
        s.line(
            "IDA-only by byte/flow proof",
            format!("likely functions {t}, likely not {f}, plausible (no reference) {u}"),
        );
    }
    classes.extend(ours_only(c, &ida, &ours));
    s.classes.extend(classes);
    s
}

/// Цели слотов: значения слотов с релокацией и слоты vftable RTTI.
pub fn pointer_targets(
    db: &vect_db::Database,
    img: ImageInput,
    proof: &Proof<'_>,
) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let pointers: BTreeSet<u64> =
        proof.ptr_relocs.iter().filter_map(|&s| proof.read_ptr(s)).collect();
    let mut vtables = BTreeSet::new();
    let image = img.parsed(db);
    let ptr = u64::from(image.bits() / 8);
    for m in image.modules() {
        let Some(items) = vect_db::layout_near(db, img, m.base) else { continue };
        for it in items.all().iter().filter(|it| it.kind == vect_db::LayoutKind::VTable) {
            let Some(end) = it.end else { continue };
            let mut slot = it.start;
            while slot + ptr <= end {
                if let Some(v) = proof.read_ptr(slot) {
                    vtables.insert(v);
                }
                slot += ptr;
            }
        }
    }
    (pointers, vtables)
}

/// «Beyond IDA»: у каждой нашей функции есть источник.
fn provenance(c: &Ctx<'_>, s: &mut Section) {
    let mut by: BTreeMap<&str, usize> = BTreeMap::new();
    for f in c.ours.funcs.values() {
        *by.entry(f.source.key()).or_default() += 1;
    }
    let v: Vec<String> = by.iter().map(|(k, n)| format!("{k} {n}")).collect();
    s.line("VectRE provenance (every function)", v.join(", "));
}

/// Общее начало, разный конец основного куска.
fn boundaries(c: &Ctx<'_>, s: &mut Section, rep: &mut Report) {
    let (mut same, mut ida_longer, mut ours_longer) = (0, 0, 0);
    let (mut ida_ok, mut ours_ok, mut judged) = (0, 0, 0);
    let mut cls = Classes::new(c.examples);
    for f in &c.export.funcs {
        let Some(of) = c.ours.funcs.get(&f.start) else { continue };
        let ours_end = of.main_end(f.start);
        let truth_end = c.truth.end_of(f.start);
        // Конец, отличный от правды только заполнителем за последней
        // инструкцией (`.pdata` включает `int3` выравнивания), — верный.
        let right = |end: u64, t: u64| end == t || padding_only(c, end.min(t), end.max(t));
        if let Some(t) = truth_end {
            judged += 1;
            ida_ok += usize::from(right(f.end, t));
            ours_ok += usize::from(right(ours_end, t));
        }
        if ours_end == f.end {
            same += 1;
            continue;
        }
        let side = match truth_end {
            Some(t) if right(f.end, t) && right(ours_end, t) => Side::Both,
            Some(t) if right(f.end, t) => Side::Ida,
            Some(t) if right(ours_end, t) => Side::Ours,
            Some(_) => Side::Undecided,
            None if padding_only(c, ours_end.min(f.end), ours_end.max(f.end)) => Side::Both,
            None => Side::Undecided,
        };
        let pad = padding_only(c, ours_end.min(f.end), ours_end.max(f.end));
        let name = match (f.end > ours_end, pad) {
            (true, true) => "end differs: IDA counts the padding after the last instruction",
            (false, true) => "end differs: VectRE counts the padding after the last instruction",
            (true, false) => "end differs: IDA body longer",
            (false, false) => "end differs: VectRE body longer",
        };
        if f.end > ours_end {
            ida_longer += 1;
        } else {
            ours_longer += 1;
        }
        cls.add(name, side, || Example {
            addr: f.start,
            ida: format!("{} ends {:#x} ({} chunks)", name_of(f), f.end, f.chunks.len()),
            ours: format!("ends {:#x} ({} ranges)", ours_end, of.ranges.len()),
            note: truth_end.map_or(String::new(), |t| format!("truth ends {t:#x}")),
        });
    }
    s.line(
        "same start: end of the main body",
        format!("same {same}, IDA longer {ida_longer}, VectRE longer {ours_longer}"),
    );
    if judged > 0 {
        s.line(
            "  vs truth (known lengths)",
            format!("IDA right {ida_ok} of {judged}, VectRE right {ours_ok} of {judged}"),
        );
        rep.metric("functions.ours.end_right", share(ours_ok, judged));
        rep.metric("functions.ida.end_right", share(ida_ok, judged));
    }
    s.classes.extend(cls.into_sorted());
}

/// `[a, b)` — только заполнитель (`int3`, `nop`, нули), не длиннее 16 байт.
fn padding_only(c: &Ctx<'_>, a: u64, b: u64) -> bool {
    let n = usize::try_from(b - a).unwrap_or(usize::MAX);
    n > 0
        && n <= 16
        && c.proof
            .image
            .bytes_at(a, n)
            .is_some_and(|v| v.iter().all(|&x| matches!(x, 0xCC | 0x90 | 0)))
}

/// Классы начал, которые есть только у IDA.
fn ida_only(
    c: &Ctx<'_>,
    ours: &BTreeSet<u64>,
) -> (Vec<super::report::Class>, (usize, usize, usize)) {
    let refs_to = c.export.code_refs_to();
    // Слот данных IDA → куда указывает: слот — начало элемента плюс
    // кратное ширине указателя (массив указателей — один элемент IDA).
    let mut data_refs_to: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let ptr = u64::from(c.ours.bits / 8);
    for d in &c.export.data {
        for (to, _) in &d.xrefs {
            let slots = (0..d.size.max(1) / ptr).map(|k| d.ea + k * ptr);
            let hit = slots.into_iter().find(|&s| c.proof.read_ptr(s) == Some(*to));
            data_refs_to.entry(*to).or_default().push(hit.unwrap_or(d.ea));
        }
    }
    let cover = Coverage::of(c.ours);
    let ida_noret: BTreeSet<u64> =
        c.export.funcs.iter().filter(|f| f.has("noret")).map(|f| f.start).collect();
    let mut cls = Classes::new(c.examples);
    let (mut est_true, mut est_false, mut est_unknown) = (0usize, 0usize, 0usize);
    for f in c.export.funcs.iter().filter(|f| !ours.contains(&f.start)) {
        let a = f.start;
        let callers: Vec<u64> = refs_to
            .get(&a)
            .map(|v| v.iter().filter(|(_, k)| *k == 'p').map(|&(from, _)| from).collect())
            .unwrap_or_default();
        let from_func = |from: u64| {
            c.export.insn_at(from).is_some_and(|x| x.func.is_some())
                || c.ours.insns.contains_key(&from)
        };
        let slot_reloc = data_refs_to
            .get(&a)
            .is_some_and(|v| v.iter().any(|&slot| c.proof.pointer_slot(slot) == Verdict::True));
        let eh = f.has("unwind") || f.has("catch") || eh_name(f);
        let mid_insn = c.ours.insn_covering(a).is_some_and(|(at, _)| at != a);
        let in_table = c.pointers.contains(&a) || c.vtables.contains(&a);
        let p = StartProof {
            reach: callers.iter().any(|&x| from_func(x)) || slot_reloc || in_table || eh,
            flow: flow_ok(c.db, c.img, a),
            mid_insn,
        };
        let owner = cover.owner(a, a);
        let class = if owner.is_some() {
            if mid_insn {
                "IDA-only: inside a VectRE function, mid-instruction".to_owned()
            } else {
                "IDA-only: inside a VectRE function body (we keep it as one)".into()
            }
        } else if eh {
            "IDA-only: exception handler / funclet".into()
        } else if f.has("thunk") || f.name.as_deref().is_some_and(|n| n.starts_with("j_")) {
            "IDA-only: thunk".into()
        } else if f.has("lib") {
            "IDA-only: library code (FLIRT)".into()
        } else if c.vtables.contains(&a) {
            "IDA-only: virtual function (RTTI vftable slot)".into()
        } else if f.refs.call > 0 {
            if callers.iter().any(|x| c.ours.insns.contains_key(x)) {
                "IDA-only: called from code VectRE has".into()
            } else {
                "IDA-only: called only from code VectRE lacks".into()
            }
        } else if f.refs.jump > 0 {
            "IDA-only: jump target only (tail call / chunk)".into()
        } else if f.refs.code_data > 0 {
            "IDA-only: address taken in code (offset)".into()
        } else if f.refs.data > 0 {
            if slot_reloc {
                "IDA-only: pointer in data (relocated slot / table)".into()
            } else {
                "IDA-only: pointer in data (slot without relocation)".into()
            }
        } else if c.pointers.contains(&a) {
            "IDA-only: in a relocated pointer table, IDA has no xref".into()
        } else if after_noreturn(c, a, &ida_noret) {
            "IDA-only: unreferenced, right after a noreturn call".into()
        } else if after_padding(c, a) {
            "IDA-only: unreferenced, after padding / ret (prolog heuristic)".into()
        } else {
            "IDA-only: unreferenced, other".into()
        };
        let truth = c.truth.start(a);
        let estimate = p.estimate();
        let judged = if truth == Verdict::Unknown { estimate } else { truth };
        match estimate {
            Verdict::True => est_true += 1,
            Verdict::False => est_false += 1,
            Verdict::Unknown => est_unknown += 1,
        }
        let side = Side::of_ida_claim(judged);
        cls.add(&class, side, || Example {
            addr: a,
            ida: format!(
                "{} refs {:?}",
                name_of(f),
                (f.refs.call, f.refs.jump, f.refs.code_data, f.refs.data)
            ),
            ours: describe_ours_at(c, a)
                + &owner.map_or(String::new(), |o| format!(" in sub_{o:X}")),
            note: format!(
                "{} truth {:?}{}",
                p.tag(),
                truth,
                if c.truth.level == Level::None { " (estimate by proof)" } else { "" }
            ),
        });
    }
    (cls.into_sorted(), (est_true, est_false, est_unknown))
}

fn eh_name(f: &Func) -> bool {
    let n = f.name.as_deref().unwrap_or("");
    ["SEH_", "__except", "_catch", "Catch_", "Unwind_", "__unwind", "__catch"]
        .iter()
        .any(|p| n.starts_with(p))
}

/// Перед началом — вызов, который не возвращается (у IDA или у нас).
fn after_noreturn(c: &Ctx<'_>, a: u64, ida_noret: &BTreeSet<u64>) -> bool {
    let Some(prev) = c.export.insn_before(a) else { return false };
    if prev.ea + u64::from(prev.len) != a || !prev.mnem.starts_with("call") {
        return false;
    }
    let ida_says = prev.xrefs.iter().any(|(to, k)| k == "p" && ida_noret.contains(to));
    let ours_says = c.ours.insns.get(&prev.ea).is_some_and(|i| i.flow == Flow::Call)
        && !c.ours.insns.contains_key(&a);
    ida_says || ours_says
}

/// Перед началом — заполнитель (`int3`, `nop`, нули, выравнивание IDA) или
/// `ret`.
fn after_padding(c: &Ctx<'_>, a: u64) -> bool {
    if c.export.data_covering(a.wrapping_sub(1)).is_some_and(|d| d.kind == "align") {
        return true;
    }
    if let Some(prev) = c.export.insn_before(a)
        && prev.ea + u64::from(prev.len) == a
        && (prev.mnem.starts_with("ret") || prev.mnem == "jmp")
    {
        return true;
    }
    c.proof.image.bytes_at(a.wrapping_sub(1), 1).is_some_and(|b| matches!(b[0], 0xCC | 0x90 | 0x00))
}

/// Что у нас по адресу: инструкция функции, середина инструкции, ничего.
fn describe_ours_at(c: &Ctx<'_>, a: u64) -> String {
    match c.ours.insn_covering(a) {
        Some((at, i)) if at == a => format!("code ({}), no function start", i.mnem),
        Some((at, i)) => format!("inside insn {at:#x} {}", i.mnem),
        None => "no code".into(),
    }
}

/// Классы начал, которые есть только у нас.
fn ours_only(c: &Ctx<'_>, ida: &BTreeSet<u64>, ours: &BTreeSet<u64>) -> Vec<super::report::Class> {
    let mut cls = Classes::new(c.examples);
    let exports: BTreeMap<u64, &str> =
        c.proof.image.exports_slice().iter().map(|e| (e.addr, e.name.as_str())).collect();
    for &a in ours.difference(ida) {
        let f = &c.ours.funcs[&a];
        let data_name = exports.get(&a).copied().filter(|n| export_names_data(n));
        let at = match c.export.insn_at(a) {
            Some(x) => match x.func {
                Some(owner) if owner != a => "IDA: code inside another function",
                Some(_) => "IDA: function",
                None => "IDA: code, no function",
            },
            None if c.export.insn_covering(a).is_some() => "IDA: mid-instruction",
            None if c.export.data_covering(a).is_some() => "IDA: data",
            None => "IDA: unexplored",
        };
        let truth = c.truth.start(a);
        let (class, side) = if data_name.is_some() {
            (format!("VectRE-only (export of a data symbol, false function): {at}"), Side::Ida)
        } else if truth == Verdict::Unknown
            && f.source.key() == "call"
            && at.contains("inside another")
        {
            (format!("VectRE-only (call): {at}"), Side::Both)
        } else {
            (format!("VectRE-only ({}): {at}", f.source.key()), Side::of_our_claim(truth))
        };
        cls.add(&class, side, || Example {
            addr: a,
            ida: describe_ida_at(c.export, a),
            ours: format!(
                "sub_{a:X} from {}{}",
                f.source.key(),
                data_name.map_or(String::new(), |n| format!(" `{n}`"))
            ),
            note: format!("truth {truth:?}"),
        });
    }
    cls.into_sorted()
}

fn describe_ida_at(e: &Export, a: u64) -> String {
    if let Some(x) = e.insn_covering(a) {
        let owner = x.func.and_then(|f| e.func_at(f)).map_or("no function".to_owned(), name_of);
        return format!("{} at {:#x} in {owner}", x.mnem, x.ea);
    }
    if let Some(d) = e.data_covering(a) {
        return format!("{} {} at {:#x}", d.kind, d.name.as_deref().unwrap_or(""), d.ea);
    }
    "unexplored".into()
}

/// Имя экспорта называет данные, а не функцию: демангл MSVC без списка
/// параметров (переменная) или служебная таблица (`vftable`, `vbtable`,
/// RTTI). Неискажённое имя ничего не говорит.
fn export_names_data(name: &str) -> bool {
    if !name.starts_with('?') {
        return false;
    }
    match vect_db::demangle(name) {
        Some(text) => {
            text.contains("`vftable'")
                || text.contains("`vbtable'")
                || text.contains("`RTTI")
                || !text.contains('(')
        }
        None => false,
    }
}
