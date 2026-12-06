//! Ворота честности C (CS-0, C-01): напечатанный C полной (`done=true`)
//! функции не читает ничего, что не определено на всех путях.
//!
//! Каждая функция каждого образа — путь MCP `decompile` (`warm_closure`, затем
//! запрос [`vect_db::decompile`]; PDB рядом с образом подхватывается, как в
//! GUI). Текст C проверяет [`vect_decomp::undefined_reads`] — разбор
//! напечатанного C и «определено на всех путях» по графу потока C, а не по
//! High. Провал:
//! - `done=true` и чтение без определения;
//! - чтение без определения, которое не названо диагностикой
//!   [`DiagnosticKind::UndefinedRead`] (инвариант печати);
//! - строка C вне грамматики проверки (печать и проверка разошлись);
//! - вызов имени, которого ничто над функцией не объявляет;
//! - спан имени символа (C-SPAN, `Decompiled::symbols`) покрывает не то имя,
//!   которое напечатано: `sub_…` функции или имя импорта её ячейки IAT;
//! - оператор, присваивающий параметру ([`vect_decomp::parameter_writes`]):
//!   имя `aN` везде значит значение на входе (связанный слот аргумента,
//!   псевдоним неизменной копии), и присваивание дало бы ему два значения —
//!   выход из SSA делает такой класс локальной, кадр не связывает слот, печать
//!   не пишет `aN = …` ни в одной функции, полной или нет (печать отказывает,
//!   если напишет, но и отказ — провал ворот: регресс, не честная граница).
//!
//! Образы: весь корпус (`corpus/build/*.exe`) и, если задано,
//! `VECTRE_HONESTY_IMAGES` — пути через `;` (образы владельца: reborn, lu4;
//! PDB рядом). `VECTRE_HONESTY_OUT=<каталог>` пишет строку на функцию с
//! чтениями (`<образ>.tsv`) — для разбора классов; `VECTRE_HONESTY_TEXT=<каталог>`
//! — напечатанный C каждой функции (`<образ>.c`, функции разделены строкой
//! `//@ <адрес> done=<…>`, диагностики — строками `//! …`) — для сравнения
//! печати до и после правки. Таблица по образам и причинам печатается всегда.

mod common;
use common::corpus::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use vect_db::queries::{Function, cfg, functions};
use vect_db::{decompile, warm_closure};
use vect_decomp::{
    CheckSkip, Decompiled, DiagnosticKind, Symbol, parameter_writes, undefined_reads,
};

#[derive(Default, Debug)]
struct Tally {
    functions: usize,
    with_c: usize,
    done: usize,
    /// `done=true` и чтение без определения — провал.
    done_undefined: Vec<String>,
    /// Частичные с чтением без определения (названы диагностикой).
    partial_undefined: usize,
    /// Из них — частичные только из-за `UndefinedRead`.
    only_undefined: usize,
    /// Пары (функция, имя).
    pairs: usize,
    /// Чтение есть, диагностики `UndefinedRead` нет — провал.
    undiagnosed: Vec<String>,
    /// Строка вне грамматики — провал.
    unparsed: Vec<String>,
    /// Предел проверки или обрыв печати (должны быть partial).
    skipped: usize,
    reasons: BTreeMap<String, usize>,
    /// Спанов имён символов.
    symbols: usize,
    /// Спан не над своим именем — провал.
    bad_symbols: Vec<String>,
    /// Вызов имени без объявления над функцией — провал.
    undeclared: Vec<String>,
    /// Присваивание параметру — провал.
    param_writes: Vec<String>,
}

/// Спаны имён, текст которых — не имя их символа.
fn bad_symbol_spans(d: &Decompiled, imports: &BTreeMap<u64, String>) -> Vec<String> {
    let lines: Vec<&str> = d.text.lines().collect();
    d.symbols
        .iter()
        .filter_map(|s| {
            let want = match s.symbol {
                Symbol::Function(a) => format!("sub_{a:X}"),
                Symbol::Import(slot) => imports.get(&slot).cloned().unwrap_or_default(),
            };
            let got = lines
                .get((s.line as usize).wrapping_sub(1))
                .and_then(|l| l.get(s.col_start as usize - 1..s.col_end as usize - 1));
            (got != Some(want.as_str())).then(|| format!("{s:?}: {got:?} != {want:?}"))
        })
        .collect()
}

// These are the compiler declarations used by the scalar SSE printer.
// The exact header must be visible above the function. Neither another
// header nor an arbitrary _mm_ name is evidence of a declaration.
const EMMINTRIN: &str = "#include <emmintrin.h>";
const SSE2_SQRT_DECLARATIONS: &[&str] = &[
    "_mm_castpd_si128",
    "_mm_castps_si128",
    "_mm_castsi128_pd",
    "_mm_castsi128_ps",
    "_mm_cvtsd_f64",
    "_mm_cvtsi128_si32",
    "_mm_cvtsi32_si128",
    "_mm_cvtss_f32",
    "_mm_set_sd",
    "_mm_set_ss",
    "_mm_setzero_pd",
    "_mm_sqrt_sd",
    "_mm_sqrt_ss",
];

/// Carry block-comment state across lines; a literal or line comment does
/// not open a block comment. This is only used to recognize real directives.
fn block_comment_after(line: &str, mut block: bool) -> bool {
    let mut chars = line.bytes().peekable();
    let mut quoted = None;
    while let Some(c) = chars.next() {
        if block {
            if c == b'*' && chars.peek() == Some(&b'/') {
                chars.next();
                block = false;
            }
        } else if let Some(q) = quoted {
            if c == b'\\' {
                chars.next();
            } else if c == q {
                quoted = None;
            }
        } else if c == b'"' || c == b'\'' {
            quoted = Some(c);
        } else if c == b'/' {
            match chars.peek() {
                Some(b'/') => break,
                Some(b'*') => {
                    chars.next();
                    block = true;
                }
                _ => {}
            }
        }
    }
    block
}

/// Names the function calls and nothing above it declares: C would take such
/// a callee for `int f()`.
fn undeclared_calls(text: &str) -> Vec<&str> {
    let mut declared = BTreeSet::from(["sizeof", "offsetof"]);
    let mut out = Vec::new();
    let mut in_comment = false;
    let mut depth = 0u32;
    let mut in_function = false;
    for line in text.lines() {
        if !in_comment && !in_function {
            if depth == 0 && line == EMMINTRIN {
                declared.extend(SSE2_SQRT_DECLARATIONS.iter().copied());
            }
            if let Some(directive) = line.strip_prefix('#') {
                match directive.split_ascii_whitespace().next() {
                    Some("if" | "ifdef" | "ifndef") => depth = depth.saturating_add(1),
                    Some("endif") => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            in_function = !line.starts_with(' ')
                && !line.starts_with("static ")
                && line.ends_with(") {")
                && line.contains('(');
        }
        in_comment = block_comment_after(line, in_comment);
        let names = line.match_indices('(').filter_map(|(at, _)| {
            let from = line[..at].rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            let name = &line[from.map_or(0, |i| i + 1)..at];
            name.starts_with(|c: char| !c.is_ascii_digit()).then_some(name)
        });
        if line.starts_with(' ') {
            out.extend(names.filter(|n| !declared.contains(n)));
        } else {
            declared.extend(names);
        }
    }
    out
}

#[test]
fn sse_intrinsic_declarations_follow_public_sdk_header() {
    let body = "void f() {\n    _mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(2.0));\n}\n";
    let unknown = format!("{body}    _mm_sqrt_future();\n");
    let with_header = format!("#include <emmintrin.h>\n{unknown}");
    assert_eq!(undeclared_calls(&with_header), ["_mm_sqrt_future"]);
    let want = ["_mm_sqrt_sd", "_mm_setzero_pd", "_mm_set_sd"];
    for preamble in [
        "",
        "#include <xmmintrin.h>\n",
        "#include \"emmintrin.h\"\n",
        "/* a comment\n#include <emmintrin.h>\n*/\n",
        "#if 0\n#include <emmintrin.h>\n#endif\n",
    ] {
        assert_eq!(undeclared_calls(&format!("{preamble}{body}")), want, "{preamble:?}");
    }
    let body_include = body.replacen("void f() {\n", "void f() {\n#include <emmintrin.h>\n", 1);
    assert_eq!(undeclared_calls(&body_include), want);
}

fn images() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = corpus_pairs().into_iter().map(|(exe, _)| exe).collect();
    if let Ok(extra) = std::env::var("VECTRE_HONESTY_IMAGES") {
        out.extend(extra.split(';').filter(|s| !s.is_empty()).map(PathBuf::from));
    }
    out
}

/// Причины из сообщения диагностики: `имя (строка N) — причина; …`.
fn reasons(message: &str) -> Vec<String> {
    let body = message.split_once(": ").map_or(message, |(_, b)| b);
    body.split("; ")
        .filter_map(|part| part.split_once(" — ").map(|(_, why)| why))
        .map(|why| {
            // Имя регистра — в классе, номер строки — нет.
            why.split(" (").next().unwrap_or(why).to_owned()
        })
        .collect()
}

fn run(path: &Path, out_dir: Option<&Path>) -> Tally {
    let (db, img) = vect_db::open_path_with_sidecar(path, &vect_image::Cancel::none())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let mut t = Tally::default();
    let imports = vect_db::import_slot_names(&db, img);
    let mut rows = String::new();
    let text_dir = std::env::var_os("VECTRE_HONESTY_TEXT").map(PathBuf::from);
    let mut texts = String::new();
    for &addr in functions(&db, img) {
        let f = Function::new(&db, addr);
        if cfg(&db, img, f).is_empty() {
            continue;
        }
        t.functions += 1;
        let _ = warm_closure(&db, img, addr);
        let p = decompile(&db, img, f);
        if p.done {
            t.done += 1;
        }
        if text_dir.is_some() {
            let _ = writeln!(texts, "//@ {addr:#x} done={}", p.done);
            texts.push_str(&p.value.text);
            for d in &p.diagnostics {
                let _ = writeln!(texts, "//! {:?} {:#x}: {}", d.kind, d.addr, d.message);
            }
        }
        if p.value.text.is_empty() {
            continue;
        }
        t.with_c += 1;
        t.symbols += p.value.symbols.len();
        for bad in bad_symbol_spans(&p.value, imports) {
            t.bad_symbols.push(format!("{stem} {addr:#x}: {bad}"));
        }
        for name in undeclared_calls(&p.value.text) {
            t.undeclared.push(format!("{stem} {addr:#x}: {name}"));
        }
        if let Ok(writes) = parameter_writes(&p.value.text)
            && !writes.is_empty()
        {
            let refused = p.diagnostics.iter().any(|d| {
                d.kind == DiagnosticKind::Refusal && d.message.contains("параметру присваивается")
            });
            let what: Vec<String> =
                writes.iter().map(|w| format!("{} (строка {})", w.name, w.line)).collect();
            t.param_writes.push(format!(
                "{stem} {addr:#x} done={} refused={refused}: {}",
                p.done,
                what.join(", ")
            ));
        }
        let reads = match undefined_reads(&p.value.text) {
            Ok(r) => r,
            Err(CheckSkip::Unparsed { line, text }) => {
                t.unparsed.push(format!("{stem} {addr:#x}: line {line}: {text}"));
                continue;
            }
            Err(CheckSkip::NoFunction) => continue,
            Err(CheckSkip::Budget { .. } | CheckSkip::Truncated) => {
                t.skipped += 1;
                if p.done {
                    t.done_undefined.push(format!("{stem} {addr:#x}: проверка не сделана"));
                }
                continue;
            }
        };
        if reads.is_empty() {
            continue;
        }
        t.pairs += reads.len();
        let names: Vec<&str> = reads.iter().map(|r| r.name.as_str()).collect();
        if p.done {
            t.done_undefined.push(format!("{stem} {addr:#x}: {}", names.join(", ")));
        } else {
            t.partial_undefined += 1;
        }
        let diag = p.diagnostics.iter().find(|d| d.kind == DiagnosticKind::UndefinedRead);
        match diag {
            None => t.undiagnosed.push(format!("{stem} {addr:#x}: {}", names.join(", "))),
            Some(d) => {
                for why in reasons(&d.message) {
                    *t.reasons.entry(why).or_default() += 1;
                }
                let only = p.diagnostics.iter().all(|d| d.kind == DiagnosticKind::UndefinedRead);
                t.only_undefined += usize::from(only && !p.done);
                let _ = writeln!(
                    rows,
                    "{addr:#x}\t{}\t{only}\t{}\t{}",
                    p.done,
                    names.join(","),
                    d.message
                );
            }
        }
    }
    if let Some(dir) = out_dir {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(format!("{stem}.tsv")), rows).unwrap();
    }
    if let Some(dir) = text_dir {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{stem}.c")), texts).unwrap();
    }
    t
}

#[test]
fn printed_c_reads_only_defined_values() {
    let out_dir = std::env::var_os("VECTRE_HONESTY_OUT").map(PathBuf::from);
    let paths = images();
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(path) = paths.get(i) else { break };
                    let t = run_big_stack(path, out_dir.as_deref());
                    results.lock().unwrap().insert(i, (path.clone(), t));
                }
            });
        }
    });
    let results = results.into_inner().unwrap();
    let mut total = Tally::default();
    let mut report = String::from(
        "образ                              функций  с C   done  done+чт  part+чт  только-чт  пар\n",
    );
    for (path, t) in results.values() {
        let _ = writeln!(
            report,
            "{:<34} {:>7} {:>5} {:>6} {:>8} {:>8} {:>10} {:>5}",
            path.file_name().unwrap().to_string_lossy(),
            t.functions,
            t.with_c,
            t.done,
            t.done_undefined.len(),
            t.partial_undefined,
            t.only_undefined,
            t.pairs
        );
        total.functions += t.functions;
        total.with_c += t.with_c;
        total.done += t.done;
        total.done_undefined.extend(t.done_undefined.iter().cloned());
        total.partial_undefined += t.partial_undefined;
        total.only_undefined += t.only_undefined;
        total.pairs += t.pairs;
        total.skipped += t.skipped;
        total.undiagnosed.extend(t.undiagnosed.iter().cloned());
        total.unparsed.extend(t.unparsed.iter().cloned());
        total.symbols += t.symbols;
        total.bad_symbols.extend(t.bad_symbols.iter().cloned());
        total.undeclared.extend(t.undeclared.iter().cloned());
        total.param_writes.extend(t.param_writes.iter().cloned());
        for (k, v) in &t.reasons {
            *total.reasons.entry(k.clone()).or_default() += v;
        }
    }
    let _ = writeln!(
        report,
        "{:<34} {:>7} {:>5} {:>6} {:>8} {:>8} {:>10} {:>5}  (проверка не сделана: {})",
        "итого",
        total.functions,
        total.with_c,
        total.done,
        total.done_undefined.len(),
        total.partial_undefined,
        total.only_undefined,
        total.pairs,
        total.skipped
    );
    let _ = writeln!(
        report,
        "спанов имён символов: {}, не над своим именем: {}",
        total.symbols,
        total.bad_symbols.len()
    );
    let _ = writeln!(report, "функций с присваиванием параметру: {}", total.param_writes.len());
    let _ = writeln!(report, "причины (имя в диагностике, первые 8 на функцию):");
    for (k, v) in &total.reasons {
        let _ = writeln!(report, "  {v:>6}  {k}");
    }
    println!("{report}");
    let show = |v: &[String]| v.iter().take(40).cloned().collect::<Vec<_>>().join("\n");
    assert!(total.unparsed.is_empty(), "C вне грамматики проверки:\n{}", show(&total.unparsed));
    assert!(total.symbols > 0, "ни одного спана имени символа");
    assert!(
        total.bad_symbols.is_empty(),
        "спан имени не над своим именем ({}):\n{}",
        total.bad_symbols.len(),
        show(&total.bad_symbols)
    );
    assert!(
        total.undeclared.is_empty(),
        "вызов без объявления ({}):
{}",
        total.undeclared.len(),
        show(&total.undeclared)
    );
    assert!(
        total.param_writes.is_empty(),
        "C присваивает параметру ({}):
{}",
        total.param_writes.len(),
        show(&total.param_writes)
    );
    assert!(
        total.done_undefined.is_empty(),
        "done=true с чтением без определения ({}):\n{}",
        total.done_undefined.len(),
        show(&total.done_undefined)
    );
    assert!(
        total.undiagnosed.is_empty(),
        "чтение без определения без диагностики UndefinedRead ({}):\n{}",
        total.undiagnosed.len(),
        show(&total.undiagnosed)
    );
}

/// Анализ образа в потоке со стеком анализа GUI и MCP: печать и анализ
/// рекурсивны на больших функциях.
fn run_big_stack(path: &Path, out: Option<&Path>) -> Tally {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(vect_db::ANALYSIS_STACK)
            .spawn_scoped(s, || run(path, out))
            .expect("spawn")
            .join()
            .expect("analysis panicked")
    })
}
