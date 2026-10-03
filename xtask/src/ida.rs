//! `cargo xtask compare-ida <binary>` — IDA как свидетель, не эталон (LST-3).
//!
//! Цель — не совпасть с IDA, а превзойти её: больше истинных фактов, меньше
//! ложных, у каждого — происхождение. Поэтому каждое расхождение получает
//! вердикт против **правды**, а не «как у IDA»: PDB (корпус — полная правда,
//! System32 с PDB Microsoft — частичная), доказательство по байтам и потоку
//! (релокации, строка, целый CFG), и лишь потом — сама IDA. Где правды нет
//! (дампы владельца), расхождение помечено «не проверено». Подробно —
//! `docs/ida.md`.
//!
//! Что сверяется: функции (начала, точность и полнота обеих сторон против
//! правды, границы, классы «только у IDA» с доказательствами, источник
//! каждой нашей функции), инструкции (длина, мнемоника, код против данных),
//! виды операндов, имена в операндах (во всех формах имени, через листинг
//! GUI), имена кадра `arg_N`/`var_N`, ссылки кода.
//!
//! IDA не зависимость: экспорт готов (`--ida-export`) — IDA не нужна; иначе
//! экспорт делает `xtask/ida/export_ida.py` через idalib (`run.rs`).

mod export;
mod functions;
mod listing;
mod names;
mod ours;
mod proof;
mod report;
mod run;
mod truth;
mod verdicts;

#[cfg(test)]
mod gate;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, bail, ensure};
use sha2::{Digest, Sha256};

use export::Export;
use names::OurLine;
use ours::Ours;
use proof::Proof;
use report::{Class, Example, Report, Section, fmt_share, share};
use truth::FuncTruth;

const USAGE: &str = "usage: cargo xtask compare-ida <binary> [--ida-export <file>] [--idat <idat.exe | IDA dir>] \
[--ida-db <copy source .i64/.idb>] [--python <exe>] [--pdb <file>] [--listing <file> | --no-names] \
[--out <dir>] [--limit <n>] [--examples <n>] [--json]";

/// Флаги команды.
#[derive(Debug, Default)]
pub struct Args {
    pub binary: PathBuf,
    pub ida_export: Option<PathBuf>,
    pub idat: Option<PathBuf>,
    pub ida_db: Option<PathBuf>,
    pub python: Option<String>,
    pub pdb: Option<PathBuf>,
    pub listing: Option<PathBuf>,
    pub no_names: bool,
    pub out: Option<PathBuf>,
    /// Сколько общих функций (по адресу) сверять поинструкционно; 0 — все.
    pub limit: usize,
    pub examples: usize,
    pub json: bool,
}

pub fn parse_args(args: &[String]) -> anyhow::Result<Args> {
    let mut a = Args { examples: 5, ..Args::default() };
    let mut binary = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| -> anyhow::Result<String> {
            it.next().cloned().with_context(|| format!("{flag} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--ida-export" => a.ida_export = Some(value(arg)?.into()),
            "--idat" => a.idat = Some(value(arg)?.into()),
            "--ida-db" => a.ida_db = Some(value(arg)?.into()),
            "--python" => a.python = Some(value(arg)?),
            "--pdb" => a.pdb = Some(value(arg)?.into()),
            "--listing" => a.listing = Some(value(arg)?.into()),
            "--no-names" => a.no_names = true,
            "--out" => a.out = Some(value(arg)?.into()),
            "--limit" => a.limit = value(arg)?.parse().context("--limit <n>")?,
            "--examples" => a.examples = value(arg)?.parse().context("--examples <n>")?,
            "--json" => a.json = true,
            s if s.starts_with("--") => bail!("unknown flag {s}\n{USAGE}"),
            s => {
                ensure!(binary.is_none(), "one binary at a time (got {s})\n{USAGE}");
                binary = Some(PathBuf::from(s));
            }
        }
    }
    a.binary = binary.context(USAGE)?;
    ensure!(!(a.listing.is_some() && a.no_names), "--listing and --no-names exclude each other");
    Ok(a)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn compare_ida(args: &[String]) -> anyhow::Result<()> {
    let a = parse_args(args)?;
    ensure!(a.binary.is_file(), "{}: no such file", a.binary.display());
    let out = a.out.clone().unwrap_or_else(|| std::env::temp_dir().join("vectre-ida"));
    fs::create_dir_all(&out)?;
    let export_path = match &a.ida_export {
        Some(p) => p.clone(),
        None => {
            let env = std::env::var("IDADIR").ok();
            let Some(ida) = run::find_ida(a.idat.as_deref(), env.as_deref(), &run::default_roots())
            else {
                println!(
                    "IDA not found, comparison skipped (--idat <idat.exe | dir>, IDADIR, or --ida-export <file>)"
                );
                return Ok(());
            };
            let python = a.python.clone().or_else(|| std::env::var("VECTRE_IDA_PYTHON").ok());
            let python = python.unwrap_or_else(|| "python".into());
            let input = a.ida_db.as_deref().unwrap_or(&a.binary);
            run::run_export(&ida, &python, input, &out)?
        }
    };
    let listing = match (&a.listing, a.no_names) {
        (Some(p), _) => Some(p.clone()),
        (None, true) => None,
        (None, false) => Some(run::run_listing_dump(&a.binary, &out)?),
    };
    let rep = compare(
        &a.binary,
        &export_path,
        a.pdb.as_deref(),
        listing.as_deref(),
        a.limit,
        a.examples,
    )?;
    if a.json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        rep.print();
        println!();
        println!("export: {}", export_path.display());
    }
    Ok(())
}

/// Вся сверка одного бинаря с готовым экспортом (её зовут и команда, и
/// ворота).
pub fn compare(
    binary: &Path,
    export_path: &Path,
    pdb: Option<&Path>,
    listing: Option<&Path>,
    limit: usize,
    examples: usize,
) -> anyhow::Result<Report> {
    let file = fs::read(binary).with_context(|| binary.display().to_string())?;
    let sha = sha256_hex(&file);
    let started = Instant::now();
    let export = Export::read(BufReader::new(
        fs::File::open(export_path).with_context(|| export_path.display().to_string())?,
    ))?;
    eprintln!("read the IDA export: {:.1} s", started.elapsed().as_secs_f64());
    if let Some(theirs) = &export.header.sha256 {
        ensure!(
            theirs.eq_ignore_ascii_case(&sha),
            "the IDA export is of another file: sha256 {theirs} != {sha} ({})",
            binary.display()
        );
    }
    let started = Instant::now();
    let (db, img) =
        vect_db::open(&file).map_err(|e| anyhow::anyhow!("{}: {e}", binary.display()))?;
    let image = img.parsed(&db);
    ensure!(
        export.header.base == image.base(),
        "IDA loaded {} at {:#x}, VectRE at {:#x}",
        export.header.input,
        export.header.base,
        image.base()
    );
    let common: Vec<u64> = {
        let ida: BTreeSet<u64> = export.funcs.iter().map(|f| f.start).collect();
        vect_db::queries::functions(&db, img).iter().copied().filter(|f| ida.contains(f)).collect()
    };
    let scope: BTreeSet<u64> =
        if limit == 0 { BTreeSet::new() } else { common.iter().copied().take(limit).collect() };
    let framed: BTreeSet<u64> =
        if limit == 0 { common.iter().copied().collect() } else { scope.clone() };
    let ours: Ours = ours::collect(&db, img, &framed);
    eprintln!("VectRE side: {:.1} s", started.elapsed().as_secs_f64());
    let pdb = pdb.map(Path::to_path_buf).or_else(|| {
        let p = binary.with_extension("pdb");
        p.is_file().then_some(p)
    });
    let corpus = crate::compare::truth::corpus_objects(binary).is_some();
    let truth = FuncTruth::read(pdb.as_deref(), image, corpus)?;
    let ptr_relocs = vect_db::pointer_relocations(&db, img).sites.clone();
    let code_relocs = vect_db::code_relocations(&db, img).sites.clone();
    let proof = Proof { image, ptr_relocs: &ptr_relocs, code_relocs: &code_relocs };

    let mut rep = Report {
        input: binary.file_name().and_then(|n| n.to_str()).unwrap_or("?").to_owned(),
        ida: export.header.ida.clone(),
        base: image.base(),
        bits: image.bits(),
        truth: format!(
            "{:?} — {}; relocations: {} pointer slots, {} in code",
            truth.level,
            truth.source,
            ptr_relocs.len(),
            code_relocs.len()
        ),
        sections: Vec::new(),
        metrics: BTreeMap::new(),
    };
    let (pointers, vtables) = functions::pointer_targets(&db, img, &proof);
    let fctx = functions::Ctx {
        db: &db,
        img,
        export: &export,
        ours: &ours,
        truth: &truth,
        proof: &proof,
        pointers: &pointers,
        vtables: &vtables,
        examples,
    };
    let started = Instant::now();
    let s = functions::section(&fctx, &mut rep);
    rep.sections.push(s);
    eprintln!("functions: {:.1} s", started.elapsed().as_secs_f64());
    let lctx = listing::Ctx { export: &export, ours: &ours, truth: &truth, examples, only: &scope };
    let s = listing::insns(&lctx, &mut rep);
    rep.sections.push(s);
    let s = listing::frames(&lctx, &mut rep);
    rep.sections.push(s);
    let s = listing::xrefs(&lctx, &mut rep);
    rep.sections.push(s);
    let all = verdicts::parse(verdicts::FILE)?;
    let known = verdicts::for_input(&all, &sha);
    if let Some(l) = listing {
        let lines = read_listing(l)?;
        let known = verdicts::demangle_map(&known);
        let st = names::compare(&export, &lines, &proof, &known, &truth.names, examples);
        let s = names_section(&st, &mut rep);
        rep.sections.push(s);
    }
    rep.sections.push(verdicts::section(&known, &proof)?);
    Ok(rep)
}

fn read_listing(path: &Path) -> anyhow::Result<Vec<OurLine>> {
    let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    text.lines()
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_str(l).with_context(|| format!("{}:{}", path.display(), i + 1))
        })
        .collect()
}

/// Раздел имён из итога `names::compare`.
fn names_section(st: &names::NameStats, rep: &mut Report) -> Section {
    let mut s = Section::new("names in operands (listing as the GUI shows it)");
    s.line("instructions / named addresses compared", format!("{} / {}", st.insns, st.compared));
    s.line(
        "same name: mangled / short / full",
        format!(
            "{} / {} / {}",
            fmt_share(share(st.same_mangled, st.compared)),
            fmt_share(share(st.same_short, st.compared)),
            fmt_share(share(st.same_full, st.compared))
        ),
    );
    s.line("VectRE honest number where IDA's address is false", st.honest_unknown_wins.to_string());
    rep.metric("names.same_mangled", share(st.same_mangled, st.compared));
    rep.metric("names.same_short", share(st.same_short, st.compared));
    rep.metric("names.honest_unknown_wins", Some(st.honest_unknown_wins as f64));
    let mut classes: Vec<Class> = st
        .classes
        .iter()
        .map(|(name, c)| Class {
            name: name.clone(),
            count: c.count,
            verdicts: report::Verdicts {
                ida_right: c.ida_right,
                ours_right: c.ours_right,
                both: c.both,
                undecided: c.undecided,
            },
            examples: c
                .examples
                .iter()
                .map(|(addr, ida, ours, note)| Example {
                    addr: *addr,
                    ida: ida.clone(),
                    ours: ours.clone(),
                    note: note.clone(),
                })
                .collect(),
        })
        .collect();
    classes.sort_by_key(|c| std::cmp::Reverse(c.count));
    s.classes = classes;
    s
}
