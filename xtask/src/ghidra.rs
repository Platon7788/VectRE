//! `cargo xtask compare-ghidra <exe>` — Ghidra как измерительный прибор
//! (спек B §6.4).
//!
//! Не зависимость: без Ghidra команда говорит «Ghidra не найдена, сравнение
//! пропущено» и выходит нулём. С ней — запускает `analyzeHeadless` с
//! `xtask/ghidra/ExportFunctions.java`, который после автоанализа пишет в
//! JSON каждую найденную функцию (адрес, длина тела, диапазоны, имя, thunk,
//! прототип) и вердикт декомпилятора по первым N функциям (закончил ли,
//! строк C, число `goto`). Здесь JSON читается и кладётся рядом с нашим
//! `functions` и с правдой из PDB, если PDB есть:
//!
//! - сколько функций у нас, у Ghidra, в PDB; recall каждого против PDB;
//! - пересечение, «только у нас», «только у Ghidra» — с первыми адресами;
//! - `goto` на 1000 строк у Ghidra и наш столбец по `decompile`/`emit_c` на
//!   тех же первых N функциях (спек B4 §2.3, §6); не ворота;
//! - на бинаре ловушек — по каждой `trap_*`: что Ghidra сделала с хвостом
//!   `push/ret`, с продолжением `call/pop`, с телами за таблицей переходов,
//!   с телом `__except`, и сколько `goto` напечатала.
//!
//! Ghidra получает **только exe**: файл копируется в рабочий каталог один,
//! без PDB, — иначе анализатор PDB подхватит символы, и сравнивалось бы не
//! обнаружение, а чтение отладочной информации. По той же причине `xtask`
//! не передаёт Ghidra `.pdata`-подсказок: она читает их сама, как и мы.
//!
//! Где Ghidra: `--ghidra <dir>`, иначе `GHIDRA_INSTALL_DIR`, иначе первый
//! из `D:\ghidra_*_PUBLIC`, `C:\ghidra_*_PUBLIC` (по убыванию имени —
//! новейшая версия). Нужен `support\analyzeHeadless.bat` (на Unix —
//! `support/analyzeHeadless`) и Java на `PATH`.
//!
//! Флаги: `--pdb <file>` (по умолчанию `<exe>.pdb` рядом, если есть; PDB
//! с сервера символов Microsoft, где одни публичные символы, тоже годится —
//! тогда правда без длин), `--limit <n>` (сколько функций декомпилировать,
//! по адресу; 500 по умолчанию, 0 — все), `--out <dir>` (куда класть JSON и
//! проект Ghidra; по умолчанию `<temp>/vectre-ghidra`), `--json <file>`
//! (не запускать Ghidra, а прочитать готовый экспорт), `--c` (просить у
//! скрипта и текст C — он печатается для ловушек).

mod export;
mod headless;
mod metrics;
mod report;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, bail, ensure};

use export::{Decompiled, Export};
use headless::{default_probe_roots, find_headless, run_headless};
use metrics::{ours_goto_rate, print_goto_rate};
use report::{print_comparison, print_traps};

use crate::compare::sets::Comparison;
use crate::compare::truth::Truth;
use crate::compare::{first_addrs, shown};

// ── команда ────────────────────────────────────────────────────────────────

struct Args {
    exe: PathBuf,
    ghidra: Option<PathBuf>,
    pdb: Option<PathBuf>,
    json: Option<PathBuf>,
    out: Option<PathBuf>,
    limit: u32,
    with_c: bool,
    /// Печатать списки промахов и «только у …» целиком, а не первые десять.
    all: bool,
}

fn parse_args(args: &[String]) -> anyhow::Result<Args> {
    let mut exe = None;
    let mut a = Args {
        exe: PathBuf::new(),
        ghidra: None,
        pdb: None,
        json: None,
        out: None,
        limit: 500,
        with_c: false,
        all: false,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| -> anyhow::Result<PathBuf> {
            it.next().map(PathBuf::from).with_context(|| format!("{flag} needs a value"))
        };
        match arg.as_str() {
            "--ghidra" => a.ghidra = Some(value("--ghidra")?),
            "--pdb" => a.pdb = Some(value("--pdb")?),
            "--json" => a.json = Some(value("--json")?),
            "--out" => a.out = Some(value("--out")?),
            "--limit" => {
                a.limit = value("--limit")?.to_string_lossy().parse().context("--limit <n>")?;
            }
            "--c" => a.with_c = true,
            "--all" => a.all = true,
            s if s.starts_with("--") => bail!("unknown flag {s}"),
            s => {
                ensure!(exe.is_none(), "one exe at a time (got {s} after {:?})", exe);
                exe = Some(PathBuf::from(s));
            }
        }
    }
    a.exe = exe.context(
        "usage: cargo xtask compare-ghidra <exe> [--ghidra <dir>] [--pdb <file>] [--json <file>] [--out <dir>] [--limit <n>] [--c] [--all]",
    )?;
    Ok(a)
}

pub fn compare_ghidra(args: &[String]) -> anyhow::Result<()> {
    let a = parse_args(args)?;
    ensure!(a.exe.is_file(), "{}: no such file", a.exe.display());

    // Наши функции — те же, что `vectre functions`.
    let file = fs::read(&a.exe)?;
    let started = Instant::now();
    let (db, img) =
        vect_db::open(&file).map_err(|e| anyhow::anyhow!("{}: {e}", a.exe.display()))?;
    let image = img.parsed(&db);
    let (base, bits) = (image.base(), image.bits());
    let ours: BTreeSet<u64> = vect_db::queries::functions(&db, img).iter().copied().collect();
    println!(
        "{}: {} functions ({:.1} s)",
        a.exe.display(),
        ours.len(),
        started.elapsed().as_secs_f64()
    );

    // Правда.
    let pdb = a.pdb.clone().or_else(|| {
        let p = a.exe.with_extension("pdb");
        p.is_file().then_some(p)
    });
    let truth = match &pdb {
        Some(p) => {
            let t = Truth::read(&a.exe, p, base)?;
            println!(
                "pdb: {} — {} functions ({} procedures, {} public symbols without lengths){}",
                p.display(),
                t.all.len(),
                t.all.len() - t.publics,
                t.publics,
                match &t.corpus {
                    Some(c) => format!(", {} in corpus modules", c.len()),
                    None => String::new(),
                }
            );
            Some(t)
        }
        None => {
            println!("pdb: none");
            None
        }
    };

    // Ghidra.
    let json = match &a.json {
        Some(j) => j.clone(),
        None => {
            let env = std::env::var("GHIDRA_INSTALL_DIR").ok();
            let Some(headless) =
                find_headless(a.ghidra.as_deref(), env.as_deref(), &default_probe_roots())
            else {
                println!(
                    "Ghidra не найдена, сравнение пропущено (--ghidra <dir> или GHIDRA_INSTALL_DIR)"
                );
                let n = if a.limit == 0 { ours.len() } else { a.limit as usize };
                let addrs: Vec<u64> = ours.iter().copied().take(n).collect();
                let started = Instant::now();
                let rate = ours_goto_rate(&db, img, &addrs);
                print_goto_rate("ours", &rate);
                println!(
                    "        ours decompile {:.1} s (first {n} by address)",
                    started.elapsed().as_secs_f64()
                );
                return Ok(());
            };
            let out = a.out.clone().unwrap_or_else(|| std::env::temp_dir().join("vectre-ghidra"));
            run_headless(&headless, &a.exe, &out, a.limit, a.with_c)?
        }
    };
    let export =
        Export::parse(&fs::read_to_string(&json).with_context(|| json.display().to_string())?)?;
    ensure!(
        export.base == base,
        "Ghidra loaded {} at {:#x}, we at {:#x}",
        export.program,
        export.base,
        base
    );
    let thunks = export.functions.iter().filter(|f| f.thunk).count();
    let non_thunks = export.functions.len() - thunks;
    let capped = export.decompile_limit != 0 && non_thunks > export.decompile_limit as usize;
    println!(
        "ghidra: {} as {}: {} functions ({thunks} thunks), {} of {non_thunks} non-thunk functions decompiled in {:.1} s{}",
        export.program,
        export.language,
        export.functions.len(),
        export.decompiled.len(),
        export.decompile_ms as f64 / 1000.0,
        if capped {
            format!(
                " — capped at the first {} by address, the rest is not decompiled",
                export.decompile_limit
            )
        } else {
            String::new()
        }
    );

    let ghidra = export.addrs();
    // Что из «только у нас» — начала диапазонов `.pdata` (на x64 —
    // фрагменты с `UNW_FLAG_CHAININFO`, которые `function_bounds` считает
    // функциями; известная неточность B0, журнал задачи 5).
    let pdata_starts: BTreeSet<u64> =
        image.function_bounds_slice().iter().map(|b| b.start).collect();
    let explain_ours_only = |c: &Comparison| {
        let pdata = c.ours_only.iter().filter(|a| pdata_starts.contains(a)).count();
        if !c.ours_only.is_empty() {
            println!(
                "    of ours-only: {pdata} are .pdata range starts, {} are not",
                c.ours_only.len() - pdata
            );
        }
    };
    if let Some(t) = &truth {
        if let Some(corpus) = t.corpus_addrs() {
            let c = Comparison::of(&ours, &ghidra, Some(&corpus));
            print_comparison("vs PDB, corpus modules:", &c, Some(t), shown(a.all));
            explain_ours_only(&c);
        }
        let c = Comparison::of(&ours, &ghidra, Some(&t.all_addrs()));
        let label = if t.publics > 0 {
            "vs PDB, procedures and public symbols:"
        } else {
            "vs PDB, all modules:"
        };
        print_comparison(label, &c, Some(t), shown(a.all));
        explain_ours_only(&c);
    } else {
        let c = Comparison::of(&ours, &ghidra, None);
        print_comparison("ours vs ghidra:", &c, None, shown(a.all));
        explain_ours_only(&c);
    }

    print_goto_rate("ghidra", &export.goto_rate());
    let ours_addrs: Vec<u64> = export.decompiled.iter().map(|d| d.addr).collect();
    let started = Instant::now();
    let ours_rate = ours_goto_rate(&db, img, &ours_addrs);
    print_goto_rate("ours", &ours_rate);
    println!(
        "        ours decompile {:.1} s (same {} as Ghidra column)",
        started.elapsed().as_secs_f64(),
        ours_addrs.len()
    );

    // Ошибки декомпилятора — поимённо, их обычно единицы.
    let failed: Vec<&Decompiled> = export.decompiled.iter().filter(|d| !d.ok).collect();
    if !failed.is_empty() {
        let mut by_msg: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        for d in failed {
            by_msg.entry(d.error.as_deref().unwrap_or("?")).or_default().push(d.addr);
        }
        for (msg, addrs) in by_msg {
            println!(
                "  decompile failed ({}): {} — {}",
                addrs.len(),
                first_addrs(&addrs, 5),
                msg.trim()
            );
        }
    }

    if let Some(t) = &truth {
        print_traps(&export, t, bits);
    }
    println!("json: {}", json.display());
    Ok(())
}

#[cfg(test)]
mod tests;
