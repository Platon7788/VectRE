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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use vect_symbols::{PdbFunction, pdb_functions, pdb_modules, pdb_public_functions};

use crate::corpus::repo_root;

// ── экспорт Ghidra ─────────────────────────────────────────────────────────

/// То, что пишет `ExportFunctions.java`.
#[derive(Debug, Deserialize)]
pub struct Export {
    pub program: String,
    pub base: u64,
    #[serde(default)]
    pub language: String,
    pub functions: Vec<GhidraFunction>,
    #[serde(default)]
    pub decompile_limit: u32,
    #[serde(default)]
    pub decompiled: Vec<Decompiled>,
    #[serde(default)]
    pub decompile_ms: u64,
}

/// Функция, как её видит Ghidra после автоанализа.
#[derive(Debug, Deserialize)]
pub struct GhidraFunction {
    pub addr: u64,
    /// Число адресов в теле (сумма диапазонов, не `end - start`).
    pub len: u64,
    pub name: String,
    #[serde(default)]
    pub thunk: bool,
    #[serde(default)]
    pub signature: String,
    /// Диапазоны тела `[start, end)`.
    #[serde(default)]
    pub ranges: Vec<(u64, u64)>,
}

impl GhidraFunction {
    /// Есть ли адрес в теле функции.
    pub fn covers(&self, addr: u64) -> bool {
        self.ranges.iter().any(|&(s, e)| s <= addr && addr < e)
    }

    /// Сколько байт из `[start, start + len)` покрыто телом.
    pub fn covered_of(&self, start: u64, len: u64) -> u64 {
        let end = start.saturating_add(len);
        self.ranges.iter().map(|&(s, e)| e.min(end).saturating_sub(s.max(start))).sum()
    }
}

/// Вердикт декомпилятора по одной функции.
#[derive(Debug, Deserialize)]
pub struct Decompiled {
    pub addr: u64,
    pub ok: bool,
    #[serde(default)]
    pub goto_count: u32,
    #[serde(default)]
    pub lines: u32,
    #[serde(default)]
    pub c: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl Export {
    pub fn parse(json: &str) -> anyhow::Result<Export> {
        serde_json::from_str(json).context("Ghidra export JSON")
    }

    pub fn addrs(&self) -> BTreeSet<u64> {
        self.functions.iter().map(|f| f.addr).collect()
    }

    pub fn function_at(&self, addr: u64) -> Option<&GhidraFunction> {
        self.functions.iter().find(|f| f.addr == addr)
    }

    pub fn decompiled_at(&self, addr: u64) -> Option<&Decompiled> {
        self.decompiled.iter().find(|d| d.addr == addr)
    }

    /// `goto` на 1000 строк по всем декомпилированным функциям.
    pub fn goto_rate(&self) -> GotoRate {
        let mut r = GotoRate::default();
        for d in &self.decompiled {
            r.functions += 1;
            if d.ok {
                r.ok += 1;
                r.gotos += u64::from(d.goto_count);
                r.lines += u64::from(d.lines);
                if d.goto_count > 0 {
                    r.with_goto += 1;
                }
            }
        }
        r
    }
}

/// Сводка по `goto` в декомпиляте Ghidra.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GotoRate {
    /// Сколько функций декомпилятор пробовал.
    pub functions: usize,
    /// Сколько закончил.
    pub ok: usize,
    /// Сколько из законченных содержат хотя бы один `goto`.
    pub with_goto: usize,
    pub gotos: u64,
    pub lines: u64,
}

impl GotoRate {
    /// `goto` на 1000 строк; `None`, если строк нет.
    pub fn per_1000(&self) -> Option<f64> {
        (self.lines > 0).then(|| self.gotos as f64 * 1000.0 / self.lines as f64)
    }
}

/// Число `\bgoto\b` в C; строки-комментарии (`/*`, `*`, `//`) пропускаются,
/// как у Ghidra `ExportFunctions.countGotos`.
fn count_gotos(c: &str) -> u32 {
    let mut n = 0u32;
    for line in c.lines() {
        let t = line.trim_start();
        if t.starts_with("/*") || t.starts_with('*') || t.starts_with("//") {
            continue;
        }
        n += count_word(line, "goto");
    }
    n
}

/// Строки как у Ghidra: пусто → 0, иначе 1 + число `'\n'`.
fn count_lines(c: &str) -> u32 {
    if c.is_empty() { 0 } else { 1 + c.bytes().filter(|&b| b == b'\n').count() as u32 }
}

fn count_word(s: &str, word: &str) -> u32 {
    let bytes = s.as_bytes();
    let w = word.as_bytes();
    let mut n = 0u32;
    let mut i = 0;
    while i + w.len() <= bytes.len() {
        if &bytes[i..i + w.len()] == w {
            let before = i == 0 || !is_word_byte(bytes[i - 1]);
            let after = i + w.len() == bytes.len() || !is_word_byte(bytes[i + w.len()]);
            if before && after {
                n += 1;
            }
            i += w.len();
        } else {
            i += 1;
        }
    }
    n
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Наш `goto`/1000: `decompile`/`emit_c` по адресам столбца Ghidra (первые N).
/// lua на основном стеке Windows (1 МиБ) переполняет `structure_from`;
/// тот же 64 МиБ, что у `structure_gate`.
fn ours_goto_rate(db: &vect_db::Database, img: vect_db::ImageInput, addrs: &[u64]) -> GotoRate {
    let db = db.clone();
    let addrs = addrs.to_vec();
    std::thread::Builder::new()
        .name("ours-goto".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || ours_goto_rate_inner(&db, img, &addrs))
        .expect("spawn ours-goto")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e))
}

fn ours_goto_rate_inner(
    db: &vect_db::Database,
    img: vect_db::ImageInput,
    addrs: &[u64],
) -> GotoRate {
    use vect_db::queries::Function;
    let mut r = GotoRate::default();
    for &addr in addrs {
        r.functions += 1;
        let d = vect_db::decompile(db, img, Function::new(db, addr));
        if d.value.text.is_empty() {
            continue;
        }
        r.ok += 1;
        let gotos = u64::from(count_gotos(&d.value.text));
        r.gotos += gotos;
        r.lines += u64::from(count_lines(&d.value.text));
        if gotos > 0 {
            r.with_goto += 1;
        }
    }
    r
}

fn print_goto_rate(who: &str, rate: &GotoRate) {
    match rate.per_1000() {
        Some(per) => println!(
            "{who} goto: {} in {} lines = {per:.2} per 1000 lines; {} of {} functions carry a goto; {} failed to decompile",
            rate.gotos,
            rate.lines,
            rate.with_goto,
            rate.ok,
            rate.functions - rate.ok
        ),
        None => println!("{who} goto: nothing decompiled"),
    }
}

// ── сравнение множеств ─────────────────────────────────────────────────────

/// Recall множества `found` против правды.
#[derive(Debug, PartialEq, Eq)]
pub struct Recall {
    pub hit: usize,
    pub total: usize,
    pub misses: Vec<u64>,
}

impl Recall {
    pub fn of(truth: &BTreeSet<u64>, found: &BTreeSet<u64>) -> Self {
        let misses: Vec<u64> = truth.difference(found).copied().collect();
        Self { hit: truth.len() - misses.len(), total: truth.len(), misses }
    }

    pub fn share(&self) -> f64 {
        if self.total == 0 { 1.0 } else { self.hit as f64 / self.total as f64 }
    }
}

/// Наши функции против функций Ghidra (и против правды, если она есть).
#[derive(Debug, PartialEq, Eq)]
pub struct Comparison {
    pub ours: usize,
    pub ghidra: usize,
    pub both: usize,
    pub ours_only: Vec<u64>,
    pub ghidra_only: Vec<u64>,
    pub recall_ours: Option<Recall>,
    pub recall_ghidra: Option<Recall>,
}

impl Comparison {
    pub fn of(ours: &BTreeSet<u64>, ghidra: &BTreeSet<u64>, truth: Option<&BTreeSet<u64>>) -> Self {
        Self {
            ours: ours.len(),
            ghidra: ghidra.len(),
            both: ours.intersection(ghidra).count(),
            ours_only: ours.difference(ghidra).copied().collect(),
            ghidra_only: ghidra.difference(ours).copied().collect(),
            recall_ours: truth.map(|t| Recall::of(t, ours)),
            recall_ghidra: truth.map(|t| Recall::of(t, ghidra)),
        }
    }
}

// ── правда из PDB ──────────────────────────────────────────────────────────

/// Что известно о функциях из PDB.
pub struct Truth {
    /// Все процедуры; у бинаря не из корпуса — вместе с публичными
    /// символами-функциями (PDB с сервера символов Microsoft почти целиком из
    /// них: у notepad64 49 процедур против 467 публичных символов).
    pub all: Vec<PdbFunction>,
    /// Только модули корпуса (`cond.obj`, `l*.obj` lua, ловушки), если бинарь
    /// из корпуса; иначе `None`.
    pub corpus: Option<Vec<PdbFunction>>,
    /// Сколько из `all` пришло из публичных символов (без длин).
    pub publics: usize,
}

impl Truth {
    pub fn read(exe: &Path, pdb: &Path, base: u64) -> anyhow::Result<Truth> {
        let bytes = fs::read(pdb).with_context(|| pdb.display().to_string())?;
        let mut all = pdb_functions(&bytes, base)?;
        let corpus_objects = corpus_objects(exe);
        let mut publics = 0;
        if corpus_objects.is_none() {
            let known: BTreeSet<u64> = all.iter().map(|f| f.addr).collect();
            let extra: Vec<PdbFunction> = pdb_public_functions(&bytes, base)?
                .into_iter()
                .filter(|f| !known.contains(&f.addr))
                .collect();
            publics = extra.len();
            all.extend(extra);
            all.sort_by_key(|f| f.addr);
        }
        let corpus = corpus_objects.map(|objects| {
            let mut v: Vec<PdbFunction> = pdb_modules(&bytes, base)
                .unwrap_or_default()
                .into_iter()
                .filter(|m| objects.contains(&module_file(&m.name)))
                .flat_map(|m| m.functions)
                .collect();
            v.sort_by_key(|f| f.addr);
            v.dedup_by_key(|f| f.addr);
            v
        });
        Ok(Truth { all, corpus, publics })
    }

    pub fn all_addrs(&self) -> BTreeSet<u64> {
        self.all.iter().map(|f| f.addr).collect()
    }

    pub fn corpus_addrs(&self) -> Option<BTreeSet<u64>> {
        self.corpus.as_ref().map(|v| v.iter().map(|f| f.addr).collect())
    }

    pub fn name_of(&self, addr: u64) -> Option<&str> {
        self.all.iter().find(|f| f.addr == addr).map(|f| f.name.as_str())
    }
}

/// Имена `.obj` корпуса для `<name>-<arch>-<opt>.exe` — как в
/// `crates/vect-db/tests/corpus_gate.rs`; `None`, если это не бинарь корпуса.
fn corpus_objects(exe: &Path) -> Option<BTreeSet<String>> {
    let stem = exe.file_stem()?.to_str()?;
    let mut parts = stem.split('-');
    let name = parts.next()?;
    let arch = parts.next()?;
    if !matches!(arch, "x64" | "x86") {
        return None;
    }
    let root = repo_root();
    let objects_of = |dir: PathBuf| -> Option<BTreeSet<String>> {
        let set: BTreeSet<String> = fs::read_dir(dir)
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
            .filter_map(|p| Some(format!("{}.obj", p.file_stem()?.to_str()?).to_lowercase()))
            .collect();
        Some(set)
    };
    match name {
        "lua" => objects_of(root.join("corpus").join("src").join("lua-5.4.7").join("src")),
        "traps" => objects_of(root.join("corpus").join("traps")),
        _ => {
            let src = root.join("corpus").join("src").join(format!("{name}.c"));
            src.is_file().then(|| BTreeSet::from([format!("{name}.obj")]))
        }
    }
}

fn module_file(name: &str) -> String {
    name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase()
}

// ── где Ghidra ─────────────────────────────────────────────────────────────

/// Скрипт headless внутри установки.
fn headless_in(dir: &Path) -> PathBuf {
    let name = if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" };
    dir.join("support").join(name)
}

/// Найти `analyzeHeadless`: явный каталог → переменная окружения → пробы
/// `<root>/ghidra_*_PUBLIC` в порядке убывания имени (новейшая первой).
pub fn find_headless(
    explicit: Option<&Path>,
    env: Option<&str>,
    probe_roots: &[PathBuf],
) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(headless_in(dir)).filter(|p| p.is_file());
    }
    if let Some(dir) = env.filter(|s| !s.is_empty()) {
        let p = headless_in(Path::new(dir));
        if p.is_file() {
            return Some(p);
        }
    }
    for root in probe_roots {
        let Ok(entries) = fs::read_dir(root) else { continue };
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ghidra_") && n.ends_with("_PUBLIC"))
            })
            .collect();
        candidates.sort();
        for dir in candidates.into_iter().rev() {
            let p = headless_in(&dir);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn default_probe_roots() -> Vec<PathBuf> {
    if cfg!(windows) { vec![PathBuf::from(r"D:\"), PathBuf::from(r"C:\")] } else { vec![] }
}

// ── запуск ─────────────────────────────────────────────────────────────────

/// Прогнать headless и вернуть путь к JSON. Exe копируется в `<out>/in`
/// один, без PDB (см. шапку модуля); проект Ghidra — в `<out>/proj`,
/// удаляется после прогона (`-deleteProject`).
fn run_headless(
    headless: &Path,
    exe: &Path,
    out: &Path,
    limit: u32,
    with_c: bool,
) -> anyhow::Result<PathBuf> {
    let stem = exe.file_stem().and_then(|s| s.to_str()).context("exe name")?;
    let in_dir = out.join("in");
    let proj = out.join("proj");
    fs::create_dir_all(&in_dir)?;
    fs::create_dir_all(&proj)?; // Ghidra требует, чтобы каталог проекта существовал.
    let lone_exe = in_dir.join(exe.file_name().context("exe name")?);
    fs::copy(exe, &lone_exe)
        .with_context(|| format!("copy {} -> {}", exe.display(), lone_exe.display()))?;
    let json = out.join(format!("{stem}.json"));
    let _ = fs::remove_file(&json);
    let script_dir = repo_root().join("xtask").join("ghidra");
    ensure!(
        script_dir.join("ExportFunctions.java").is_file(),
        "{} has no ExportFunctions.java",
        script_dir.display()
    );
    let mut cmd = Command::new(headless);
    cmd.arg(&proj)
        .arg(format!("vectre-{stem}"))
        .arg("-import")
        .arg(&lone_exe)
        .arg("-postScript")
        .arg("ExportFunctions.java")
        .arg(&json)
        .arg(limit.to_string());
    if with_c {
        cmd.arg("c");
    }
    cmd.arg("-scriptPath").arg(&script_dir).arg("-deleteProject");
    println!("ghidra: {}", headless.display());
    println!(
        "        {} -import {} (limit {limit}{})",
        proj.display(),
        lone_exe.display(),
        if with_c { ", c" } else { "" }
    );
    let started = Instant::now();
    let output = cmd.output().with_context(|| headless.display().to_string())?;
    let log = String::from_utf8_lossy(&output.stderr).into_owned()
        + &String::from_utf8_lossy(&output.stdout);
    fs::write(out.join(format!("{stem}.log")), &log)?;
    for line in log.lines().filter(|l| l.contains("ExportFunctions:") || l.contains("SCRIPT ERROR"))
    {
        println!("        {}", line.trim());
    }
    println!("        {:.1} s", started.elapsed().as_secs_f64());
    ensure!(
        output.status.success() && json.is_file(),
        "analyzeHeadless failed (status {}); log: {}",
        output.status,
        out.join(format!("{stem}.log")).display()
    );
    Ok(json)
}

// ── печать ─────────────────────────────────────────────────────────────────

/// Сколько адресов печатать в списках: десять или все (`--all`).
fn shown(all: bool) -> usize {
    if all { usize::MAX } else { 10 }
}

fn first_addrs(v: &[u64], n: usize) -> String {
    let mut s: Vec<String> = v.iter().take(n).map(|a| format!("{a:#x}")).collect();
    if v.len() > n {
        s.push("…".into());
    }
    s.join(" ")
}

fn print_comparison(label: &str, c: &Comparison, truth: Option<&Truth>, n: usize) {
    println!("{label}");
    println!(
        "  ours {}  ghidra {}  both {}  ours-only {}  ghidra-only {}",
        c.ours,
        c.ghidra,
        c.both,
        c.ours_only.len(),
        c.ghidra_only.len()
    );
    if let (Some(ro), Some(rg)) = (&c.recall_ours, &c.recall_ghidra) {
        println!(
            "  recall vs PDB: ours {}/{} = {:.4}   ghidra {}/{} = {:.4}",
            ro.hit,
            ro.total,
            ro.share(),
            rg.hit,
            rg.total,
            rg.share()
        );
        let name = |a: &u64| match truth.and_then(|t| t.name_of(*a)) {
            Some(n) => format!("{a:#x} {n}"),
            None => format!("{a:#x}"),
        };
        if !ro.misses.is_empty() {
            let v: Vec<String> = ro.misses.iter().take(n).map(name).collect();
            println!(
                "    ours misses:   {}{}",
                v.join(", "),
                if ro.misses.len() > n { " …" } else { "" }
            );
        }
        if !rg.misses.is_empty() {
            let v: Vec<String> = rg.misses.iter().take(n).map(name).collect();
            println!(
                "    ghidra misses: {}{}",
                v.join(", "),
                if rg.misses.len() > n { " …" } else { "" }
            );
        }
    }
    if !c.ours_only.is_empty() {
        println!("  ours-only:   {}", first_addrs(&c.ours_only, n));
    }
    if !c.ghidra_only.is_empty() {
        println!("  ghidra-only: {}", first_addrs(&c.ghidra_only, n));
    }
}

/// Ловушки: что Ghidra сделала с каждой `trap_*` (по имени из PDB).
fn print_traps(export: &Export, truth: &Truth, bits: u32) {
    let traps: Vec<&PdbFunction> =
        truth.all.iter().filter(|f| f.name.trim_start_matches('_').starts_with("trap_")).collect();
    if traps.is_empty() {
        return;
    }
    println!("traps (Ghidra):");
    for t in traps {
        let name = t.name.trim_start_matches('_');
        let f = t.addr;
        let Some(g) = export.function_at(f) else {
            println!("  {name:<16} {f:#x}: NOT a function in Ghidra");
            continue;
        };
        let covered = g.covered_of(f, u64::from(t.len));
        let d = export.decompiled_at(f);
        let verdict = match d {
            Some(d) if d.ok => format!("C {} lines, {} goto", d.lines, d.goto_count),
            Some(d) => format!("decompile FAILED: {}", d.error.as_deref().unwrap_or("?")),
            None => "not decompiled".into(),
        };
        println!(
            "  {name:<16} {f:#x}: {} `{}` body {} bytes, {covered}/{} of the PDB body ({} range{}), {verdict}",
            g.name,
            g.signature,
            g.len,
            t.len,
            g.ranges.len(),
            if g.ranges.len() == 1 { "" } else { "s" }
        );
        // Где именно продолжение, которое B0 обрезает (числа — из листингов,
        // как в `corpus_gate.rs`).
        let probe = |what: &str, addr: u64| {
            let inside = g.covers(addr);
            let own = export.function_at(addr).map(|o| o.name.clone());
            let other = export
                .functions
                .iter()
                .find(|o| o.addr != f && o.covers(addr))
                .map(|o| o.name.clone());
            let where_ = if inside {
                "inside the trap's body".to_string()
            } else if let Some(own) = own {
                format!("a separate function {own}")
            } else if let Some(other) = other {
                format!("inside {other}")
            } else {
                "in no function".to_string()
            };
            println!("      {what} {addr:#x}: {where_}");
        };
        match (name, bits) {
            ("trap_pushret", 64) => probe("push/ret tail", f + 0x9),
            ("trap_pushret", _) => probe("push/ret tail", f + 0xA),
            ("trap_callpop", 64) => probe("call/pop continuation", f + 0xD),
            ("trap_callpop", _) => probe("call/pop continuation", f + 0x11),
            _ => {}
        }
        if let Some(c) = d.filter(|d| d.ok).and_then(|d| d.c.as_deref()) {
            let has_switch = c.contains("switch");
            let warnings = c.lines().filter(|l| l.contains("WARNING")).count();
            println!("      switch: {has_switch}, decompiler warnings: {warnings}");
            if matches!(
                name,
                "trap_pushret" | "trap_callpop" | "trap_overlap" | "trap_junk" | "trap_seh"
            ) {
                for line in c.lines() {
                    println!("      | {line}");
                }
            }
        }
    }
}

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
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/ghidra-export.json");

    #[test]
    fn the_export_parses_and_the_goto_rate_is_per_thousand_lines() {
        let e = Export::parse(FIXTURE).unwrap();
        assert_eq!(e.program, "sample.exe");
        assert_eq!(e.base, 0x140000000);
        assert_eq!(e.functions.len(), 4);
        assert_eq!(e.functions[1].name, "thunk_FUN_140001010");
        assert!(e.functions[1].thunk);
        assert_eq!(
            e.functions[3].ranges,
            vec![(0x140001100, 0x140001120), (0x140001130, 0x140001140)]
        );
        assert!(e.functions[3].covers(0x140001135));
        assert!(!e.functions[3].covers(0x140001125));
        // Тело 0x100..0x120 и 0x130..0x140 против PDB-длины 0x50 от 0x100:
        // покрыто 0x20 + 0x10.
        assert_eq!(e.functions[3].covered_of(0x140001100, 0x50), 0x30);

        let r = e.goto_rate();
        assert_eq!(r, GotoRate { functions: 3, ok: 2, with_goto: 1, gotos: 3, lines: 150 });
        assert_eq!(r.per_1000(), Some(20.0));
        assert_eq!(count_gotos("int f(void)\n{\n  goto L;\nL:\n  return 1;\n}\n"), 1);
        assert_eq!(count_gotos("  goto L; gotos;\n"), 1);
        assert_eq!(count_gotos("// goto L;\n/* goto */\n * goto\nint x;\n"), 0);
        assert_eq!(count_lines("a\n"), 2);
        assert_eq!(count_lines(""), 0);
        let mut ours = GotoRate::default();
        for c in
            ["int f(void)\n{\n  goto L;\nL:\n  return 1;\n}\n", "int g(void)\n{\n  return 1;\n}\n"]
        {
            ours.functions += 1;
            ours.ok += 1;
            let g = u64::from(count_gotos(c));
            ours.gotos += g;
            ours.lines += u64::from(count_lines(c));
            if g > 0 {
                ours.with_goto += 1;
            }
        }
        assert_eq!(ours.gotos, 1);
        assert_eq!(ours.with_goto, 1);
        assert!(ours.per_1000().unwrap() > 0.0);
        assert_eq!(e.decompiled_at(0x140001100).unwrap().error.as_deref(), Some("timeout"));
        assert_eq!(
            e.decompiled_at(0x140001000).unwrap().c.as_deref(),
            Some("int f(void)\n{\n  return 1;\n}\n")
        );
    }

    #[test]
    fn the_comparison_counts_both_sides_and_recall_against_the_truth() {
        let e = Export::parse(FIXTURE).unwrap();
        let ghidra = e.addrs();
        let ours: BTreeSet<u64> = [0x140001000, 0x140001010, 0x140001200].into_iter().collect();
        let truth: BTreeSet<u64> =
            [0x140001000, 0x140001020, 0x140001100, 0x140001200].into_iter().collect();
        let c = Comparison::of(&ours, &ghidra, Some(&truth));
        assert_eq!(c.ours, 3);
        assert_eq!(c.ghidra, 4);
        assert_eq!(c.both, 2);
        assert_eq!(c.ours_only, vec![0x140001200]);
        assert_eq!(c.ghidra_only, vec![0x140001020, 0x140001100]);
        let ro = c.recall_ours.unwrap();
        assert_eq!((ro.hit, ro.total), (2, 4));
        assert_eq!(ro.misses, vec![0x140001020, 0x140001100]);
        let rg = c.recall_ghidra.unwrap();
        assert_eq!((rg.hit, rg.total), (3, 4));
        assert_eq!(rg.misses, vec![0x140001200]);
        assert_eq!(Comparison::of(&ours, &ghidra, None).recall_ours, None);
        // Пустая правда — recall 1, а не деление на ноль.
        assert_eq!(Recall::of(&BTreeSet::new(), &ours).share(), 1.0);
    }

    #[test]
    fn a_ghidra_install_is_found_explicitly_by_env_or_by_probing_and_the_newest_wins() {
        let tmp = std::env::temp_dir().join(format!("vectre-ghidra-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mk = |name: &str| {
            let support = tmp.join(name).join("support");
            fs::create_dir_all(&support).unwrap();
            fs::write(headless_in(&tmp.join(name)), "").unwrap();
            tmp.join(name)
        };
        let old = mk("ghidra_11.3_PUBLIC");
        let new = mk("ghidra_12.1_PUBLIC");
        fs::create_dir_all(tmp.join("ghidra_13.0_PUBLIC")).unwrap(); // без support — не считается
        let bare = tmp.join("ghidra_9.0_PUBLIC");
        fs::create_dir_all(&bare).unwrap();

        let roots = vec![tmp.clone()];
        assert_eq!(find_headless(None, None, &roots), Some(headless_in(&new)));
        assert_eq!(
            find_headless(None, Some(old.to_str().unwrap()), &roots),
            Some(headless_in(&old))
        );
        assert_eq!(
            find_headless(Some(&old), Some(new.to_str().unwrap()), &roots),
            Some(headless_in(&old))
        );
        // Явный каталог без скрипта — не найдено, без отката на пробы.
        assert_eq!(find_headless(Some(&bare), None, &roots), None);
        // Переменная с мусором — откат на пробы.
        assert_eq!(
            find_headless(None, Some(bare.to_str().unwrap()), &roots),
            Some(headless_in(&new))
        );
        assert_eq!(find_headless(None, None, &[tmp.join("nowhere")]), None);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn corpus_objects_are_named_from_the_exe_stem() {
        let objs = |s: &str| corpus_objects(Path::new(s));
        assert_eq!(
            objs("corpus/build/cond-x64-Od.exe"),
            Some(BTreeSet::from(["cond.obj".to_string()]))
        );
        assert!(objs("corpus/build/lua-x86-O2.exe").unwrap().contains("lvm.obj"));
        assert!(objs("corpus/build/traps-x64-Od.exe").unwrap().contains("pushret.obj"));
        assert_eq!(objs(r"C:\Windows\System32\notepad.exe"), None);
        assert_eq!(objs("corpus/build/nosuch-x64-Od.exe"), None);
    }

    #[test]
    fn flags_are_parsed_and_the_exe_is_required() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let a = parse_args(&s(&[
            "a.exe", "--limit", "7", "--c", "--all", "--ghidra", "G", "--json", "j.json",
        ]))
        .unwrap();
        assert_eq!(a.exe, PathBuf::from("a.exe"));
        assert_eq!(a.limit, 7);
        assert!(a.with_c);
        assert!(a.all);
        assert!(!parse_args(&s(&["a.exe"])).unwrap().all);
        assert_eq!(a.ghidra.as_deref(), Some(Path::new("G")));
        assert_eq!(a.json.as_deref(), Some(Path::new("j.json")));
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["a.exe", "--bogus"])).is_err());
        assert!(parse_args(&s(&["a.exe", "b.exe"])).is_err());
        assert!(parse_args(&s(&["a.exe", "--limit"])).is_err());
    }
}
