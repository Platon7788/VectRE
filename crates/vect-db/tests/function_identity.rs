//! FID-1: сколько функций одинаковы с точностью до раскладки — между
//! образами одного набора и между версиями одного модуля. Отвечает на два
//! вопроса: стоит ли кэш анализа по содержимому функции (ключ — её
//! отпечаток, результат переиспользуется между образцами и версиями) и
//! можно ли ключевать сводки функций (стадия CS) глубоким отпечатком.
//!
//! Не ворота — журнал: `cargo xtask measure function_identity`. Отпечатки —
//! [`vect_db::fingerprints`] (что маскируется — `vect_analysis::fingerprint`).
//!
//! Наборы:
//! - **corpus** — все `corpus/build/*.exe` (MSVC, x86/x64, Od/O1/O2);
//! - **system32** — `C:\Windows\System32\*.dll` по имени, каждая
//!   `VECTRE_FID_STEP`-я (1 — все), не больше `VECTRE_FID_MAX_MB` (32) МиБ,
//!   только x64 без .NET;
//! - **версии** — `C:\Windows\WinSxS`: одна и та же DLL компонента amd64 в
//!   самой старой и самой новой версии (полные PE разного размера, 64 КиБ —
//!   32 МиБ, не .NET),
//!   `VECTRE_FID_PAIRS` (300) пар, равномерно по имени; и lua Od → O2 корпуса
//!   (один исходник, другой уровень оптимизации — **не** пара версий).
//!
//! Таблицы — в stderr и в `target/function_identity/report.txt`, строка на
//! образ (время, пик памяти) — в `target/function_identity/images.tsv`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustc_hash::FxHashSet;
use vect_db::queries::{Function, cfg, functions_measured};
use vect_db::{export_names, fingerprints, pdb_names};
use vect_ir::{ImageHashMap, ImageHashSet};
use vect_perf::{CpuSource, PhaseMeter};

type Hash = [u8; 32];

/// Функция образа: отпечатки, размер, имя (экспорт или PDB), если есть.
struct Func {
    shallow: Hash,
    deep: Hash,
    bytes: u32,
    insns: u32,
    scc: u32,
    name: Option<String>,
}

/// Образ набора: функции с инструкциями и цена замера.
struct Run {
    label: String,
    fns: Vec<Func>,
    empty: usize,
    size: u64,
    open: Duration,
    discovery: Duration,
    cfg: Duration,
    fingerprint: Duration,
    peak_mib: Option<u64>,
}

struct Report {
    text: String,
    images: String,
}

impl Report {
    fn line(&mut self, s: impl AsRef<str>) {
        eprintln!("{}", s.as_ref());
        self.text.push_str(s.as_ref());
        self.text.push('\n');
    }
}

fn env_num(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

/// [`measure_image`]; паника на одном образе — строка отчёта, не конец замера.
fn measure(path: &Path, label: String, pdb: Option<&Path>, report: &mut Report) -> Option<Run> {
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        measure_image(path, label.clone(), pdb, report)
    }));
    run.unwrap_or_else(|_| {
        report.line(format!("  {label}: PANICKED"));
        None
    })
}

fn measure_image(
    path: &Path,
    label: String,
    pdb: Option<&Path>,
    report: &mut Report,
) -> Option<Run> {
    let meter = PhaseMeter::start(CpuSource::Thread);
    let t = Instant::now();
    let file = std::fs::read(path).ok()?;
    let pdb = pdb.and_then(|p| std::fs::read(p).ok());
    let (db, img) = match vect_db::open_with_pdb(&file, pdb.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            report.line(format!("  {label}: not opened: {e}"));
            return None;
        }
    };
    let open = t.elapsed();
    let t = Instant::now();
    let (entries, _) = functions_measured(&db, img);
    let entries = entries.clone();
    let discovery = t.elapsed();
    let t = Instant::now();
    for &e in &entries {
        let _ = cfg(&db, img, Function::new(&db, e));
    }
    let cfg_time = t.elapsed();
    let t = Instant::now();
    let fps = fingerprints(&db, img);
    let fingerprint = t.elapsed();
    let peak_mib = meter.finish().peak_private.map(|b| b >> 20);
    let exports = export_names(&db, img);
    let pdb = pdb_names(&db, img);
    let empty = fps.iter().filter(|f| f.shallow.insns == 0).count();
    let fns = fps
        .into_iter()
        .filter(|f| f.shallow.insns > 0)
        .map(|f| Func {
            shallow: f.shallow.hash,
            deep: f.deep,
            bytes: f.shallow.bytes,
            insns: f.shallow.insns,
            scc: f.scc,
            name: exports.get(&f.entry).or_else(|| pdb.get(&f.entry)).cloned(),
        })
        .collect::<Vec<_>>();
    let run = Run {
        label,
        size: file.len() as u64,
        empty,
        fns,
        open,
        discovery,
        cfg: cfg_time,
        fingerprint,
        peak_mib,
    };
    let _ = writeln!(
        report.images,
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        run.label,
        run.size,
        run.fns.len(),
        run.fns.iter().map(|f| u64::from(f.insns)).sum::<u64>(),
        run.open.as_millis(),
        run.discovery.as_millis(),
        run.cfg.as_millis(),
        run.fingerprint.as_millis(),
        run.peak_mib.map_or("-".into(), |m| m.to_string()),
    );
    Some(run)
}

fn pct(part: u64, whole: u64) -> String {
    if whole == 0 { "-".into() } else { format!("{:.1}%", 100.0 * part as f64 / whole as f64) }
}

/// Доля по числу, байтам и инструкциям — одной строкой.
#[derive(Default, Clone, Copy)]
struct Tally {
    n: u64,
    bytes: u64,
    insns: u64,
}

impl Tally {
    fn add(&mut self, f: &Func) {
        self.n += 1;
        self.bytes += u64::from(f.bytes);
        self.insns += u64::from(f.insns);
    }
    fn of(&self, all: &Tally) -> String {
        format!(
            "{:>7} {:>7} {:>7}",
            pct(self.n, all.n),
            pct(self.bytes, all.bytes),
            pct(self.insns, all.insns)
        )
    }
}

/// Ключ отпечатка: мелкий или глубокий.
fn key(f: &Func, deep: bool) -> Hash {
    if deep { f.deep } else { f.shallow }
}

fn hex(h: &Hash) -> String {
    h[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Дублирование внутри набора (п. 1, 2, 4 FID-1).
fn dataset(tag: &str, runs: &[Run], report: &mut Report) {
    let mut all = Tally::default();
    for f in runs.iter().flat_map(|r| &r.fns) {
        all.add(f);
    }
    report.line(format!(
        "\n== {tag}: {} images, {} functions ({} without instructions skipped), {} bytes, {} insns",
        runs.len(),
        all.n,
        runs.iter().map(|r| r.empty).sum::<usize>(),
        all.bytes,
        all.insns
    ));
    report.line("                                         count   bytes   insns");
    for deep in [false, true] {
        let what = if deep { "deep   " } else { "shallow" };
        // Хеш → образы, где он есть.
        let mut images: ImageHashMap<Hash, FxHashSet<usize>> = ImageHashMap::default();
        for (i, r) in runs.iter().enumerate() {
            for f in &r.fns {
                images.entry(key(f, deep)).or_default().insert(i);
            }
        }
        let (mut multi, mut hit, mut within) =
            (Tally::default(), Tally::default(), Tally::default());
        let mut seen: ImageHashSet<Hash> = ImageHashSet::default();
        for r in runs {
            let mut here: ImageHashSet<Hash> = ImageHashSet::default();
            for f in &r.fns {
                let k = key(f, deep);
                if images[&k].len() >= 2 {
                    multi.add(f);
                }
                if !here.insert(k) {
                    within.add(f);
                }
                if !seen.insert(k) {
                    hit.add(f);
                }
            }
        }
        report.line(format!("  {what} unique fingerprints            {:>7}", images.len()));
        report.line(format!("  {what} in >=2 images                  {}", multi.of(&all)));
        report.line(format!("  {what} cache hits (seen before)       {}", hit.of(&all)));
        report.line(format!("  {what} of them: repeat in same image  {}", within.of(&all)));
    }

    // Мелкий повтор, у которого глубокий другой: тело то же, вызываемые — нет.
    let mut by_shallow: ImageHashMap<Hash, ImageHashSet<Hash>> = ImageHashMap::default();
    for f in runs.iter().flat_map(|r| &r.fns) {
        by_shallow.entry(f.shallow).or_default().insert(f.deep);
    }
    let (mut repeated, mut split) = (Tally::default(), Tally::default());
    let mut count: ImageHashMap<Hash, u32> = ImageHashMap::default();
    for f in runs.iter().flat_map(|r| &r.fns) {
        *count.entry(f.shallow).or_default() += 1;
    }
    for f in runs.iter().flat_map(|r| &r.fns) {
        if count[&f.shallow] >= 2 {
            repeated.add(f);
            if by_shallow[&f.shallow].len() >= 2 {
                split.add(f);
            }
        }
    }
    report.line(format!(
        "  body repeated (shallow count>=2)         {}   of them deep differs: {} (count/bytes/insns of repeated)",
        repeated.of(&all),
        split.of(&repeated)
    ));
    let in_scc = runs.iter().flat_map(|r| &r.fns).filter(|f| f.scc > 1).count() as u64;
    report.line(format!("  in a recursive SCC (size>1)              {}", pct(in_scc, all.n)));

    // Размер разделяемых (мелкий, >=2 образа): маленькие заглушки или тела.
    let mut images: ImageHashMap<Hash, FxHashSet<usize>> = ImageHashMap::default();
    for (i, r) in runs.iter().enumerate() {
        for f in &r.fns {
            images.entry(f.shallow).or_default().insert(i);
        }
    }
    let buckets: [(u32, u32, &str); 5] = [
        (1, 4, "1-4"),
        (5, 16, "5-16"),
        (17, 64, "17-64"),
        (65, 256, "65-256"),
        (257, u32::MAX, ">256"),
    ];
    report.line("  shared (shallow, >=2 images) by size in insns: bucket  functions  share-of-shared-insns  share-of-bucket-shared");
    let shared_insns: u64 = runs
        .iter()
        .flat_map(|r| &r.fns)
        .filter(|f| images[&f.shallow].len() >= 2)
        .map(|f| u64::from(f.insns))
        .sum();
    for (lo, hi, name) in buckets {
        let in_bucket: Vec<&Func> =
            runs.iter().flat_map(|r| &r.fns).filter(|f| (lo..=hi).contains(&f.insns)).collect();
        let shared: Vec<&&Func> =
            in_bucket.iter().filter(|f| images[&f.shallow].len() >= 2).collect();
        report.line(format!(
            "    {name:>7} {:>9} {:>9} {:>9} of {:>7} functions in bucket shared",
            shared.len(),
            pct(shared.iter().map(|f| u64::from(f.insns)).sum(), shared_insns),
            pct(shared.len() as u64, in_bucket.len() as u64),
            in_bucket.len()
        ));
    }

    // Топ-20 по числу образов.
    struct Top {
        images: usize,
        count: u32,
        bytes: u32,
        insns: u32,
        name: Option<String>,
    }
    let mut top: ImageHashMap<Hash, Top> = ImageHashMap::default();
    for f in runs.iter().flat_map(|r| &r.fns) {
        let t = top.entry(f.shallow).or_insert(Top {
            images: images[&f.shallow].len(),
            count: 0,
            bytes: f.bytes,
            insns: f.insns,
            name: None,
        });
        t.count += 1;
        if t.name.is_none() {
            t.name.clone_from(&f.name);
        }
    }
    let mut top: Vec<(Hash, Top)> = top.into_iter().collect();
    top.sort_by_key(|t| std::cmp::Reverse((t.1.images, t.1.insns, t.0)));
    report.line("  top-20 shared shallow fingerprints: images  count  bytes  insns  hash  name");
    for (h, t) in top.iter().take(20) {
        report.line(format!(
            "    {:>5} {:>6} {:>6} {:>5}  {}  {}",
            t.images,
            t.count,
            t.bytes,
            t.insns,
            hex(h),
            t.name.as_deref().unwrap_or("-")
        ));
    }
    // Те же, но только тела от 32 инструкций — что разделяется из настоящего кода.
    report.line("  top-10 shared with >=32 insns:");
    for (h, t) in top.iter().filter(|t| t.1.insns >= 32).take(10) {
        report.line(format!(
            "    {:>5} {:>6} {:>6} {:>5}  {}  {}",
            t.images,
            t.count,
            t.bytes,
            t.insns,
            hex(h),
            t.name.as_deref().unwrap_or("-")
        ));
    }

    // Столкновения: один отпечаток — разные длины или числа инструкций.
    let mut shape: ImageHashMap<Hash, BTreeSet<(u32, u32)>> = ImageHashMap::default();
    let mut deep_shallow: ImageHashMap<Hash, ImageHashSet<Hash>> = ImageHashMap::default();
    for f in runs.iter().flat_map(|r| &r.fns) {
        shape.entry(f.shallow).or_default().insert((f.bytes, f.insns));
        deep_shallow.entry(f.deep).or_default().insert(f.shallow);
    }
    let bad = shape.values().filter(|s| s.len() > 1).count();
    let bad_deep = deep_shallow.values().filter(|s| s.len() > 1).count();
    report.line(format!(
        "  collisions: shallow with different (bytes, insns): {bad}; deep with different shallow: {bad_deep}"
    ));
    assert_eq!((bad, bad_deep), (0, 0), "{tag}: a fingerprint names two different bodies");
}

/// Доля функций новой версии с тем же отпечатком в старой (п. 3).
/// Возвращает доли инструкций новой с тем же мелким и глубоким в старой.
fn pair(
    tag: &str,
    old: &Run,
    new: &Run,
    total: &mut [Tally; 3],
    report: &mut Report,
) -> (f64, f64) {
    let olds: ImageHashSet<Hash> = old.fns.iter().map(|f| f.shallow).collect();
    let olds_deep: ImageHashSet<Hash> = old.fns.iter().map(|f| f.deep).collect();
    let (mut all, mut same, mut same_deep) = (Tally::default(), Tally::default(), Tally::default());
    for f in &new.fns {
        all.add(f);
        if olds.contains(&f.shallow) {
            same.add(f);
        }
        if olds_deep.contains(&f.deep) {
            same_deep.add(f);
        }
    }
    report.line(format!(
        "  {tag:<60} {:>6} -> {:>6}  shallow {}  deep {}",
        old.fns.len(),
        new.fns.len(),
        same.of(&all),
        same_deep.of(&all)
    ));
    for (t, x) in total.iter_mut().zip([all, same, same_deep]) {
        t.n += x.n;
        t.bytes += x.bytes;
        t.insns += x.insns;
    }
    let share = |t: &Tally| t.insns as f64 / all.insns.max(1) as f64;
    (share(&same), share(&same_deep))
}

/// Первые байты PE: 64-битный и без заголовка CLR (не .NET).
fn native_x64(path: &Path) -> bool {
    use std::io::Read as _;
    let mut head = vec![0u8; 4096];
    let Ok(n) = std::fs::File::open(path).and_then(|mut f| f.read(&mut head)) else {
        return false;
    };
    head.truncate(n);
    let u16_at = |at: usize| head.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at =
        |at: usize| head.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let Some(pe) = u32_at(0x3C).map(|v| v as usize) else { return false };
    if head.get(pe..pe + 4) != Some(b"PE\0\0") || u16_at(pe + 24) != Some(0x20B) {
        return false;
    }
    // Директория 14 (COM descriptor) у PE32+ — со смещения 0x70 + 14*8.
    u32_at(pe + 24 + 0x70 + 14 * 8) == Some(0)
}

/// Компонент WinSxS: имя, ключ издателя, культура.
type Component = (String, String, String);
/// Версия компонента: числа, текст, каталог.
type Version = (Vec<u32>, String, PathBuf);
/// Пара версий: DLL, старая и новая версия, их пути.
type VersionPair = (String, String, String, PathBuf, PathBuf);

/// Пары версий из WinSxS: `(dll, старая версия, новая версия, путь старой, путь новой)`.
fn winsxs_pairs(want: usize) -> (usize, Vec<VersionPair>) {
    let root = Path::new(r"C:\Windows\WinSxS");
    let Ok(dir) = std::fs::read_dir(root) else { return (0, Vec::new()) };
    // amd64_<имя>_<ключ>_<версия>_<культура>_<хеш>: справа налево.
    let mut groups: BTreeMap<Component, Vec<Version>> = BTreeMap::new();
    for e in dir.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("amd64_") else { continue };
        let parts: Vec<&str> = rest.rsplitn(5, '_').collect();
        let [_hash, culture, version, token, component] = parts[..] else { continue };
        let Ok(ver) = version.split('.').map(str::parse).collect::<Result<Vec<u32>, _>>() else {
            continue;
        };
        if component.contains("resources") {
            continue;
        }
        groups
            .entry((component.to_owned(), token.to_owned(), culture.to_owned()))
            .or_default()
            .push((ver, version.to_owned(), e.path()));
    }
    let mut found: BTreeMap<String, (String, String, PathBuf, PathBuf)> = BTreeMap::new();
    for (_, mut versions) in groups {
        if versions.len() < 2 {
            continue;
        }
        versions.sort();
        let (old, new) = (&versions[0], &versions[versions.len() - 1]);
        let Ok(files) = std::fs::read_dir(&new.2) else { continue };
        for f in files.flatten() {
            let dll = f.file_name().to_string_lossy().to_ascii_lowercase();
            if !dll.ends_with(".dll") || dll.ends_with(".ni.dll") || found.contains_key(&dll) {
                continue;
            }
            let (p_new, p_old) = (f.path(), old.2.join(f.file_name()));
            let (Ok(m_new), Ok(m_old)) = (std::fs::metadata(&p_new), std::fs::metadata(&p_old))
            else {
                continue;
            };
            let sizes = (64 << 10)..=(32 << 20);
            if m_new.len() == m_old.len()
                || !sizes.contains(&m_new.len())
                || !sizes.contains(&m_old.len())
            {
                continue;
            }
            if native_x64(&p_new) && native_x64(&p_old) {
                found.insert(dll, (old.1.clone(), new.1.clone(), p_old, p_new));
            }
        }
    }
    let all: Vec<_> = found.into_iter().collect();
    let step = (all.len() / want.max(1)).max(1);
    let candidates = all.len();
    let picked = all
        .into_iter()
        .step_by(step)
        .take(want)
        .map(|(dll, (vo, vn, po, pn))| (dll, vo, vn, po, pn))
        .collect();
    (candidates, picked)
}

fn cost(tag: &str, runs: &[Run], report: &mut Report) {
    if runs.is_empty() {
        return;
    }
    let sum = |f: fn(&Run) -> Duration| runs.iter().map(f).sum::<Duration>();
    let insns: u64 = runs.iter().flat_map(|r| &r.fns).map(|f| u64::from(f.insns)).sum();
    let fp = sum(|r| r.fingerprint);
    report.line(format!(
        "  {tag}: open {:.1} s, discovery {:.1} s, cfg {:.1} s, fingerprint {:.2} s ({:.0} ns/insn, {} of discovery+cfg); peak private max {} MiB",
        sum(|r| r.open).as_secs_f64(),
        sum(|r| r.discovery).as_secs_f64(),
        sum(|r| r.cfg).as_secs_f64(),
        fp.as_secs_f64(),
        fp.as_nanos() as f64 / insns.max(1) as f64,
        pct(fp.as_micros() as u64, (sum(|r| r.discovery) + sum(|r| r.cfg)).as_micros() as u64),
        runs.iter().filter_map(|r| r.peak_mib).max().unwrap_or(0)
    ));
    let mut by_fp: Vec<&Run> = runs.iter().collect();
    by_fp.sort_by_key(|r| std::cmp::Reverse(r.fingerprint));
    for r in by_fp.iter().take(3) {
        report.line(format!(
            "    slowest fingerprint: {} — {} functions, fingerprint {} ms, discovery {} ms, cfg {} ms, peak {} MiB",
            r.label,
            r.fns.len(),
            r.fingerprint.as_millis(),
            r.discovery.as_millis(),
            r.cfg.as_millis(),
            r.peak_mib.map_or("-".into(), |m| m.to_string())
        ));
    }
}

#[test]
#[ignore = "замер FID-1: тождество функций по отпечатку в корпусе, System32 и версиях WinSxS"]
fn function_identity_is_journaled() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(inner)
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn inner() {
    let started = Instant::now();
    let mut report = Report {
        text: String::new(),
        images: "image\tfile_bytes\tfunctions\tinsns\topen_ms\tdiscovery_ms\tcfg_ms\tfingerprint_ms\tpeak_private_mib\n"
            .into(),
    };

    // corpus
    let mut corpus = Vec::new();
    for (exe, pdb) in common::corpus::corpus_pairs() {
        let label = exe.file_name().unwrap().to_string_lossy().into_owned();
        corpus.extend(measure(&exe, label, Some(&pdb), &mut report));
    }
    dataset("corpus (all corpus/build/*.exe)", &corpus, &mut report);

    // system32
    let step = env_num("VECTRE_FID_STEP", 1) as usize;
    let max_mb = env_num("VECTRE_FID_MAX_MB", 32);
    let mut dlls: Vec<PathBuf> = std::fs::read_dir(r"C:\Windows\System32")
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")))
                .collect()
        })
        .unwrap_or_default();
    dlls.sort_by_key(|p| p.file_name().map(|n| n.to_ascii_lowercase()));
    let listed = dlls.len();
    let picked: Vec<PathBuf> = dlls
        .into_iter()
        .step_by(step.max(1))
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() <= max_mb << 20))
        .filter(|p| native_x64(p))
        .collect();
    report.line(format!(
        "\nsystem32: {listed} DLLs, every {step}th by name, <= {max_mb} MiB, native x64: {} picked",
        picked.len()
    ));
    let mut system32 = Vec::new();
    for p in &picked {
        let label = p.file_name().unwrap().to_string_lossy().into_owned();
        system32.extend(measure(p, label, None, &mut report));
    }
    dataset("system32 sample", &system32, &mut report);

    // версии
    let want = env_num("VECTRE_FID_PAIRS", 300) as usize;
    let (candidates, pairs) = winsxs_pairs(want);
    report.line(format!(
        "\n== version pairs: WinSxS amd64, oldest vs newest version of one component's DLL ({} of {candidates} candidate pairs, evenly by name); new functions with an identical fingerprint in the old: count / bytes / insns",
        pairs.len()
    ));
    let mut total = [Tally::default(); 3];
    let mut pair_runs = Vec::new();
    let mut shares: Vec<(f64, f64)> = Vec::new();
    for (dll, vo, vn, po, pn) in &pairs {
        let (Some(old), Some(new)) = (
            measure(po, format!("{dll} {vo}"), None, &mut report),
            measure(pn, format!("{dll} {vn}"), None, &mut report),
        ) else {
            continue;
        };
        shares.push(pair(&format!("{dll} {vo} -> {vn}"), &old, &new, &mut total, &mut report));
        pair_runs.push(old);
        pair_runs.push(new);
    }
    report.line(format!(
        "  {:<60} {:>16}  shallow {}  deep {}",
        "ALL PAIRS",
        total[0].n,
        total[1].of(&total[0]),
        total[2].of(&total[0])
    ));
    // По парам, а не по сумме: крупные DLL не заслоняют мелкие.
    for (name, pick) in [("shallow", 0), ("deep", 1)] {
        let mut v: Vec<f64> = shares.iter().map(|s| if pick == 0 { s.0 } else { s.1 }).collect();
        v.sort_by(f64::total_cmp);
        let band = |lo: f64, hi: f64| v.iter().filter(|&&x| x >= lo && x < hi).count();
        report.line(format!(
            "  per pair, {name} (insns): median {:.1}%, >=90%: {}, 50-90%: {}, <50%: {} of {}",
            v.get(v.len() / 2).map_or(0.0, |x| x * 100.0),
            band(0.9, 2.0),
            band(0.5, 0.9),
            band(0.0, 0.5),
            v.len()
        ));
    }
    report.line("\n== opt-level pairs (same source, other /O — NOT a version pair):");
    let mut opt_total = [Tally::default(); 3];
    let lua = |n: &str| corpus.iter().find(|r| r.label == n);
    for arch in ["x64", "x86"] {
        if let (Some(od), Some(o2)) =
            (lua(&format!("lua-{arch}-Od.exe")), lua(&format!("lua-{arch}-O2.exe")))
        {
            let _ = pair(&format!("lua-{arch} Od -> O2"), od, o2, &mut opt_total, &mut report);
        }
    }

    report.line("\n== cost of the measurement (sequential, release, one thread):");
    cost("corpus", &corpus, &mut report);
    cost("system32", &system32, &mut report);
    cost("version pairs", &pair_runs, &mut report);
    report.line(format!("  total wall {:.1} min", started.elapsed().as_secs_f64() / 60.0));

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/function_identity");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("report.txt"), &report.text);
    let _ = std::fs::write(dir.join("images.tsv"), &report.images);
}
