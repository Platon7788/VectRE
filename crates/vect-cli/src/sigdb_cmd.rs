//! `vectre sigdb …` — база сигнатур функций (SIG-0): импорт корпуса
//! `vectre-sigpack/2`, сводка, поиск по имени и хэшам FID, проверка,
//! уплотнение. Сопоставление с функциями образа — SIG-1 (после rdex K7).

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use vect_sig::{Body, Family, ImportOptions, Query, SigDb};

#[derive(Subcommand)]
pub(crate) enum SigdbCommand {
    /// Импортировать пакеты корпуса (`<корпус>`, его `packs/` или один
    /// пакет). Без флагов — только PE x86/x64; пакет, уже импортированный с
    /// тем же sha256, пропускается.
    Import {
        /// Каталог корпуса `vectre-sigpack/2` (пакеты с `manifest.json`).
        corpus: PathBuf,
        /// Каталог базы; без флага — `<каталог артефактов>\sigdb`.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Все цели (ELF, Mach-O, другие архитектуры).
        #[arg(long)]
        all_targets: bool,
        /// Только семейства: `raw`, `ghidra-fid`, `flirt`, `bnsig` (через запятую).
        #[arg(long, value_delimiter = ',')]
        family: Vec<String>,
        /// Собрать базу заново (прежние сегменты уходят).
        #[arg(long)]
        rebuild: bool,
        /// Пакетов, читаемых параллельно.
        #[arg(long, default_value_t = 4)]
        threads: usize,
    },
    /// Сводка: поколение, сегменты, записи, предупреждения.
    Stats {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Найти записи по mangled имени или хэшу Ghidra FID.
    Lookup {
        #[arg(long)]
        db: Option<PathBuf>,
        /// Только сегменты архитектуры (`x86`, `x64`, …).
        #[arg(long)]
        arch: Option<String>,
        /// Mangled имя (или алиас) ровно.
        #[arg(long, conflicts_with_all = ["fid_full", "fid_specific"])]
        name: Option<String>,
        /// Ghidra FID full hash, `0x…`.
        #[arg(long, value_parser = parse_hash, conflicts_with = "fid_specific")]
        fid_full: Option<u64>,
        /// Ghidra FID specific hash, `0x…`.
        #[arg(long, value_parser = parse_hash)]
        fid_specific: Option<u64>,
        /// Не больше строк.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Прочитать каждую запись и сверить индексы с записями.
    Verify {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Слить сегменты одной цели и семейства.
    Compact {
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

fn parse_hash(s: &str) -> Result<u64, String> {
    let d = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(d, 16).map_err(|e| format!("{s}: {e}"))
}

fn db_dir(db: Option<PathBuf>) -> Result<PathBuf> {
    match db {
        Some(d) => Ok(d),
        None => vect_perf::locations::sigdb_dir()
            .map(|l| l.path)
            .context("no artifacts dir (VECTRE_APP_DIR, LOCALAPPDATA); pass --db"),
    }
}

pub(crate) fn run(command: SigdbCommand) -> Result<()> {
    match command {
        SigdbCommand::Import { corpus, db, all_targets, family, rebuild, threads } => {
            let families = family
                .iter()
                .map(|f| Family::parse(f).with_context(|| format!("unknown family {f:?}")))
                .collect::<Result<Vec<_>>>()?;
            let opts = ImportOptions { all_targets, families, rebuild, threads };
            import(&db_dir(db)?, &corpus, &opts)
        }
        SigdbCommand::Stats { db } => stats(&db_dir(db)?),
        SigdbCommand::Lookup { db, arch, name, fid_full, fid_specific, limit } => {
            let q = match (&name, fid_full, fid_specific) {
                (Some(n), _, _) => Query::Name(n),
                (None, Some(h), _) => Query::FidFull(h),
                (None, None, Some(h)) => Query::FidSpecific(h),
                (None, None, None) => bail!("one of --name, --fid-full, --fid-specific"),
            };
            lookup(&db_dir(db)?, arch.as_deref(), q, limit)
        }
        SigdbCommand::Verify { db } => verify(&db_dir(db)?),
        SigdbCommand::Compact { db } => {
            let r = vect_sig::compact(&db_dir(db)?)?;
            println!(
                "compacted {} segments into {}; generation {}",
                r.merged, r.into, r.generation
            );
            Ok(())
        }
    }
}

fn import(db: &Path, corpus: &Path, opts: &ImportOptions) -> Result<()> {
    let r = vect_sig::import(db, corpus, opts)?;
    println!(
        "packs {} seen, {} imported, {} already, {} off target, {} refused; records {}; generation {}; {:.1} s",
        r.seen,
        r.imported,
        r.already,
        r.off_target,
        r.refused.len(),
        r.records,
        r.generation,
        r.elapsed.as_secs_f64()
    );
    for s in &r.segments {
        println!(
            "  + {} — {} records, {} packs, {} bytes",
            s.file,
            s.records,
            s.packs.len(),
            s.bytes
        );
    }
    for (dir, why) in &r.refused {
        println!("  refused {}: {why}", dir.display());
    }
    Ok(())
}

fn stats(db: &Path) -> Result<()> {
    let t = Instant::now();
    let s = SigDb::open(db)?;
    println!(
        "{}: generation {}, {} segments, {} records (opened in {:.1} ms)",
        db.display(),
        s.generation(),
        s.segments().len(),
        s.records(),
        t.elapsed().as_secs_f64() * 1e3
    );
    for seg in s.segments() {
        let e = &seg.entry;
        println!(
            "  {} {}/{} — {} records, {} packs, {} MiB, priority {}, redistributable {}",
            e.file,
            e.arch,
            e.family,
            e.records,
            seg.packs.len(),
            e.bytes >> 20,
            e.priority,
            e.redistributable
        );
    }
    for w in s.warnings() {
        println!("  skipped {}: {}", w.file, w.why);
    }
    Ok(())
}

fn lookup(db: &Path, arch: Option<&str>, q: Query<'_>, limit: usize) -> Result<()> {
    let s = SigDb::open(db)?;
    let t = Instant::now();
    let hits = s.hits(arch, q);
    let us = t.elapsed().as_secs_f64() * 1e6;
    // По имени индекс знает хэш: запись с другим именем (коллизия) — не ответ.
    let found: Vec<_> = s
        .records_at(&hits[..hits.len().min(limit)])
        .into_iter()
        .filter(|f| !matches!(q, Query::Name(n) if !f.record.names().any(|x| x == n)))
        .collect();
    println!("{} records ({us:.0} µs), first {}:", hits.len(), found.len());
    for f in &found {
        let pack = s.pack(f.hit, &f.record).map_or("?", |p| p.id.as_str());
        let what = match &f.record.body {
            Body::Raw { size, .. } => format!("raw {size} bytes"),
            Body::GhidraFid { full_hash, specific_hash, code_unit_size, .. } => {
                format!(
                    "fid full {full_hash:#018x} specific {specific_hash:#018x} units {code_unit_size}"
                )
            }
            Body::Flirt { total_len, .. } => format!("flirt {total_len} bytes"),
            Body::Bnsig { pattern, .. } => format!("bnsig {} bytes", pattern.len()),
        };
        println!("  {}  [{what}]  {pack}", f.record.name);
    }
    for w in s.read_failures() {
        println!("  skipped {}: {}", w.file, w.why);
    }
    Ok(())
}

fn verify(db: &Path) -> Result<()> {
    let r = vect_sig::verify(db)?;
    println!(
        "{} segments, {} records, {} unindexed, {} warnings; {:.1} s",
        r.segments,
        r.records,
        r.unindexed,
        r.warnings.len(),
        r.elapsed.as_secs_f64()
    );
    for w in &r.warnings {
        println!("  {w}");
    }
    if r.unindexed > 0 || !r.warnings.is_empty() {
        bail!("sigdb {} does not verify", db.display());
    }
    Ok(())
}
