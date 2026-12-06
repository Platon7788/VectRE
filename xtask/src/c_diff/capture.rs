//! Execute two independent corpus generation runs and bind their inputs.
use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, ensure};

use super::{checkout, command, fs_guard, inventory, provenance, render::ImageDump};

const SIBLINGS: [&str; 4] = ["remu64", "egui-custom-mods", "useful-lib", "xshm"];
const MIN_FREE: u64 = 20 * (1 << 30);

pub(super) struct Comparison {
    pub(super) before: BTreeMap<String, ImageDump>,
    pub(super) after: BTreeMap<String, ImageDump>,
    pub(super) evidence: PathBuf,
}

struct Workspace {
    source: PathBuf,
    owner: PathBuf,
    siblings: PathBuf,
    xhook: PathBuf,
    cargo_home: PathBuf,
    cargo: OsString,
}

impl Workspace {
    fn open(source: &Path) -> Result<Self> {
        let owner = checkout::owner(source)?;
        let siblings = owner
            .parent()
            .ok_or_else(|| anyhow!("workspace has no sibling directory"))?
            .to_path_buf();
        let xhook = siblings
            .parent()
            .ok_or_else(|| anyhow!("sibling root has no parent"))?
            .join("VsProjects")
            .join("xhook");
        for name in SIBLINGS {
            fs_guard::plain(&siblings.join(name), true)?;
        }
        let xipc = xhook.join("ipc");
        fs_guard::plain(&xipc, true)?;
        if let Some(chosen) = env::var_os("XIPC_SOURCE_DIR") {
            fs_guard::require_same_path(Path::new(&chosen), &xipc)
                .context("compare against the same live XIPC source")?;
        }
        let cargo_home = env::var_os("CARGO_HOME").map(PathBuf::from).ok_or_else(|| {
            anyhow!(
                "c-diff needs CARGO_HOME pointing to a populated local offline cache on D: or E:"
            )
        })?;
        fs_guard::plain(&cargo_home, true).context("offline Cargo home on D: or E:")?;
        // Cargo supplies this variable to xtask. The caller selected the same
        // trusted toolchain for both subprocesses.
        let cargo = env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
        fs_guard::plain(source, true)?;
        Ok(Self { source: source.to_path_buf(), owner, siblings, xhook, cargo_home, cargo })
    }

    fn session(&self) -> Result<PathBuf> {
        let root = self.owner.join("target");
        ensure_dir(&self.owner, "target")?;
        let pool = ensure_dir(&root, "d")?;
        let avail = crate::disk::free_space(&pool)
            .ok_or_else(|| anyhow!("could not measure c-diff target disk"))?;
        ensure!(avail >= MIN_FREE, "insufficient space for two independent release builds");
        let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        fs_guard::create_dir(&pool, &format!("{seq:x}-{:x}", std::process::id()))
    }

    fn dependencies(&self) -> Result<BTreeMap<&'static str, [u8; 32]>> {
        let mut result = BTreeMap::new();
        for name in SIBLINGS {
            let path = self.siblings.join(name);
            let hash = provenance::fingerprint(&path)
                .map_err(|e| anyhow!(e))
                .with_context(|| format!("fingerprint live {name}"))?;
            result.insert(name, hash);
        }
        let hash = provenance::fingerprint_subtree(&self.xhook, Path::new("ipc"))
            .map_err(|e| anyhow!(e))
            .context("fingerprint live xhook IPC")?;
        result.insert("xhook/ipc", hash);
        // xipc's CMake target attaches sources from the sibling syscalls
        // directory; hashing only ipc/ would miss an actual build input.
        let syscalls = provenance::fingerprint_subtree(&self.xhook, Path::new("syscalls"))
            .map_err(|e| anyhow!(e))
            .context("fingerprint live xhook syscalls")?;
        result.insert("xhook/syscalls", syscalls);
        Ok(result)
    }
}

fn ensure_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    fs_guard::plain(parent, true)?;
    let dir = parent.join(name);
    match fs::symlink_metadata(&dir) {
        Ok(_) => fs_guard::plain(&dir, true)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs_guard::create_dir(parent, name)?;
        }
        Err(e) => return Err(e).with_context(|| format!("inspect {}", dir.display())),
    }
    Ok(dir)
}

struct SidePaths {
    work: PathBuf,
    target: PathBuf,
    build: PathBuf,
    tmp: PathBuf,
    app: PathBuf,
    text: PathBuf,
}

impl SidePaths {
    fn new(run: &Path, name: &str) -> Result<Self> {
        let work = fs_guard::create_dir(run, name)?;
        Ok(Self {
            target: fs_guard::create_dir(&work, "t")?,
            build: fs_guard::create_dir(&work, "b")?,
            tmp: fs_guard::create_dir(&work, "tmp")?,
            app: fs_guard::create_dir(&work, "app")?,
            text: fs_guard::create_dir(&work, "c")?,
            work,
        })
    }

    fn command(
        &self,
        source: &Path,
        cargo: &OsStr,
        home: &Path,
        ipc: &Path,
    ) -> std::process::Command {
        command::cargo_child(
            cargo,
            &command::Side {
                source,
                target: &self.target,
                build: &self.build,
                tmp: &self.tmp,
                app: &self.app,
                text: &self.text,
            },
            home,
            ipc,
        )
    }
}

fn new_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("reserve evidence file {}", path.display()))
}

fn report_manifest(
    run: &Path,
    commit: &str,
    before: &BTreeMap<String, ImageDump>,
    after: &BTreeMap<String, ImageDump>,
    deps: &BTreeMap<&str, [u8; 32]>,
    work_digest: [u8; 32],
    manifests: [(&str, checkout::ManifestProof); 2],
) -> Result<()> {
    let path = run.join("proof.txt");
    let mut report = new_file(&path)?;
    writeln!(report, "BASE_REV={commit}")?;
    write!(report, "WORK_RAW_SHA256=")?;
    for byte in work_digest {
        write!(report, "{byte:02x}")?;
    }
    writeln!(report)?;
    for (side, proof) in manifests {
        for (stage, hash) in [("raw", proof.original), ("relocated", proof.relocated)] {
            write!(report, "MANIFEST {side} {stage} ")?;
            for byte in hash {
                write!(report, "{byte:02x}")?;
            }
            writeln!(report)?;
        }
    }
    for (name, value) in deps {
        write!(report, "INPUT {name} ")?;
        for b in value {
            write!(report, "{b:02x}")?;
        }
        writeln!(report)?;
    }
    for (name, images) in [("base", before), ("work", after)] {
        let functions = images.values().map(|x| x.rows.len()).sum::<usize>();
        writeln!(report, "SIDE {name} images={} functions={functions}", images.len())?;
    }
    Ok(())
}

fn capture(ws: &Workspace, paths: &SidePaths, tree: &Path) -> Result<BTreeMap<String, ImageDump>> {
    let fixtures = inventory::fixtures(tree).map_err(|e| anyhow!(e))?;
    let stdout = paths.work.join("cargo.out");
    let stderr = paths.work.join("cargo.err");
    let status = paths
        .command(tree, &ws.cargo, &ws.cargo_home, &ws.xhook.join("ipc"))
        .stdout(Stdio::from(new_file(&stdout)?))
        .stderr(Stdio::from(new_file(&stderr)?))
        .status()
        .with_context(|| format!("run C honesty export at {}", tree.display()))?;
    writeln!(
        new_file(&paths.work.join("cargo.exit"))?,
        "{}",
        status.code().map_or_else(|| status.to_string(), |c| c.to_string())
    )?;
    ensure!(
        status.success(),
        "C honesty export at {} did not finish successfully ({status}); see {} and {}",
        tree.display(),
        stdout.display(),
        stderr.display()
    );
    let report = fs_guard::read_small(&stdout, 16 * 1024 * 1024)?;
    let frozen = inventory::fixtures(tree).map_err(|e| anyhow!(e))?;
    ensure!(frozen == fixtures, "corpus fixture bytes or identity changed during the export");
    inventory::read_capture(&fixtures, &paths.text, &report).map_err(|e| anyhow!(e))
}

pub(super) fn run(source: &Path, rev: &str) -> Result<Comparison> {
    let ws = Workspace::open(source)?;
    let commit = checkout::revision(&ws.source, rev)?;
    let run = ws.session()?;
    eprintln!("c-diff: isolated run {}", run.display());
    let base = fs_guard::create_dir(&run, "s")?;
    let work = fs_guard::create_dir(&run, "v")?;
    let before_paths = SidePaths::new(&run, "a")?;
    let after_paths = SidePaths::new(&run, "w")?;
    let base_manifest = checkout::extract(&ws.source, &commit, &run, &base, &ws.siblings)?;
    let inputs = ws.dependencies()?;
    let working = checkout::freeze(&ws.source, &run.join("work-before.txt"))?;
    let work_manifest =
        working.mirror(&ws.source, &work, &ws.siblings, &run.join("work-mirror.txt"))?;
    eprintln!("c-diff: generate base {commit}");
    let before = capture(&ws, &before_paths, &base)?;
    ensure!(inputs == ws.dependencies()?, "live dependency inputs changed during base export");
    eprintln!("c-diff: generate working checkout");
    let after = capture(&ws, &after_paths, &work)?;
    ensure!(inputs == ws.dependencies()?, "live dependency inputs changed during work export");
    ensure!(
        working.digest == checkout::freeze(&ws.source, &run.join("work-after.txt"))?.digest,
        "working source changed during comparison"
    );
    report_manifest(
        &run,
        &commit,
        &before,
        &after,
        &inputs,
        working.digest,
        [("base", base_manifest), ("work", work_manifest)],
    )?;
    Ok(Comparison { before, after, evidence: run })
}
