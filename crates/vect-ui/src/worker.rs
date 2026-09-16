//! Рабочий поток: salsa-запросы `functions` / listing / decompile.
//!
//! UI-поток этот модуль не зовёт синхронно — только шлёт `Job` и забирает
//! `Msg`. Overlay в salsa не пишется: карта имён — аргумент свёртки, ключ
//! overlay — RVA (`addr - image_base`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use vect_db::queries::{Function, functions as functions_of};
use vect_db::{Database, ImageInput, Listing, decompile_with_names, listing, open_with_pdb};
use vect_print::decompile_text;

use crate::view::{FunctionRow, FunctionSnapshot};

pub struct Worker {
    jobs: Sender<Job>,
    msgs: Receiver<Msg>,
}

pub enum Job {
    LoadFunctions {
        image_id: u64,
        path: PathBuf,
        pdb: Option<PathBuf>,
        overlay: BTreeMap<u64, String>,
    },
    Snapshot {
        image_id: u64,
        addr: u64,
        rva: u64,
        names: BTreeMap<u64, String>,
    },
}

pub enum Msg {
    Functions { image_id: u64, bits: u32, base: u64, rows: Vec<FunctionRow> },
    Snapshot { image_id: u64, rva: u64, snap: FunctionSnapshot },
    Failed { image_id: u64, rva: Option<u64>, err: String },
}

struct Opened {
    db: Database,
    img: ImageInput,
    path: String,
    bits: u32,
}

impl Worker {
    pub fn spawn() -> Self {
        let (job_tx, job_rx) = mpsc::channel();
        let (msg_tx, msg_rx) = mpsc::channel();
        thread::Builder::new()
            .name("vect-ui-worker".into())
            .spawn(move || run(job_rx, msg_tx))
            .expect("vect-ui worker thread");
        Self { jobs: job_tx, msgs: msg_rx }
    }

    pub fn send(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    pub fn try_recv(&self) -> Option<Msg> {
        self.msgs.try_recv().ok()
    }
}

fn run(jobs: Receiver<Job>, msgs: Sender<Msg>) {
    let mut opened: BTreeMap<u64, Opened> = BTreeMap::new();
    while let Ok(job) = jobs.recv() {
        match job {
            Job::LoadFunctions { image_id, path, pdb, overlay } => {
                match load_functions(&path, pdb.as_deref(), &overlay) {
                    Ok(loaded) => {
                        let msg = Msg::Functions {
                            image_id,
                            bits: loaded.bits,
                            base: loaded.base,
                            rows: loaded.rows,
                        };
                        opened.insert(image_id, loaded.opened);
                        if msgs.send(msg).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        if msgs.send(Msg::Failed { image_id, rva: None, err }).is_err() {
                            break;
                        }
                    }
                }
            }
            Job::Snapshot { image_id, addr, rva, names } => {
                let out = match opened.get(&image_id) {
                    Some(slot) => snapshot_of(slot, addr, &names),
                    None => Err("image is not loaded".into()),
                };
                let msg = match out {
                    Ok(snap) => Msg::Snapshot { image_id, rva, snap },
                    Err(err) => Msg::Failed { image_id, rva: Some(rva), err },
                };
                if msgs.send(msg).is_err() {
                    break;
                }
            }
        }
    }
}

struct Loaded {
    opened: Opened,
    rows: Vec<FunctionRow>,
    bits: u32,
    base: u64,
}

fn load_functions(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    overlay: &BTreeMap<u64, String>,
) -> Result<Loaded, String> {
    let shown = path.display().to_string();
    let file = std::fs::read(path).map_err(|e| format!("reading {shown}: {e}"))?;
    let pdb_bytes = match pdb {
        Some(p) => std::fs::read(p).ok(),
        None => vect_db::sidecar_pdb(path),
    };
    let (db, img) =
        open_with_pdb(&file, pdb_bytes.as_deref()).map_err(|e| format!("parsing {shown}: {e}"))?;
    let parsed = img.parsed(&db);
    let bits = parsed.bits();
    let base = parsed.base();
    let found = functions_of(&db, img);
    let exports: BTreeMap<u64, String> =
        parsed.exports().into_iter().map(|e| (e.addr, e.name)).collect();
    let pdb_names = pdb_names(&db, img);
    let rows: Vec<FunctionRow> = found
        .iter()
        .map(|&addr| {
            let rva = crate::view::rva_of(addr, base);
            FunctionRow::folded(
                addr,
                base,
                overlay.get(&rva).map(String::as_str),
                exports.get(&addr).map(String::as_str),
                pdb_names.get(&addr).map(String::as_str),
            )
        })
        .collect();
    Ok(Loaded { opened: Opened { db, img, path: shown, bits }, rows, bits, base })
}

fn pdb_names(db: &Database, img: ImageInput) -> BTreeMap<u64, String> {
    let Some(bytes) = img.pdb(db) else {
        return BTreeMap::new();
    };
    match vect_symbols::pdb_functions(bytes, img.parsed(db).base()) {
        Ok(fns) => fns.into_iter().map(|f| (f.addr, f.name)).collect(),
        Err(_) => BTreeMap::new(),
    }
}

fn snapshot_of(
    slot: &Opened,
    addr: u64,
    names: &BTreeMap<u64, String>,
) -> Result<FunctionSnapshot, String> {
    let f = Function::new(&slot.db, addr);
    let listing = listing(&slot.db, slot.img, f);
    let listing_text = listing_text(addr, listing);
    let hex = hex_text(listing);
    let printed = decompile_with_names(&slot.db, slot.img, f, Some(names));
    let c = decompile_text(&slot.path, slot.bits, addr, &printed);
    Ok(FunctionSnapshot { listing: listing_text, c, hex })
}

fn listing_text(addr: u64, listing: &Listing) -> String {
    if listing.blocks.is_empty() {
        return format!("{addr:#x}: не код\n");
    }
    let mut text = format!("{addr:#x}: {} blocks\n", listing.blocks.len());
    for b in &listing.blocks {
        let marker = if b.start == addr { "*" } else { " " };
        let succs: Vec<String> = b.succs.iter().map(|s| format!("{s:#x}")).collect();
        let _ = writeln!(text, "{marker} {:#x}..{:#x} -> [{}]", b.start, b.end, succs.join(", "));
        for i in &b.insns {
            let bytes = hex_bytes(&i.bytes);
            let _ = writeln!(text, "{:#018x}  {bytes:<30}  {}", i.addr, i.text);
        }
    }
    text
}

fn hex_text(listing: &Listing) -> String {
    let mut out = String::new();
    for b in &listing.blocks {
        for i in &b.insns {
            let _ = writeln!(out, "{:#018x}  {}", i.addr, hex_bytes(&i.bytes));
        }
    }
    out
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i != 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}
