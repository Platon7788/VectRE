//! Помощники ворот корпуса, общие для `corpus_gate.rs` и `frame_gate.rs`:
//! какие бинари/`.pdb` есть, какие `.obj` считаются корпусом (не CRT), и
//! харнесс ловушек (`traps-*`) — открыть образ, найти функцию по имени PDB.
//! Перенесены из `corpus_gate.rs` без изменений в поведении (B1, задача 3).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vect_db::queries::{Function, cfg, functions, vir_low, vir_ssa};
use vect_db::{Database, ImageInput};
use vect_disasm::Decoded;
use vect_image::Image;
use vect_ir::OpCode;
use vect_symbols::pdb_functions;

pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("corpus")
}

/// Все `corpus/build/*.exe` с соседним `.pdb`, по имени.
pub fn corpus_pairs() -> Vec<(PathBuf, PathBuf)> {
    let build = corpus_dir().join("build");
    let entries: Vec<std::fs::DirEntry> =
        std::fs::read_dir(&build).map(|d| d.flatten().collect()).unwrap_or_default();
    let mut out: Vec<(PathBuf, PathBuf)> = entries
        .into_iter()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("exe"))
        .filter_map(|exe| {
            let pdb = exe.with_extension("pdb");
            pdb.is_file().then_some((exe, pdb))
        })
        .collect();
    out.sort();
    if out.is_empty() {
        vect_image::test_input::missing(format_args!(
            "{}: no .exe with its .pdb (`cargo xtask corpus`)",
            build.display()
        ));
    }
    out
}

/// Имена `.obj` корпуса для бинаря `<name>-<arch>-<opt>.exe`: `<name>.obj`,
/// для lua — по одному на каждый `corpus/src/lua-5.4.7/src/*.c`, для
/// ловушек — по одному на каждый `corpus/traps/*.c` (на x64 четыре из них
/// приходят из `.asm`, но объект зовётся так же).
pub fn corpus_objects(exe: &Path) -> BTreeSet<String> {
    let stem = exe.file_stem().unwrap().to_str().unwrap();
    let name = stem.split('-').next().unwrap();
    let objects_of = |dir: PathBuf| -> BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
            .map(|p| format!("{}.obj", p.file_stem().unwrap().to_str().unwrap()).to_lowercase())
            .collect()
    };
    match name {
        "lua" => objects_of(corpus_dir().join("src").join("lua-5.4.7").join("src")),
        "traps" => objects_of(corpus_dir().join("traps")),
        _ => BTreeSet::from([format!("{name}.obj")]),
    }
}

/// Имя файла модуля PDB в нижнем регистре: `D:\…\cond.obj` → `cond.obj`.
pub fn module_file(name: &str) -> String {
    name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase()
}

/// Открытый бинарь ловушек: база, образ и адреса функций по имени PDB.
pub struct Traps {
    pub arch: &'static str,
    pub db: Database,
    pub img: ImageInput,
    by_name: std::collections::BTreeMap<String, u64>,
}

impl Traps {
    pub fn open(arch: &'static str) -> Self {
        let exe = corpus_dir().join("build").join(format!("traps-{arch}-Od.exe"));
        let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
        let (db, img) = vect_db::open(&file).unwrap();
        let base = img.parsed(&db).base();
        let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
        let by_name = pdb_functions(&pdb, base)
            .unwrap()
            .into_iter()
            // x86: `_trap_overlap`, x64: `trap_overlap` — имя без декорации.
            .map(|f| (f.name.trim_start_matches('_').to_string(), f.addr))
            .collect();
        Self { arch, db, img, by_name }
    }

    /// Обе архитектуры, по очереди.
    pub fn each(mut f: impl FnMut(&Traps)) {
        for arch in ["x64", "x86"] {
            f(&Traps::open(arch));
        }
    }

    pub fn addr(&self, name: &str) -> u64 {
        *self.by_name.get(name).unwrap_or_else(|| panic!("{}: no {name} in the PDB", self.arch))
    }

    pub fn function(&self, name: &str) -> Function<'_> {
        Function::new(&self.db, self.addr(name))
    }

    pub fn cfg(&self, name: &str) -> &vect_ir::Cfg {
        cfg(&self.db, self.img, self.function(name))
    }

    pub fn image(&self) -> &Image {
        self.img.parsed(&self.db)
    }

    pub fn decode(&self, addr: u64) -> Decoded {
        let dis = vect_db::queries::disassembler(self.image().bits());
        dis.decode_at(&self.image().bytes_at(addr, 16).unwrap_or_default(), addr)
    }

    /// Последняя инструкция блока `[start, end)`.
    pub fn last_insn(&self, start: u64, end: u64) -> Decoded {
        let mut addr = start;
        loop {
            let d = self.decode(addr);
            if d.next_addr() >= end {
                return d;
            }
            addr = d.next_addr();
        }
    }

    /// Начала блоков CFG по возрастанию.
    pub fn block_starts(&self, name: &str) -> Vec<u64> {
        let mut v: Vec<u64> = self.cfg(name).blocks().map(|(_, b)| b.start).collect();
        v.sort_unstable();
        v
    }

    /// Входной блок функции — `(start, end)`.
    pub fn entry_block(&self, name: &str) -> (u64, u64) {
        let cfg = self.cfg(name);
        let b = cfg.block(cfg.entry().expect("entry is code"));
        (b.start, b.end)
    }

    pub fn covered(&self, name: &str, addr: u64) -> bool {
        self.cfg(name).blocks().any(|(_, b)| (b.start..b.end).contains(&addr))
    }

    /// Код последней операции VIR-Low блока, начинающегося в `start`.
    pub fn last_op(&self, name: &str, start: u64) -> OpCode {
        let low = vir_low(&self.db, self.img, self.function(name));
        let block = low.ir.blocks().iter().find(|b| b.start == start).expect("block is lifted");
        low.ir.ops().nth(block.ops.end - 1).expect("block has ops").1.code
    }

    pub fn ssa_ok(&self, name: &str) -> bool {
        vir_ssa(&self.db, self.img, self.function(name)).is_ok()
    }

    pub fn found(&self) -> &[u64] {
        functions(&self.db, self.img)
    }

    /// Длина процедуры по PDB.
    pub fn pdb_len(&self, name: &str) -> u64 {
        let exe = corpus_dir().join("build").join(format!("traps-{}-Od.exe", self.arch));
        let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
        let addr = self.addr(name);
        let all = pdb_functions(&pdb, self.image().base()).unwrap();
        u64::from(all.iter().find(|f| f.addr == addr).unwrap().len)
    }
}
