//! F22: цена и итог восстановления типов модуля (rdex `TypeInfo`, после
//! ARCH-AUDIT-3d: одно тело над источником модуля, скан кода до потолка
//! `MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE`) в VectRE — запрос
//! `vect_db::module_types_answer`: время на модуль, vtable'ы с RTTI и без
//! (P2), сколько кончились на непрочитанной странице (`NotRead`), строки
//! диагностики (`PE0046` и прочие не-`Note`), пик частной памяти.
//!
//! ```text
//! cargo xtask measure types_measure
//! VECTRE_TYPES_FOLDER=<папка дампа>   VECTRE_TYPES_FILES=<путь;путь…>
//! ```
//!
//! Оба — ключи `vect_image::test_input::local_input`; у владельца — папка
//! дампа AdenLand (все модули) и из неё же как PE-файлы `Engine.dll` и
//! `libcef.dll` (самый большой). Замер, не гейт: числа — в отчёте пачки.
//! Всё только читается.

use std::path::PathBuf;
use std::time::Instant;

use vect_db::{ModuleBase, ModuleTypes, module_types_answer};
use vect_image::test_input;
use vect_perf::{CpuSource, PhaseMeter};

#[derive(Default)]
struct Tally {
    modules: usize,
    refused: usize,
    rtti: usize,
    rttiless: usize,
    not_read: usize,
    lines: usize,
    pe0046: usize,
}

impl Tally {
    fn add(&mut self, t: &ModuleTypes) -> String {
        self.modules += 1;
        self.lines += t.diagnostics.len();
        self.pe0046 += t.diagnostics.iter().filter(|l| l.contains(": PE0046: ")).count();
        let Some(types) = &t.types else {
            self.refused += 1;
            return format!("refused: {}", t.diagnostics.join("; "));
        };
        let ended = |e: String| e.starts_with("NotRead");
        let not_read = types.vtables.iter().filter(|v| ended(format!("{:?}", v.ended_by))).count()
            + types.rttiless.iter().filter(|v| ended(format!("{:?}", v.ended_by))).count();
        self.rtti += types.vtables.len();
        self.rttiless += types.rttiless.len();
        self.not_read += not_read;
        format!(
            "rtti {:>6}  rttiless {:>6}  not_read {:>4}  classes {:>6}  lines {:>3}",
            types.vtables.len(),
            types.rttiless.len(),
            not_read,
            types.classes.len(),
            t.diagnostics.len()
        )
    }

    fn print(&self, what: &str) {
        eprintln!(
            "TYPES {what}: {} modules ({} refused), vtables rtti {} / rttiless {}, ended NotRead {}, \
             lines {} (PE0046 {})",
            self.modules,
            self.refused,
            self.rtti,
            self.rttiless,
            self.not_read,
            self.lines,
            self.pe0046
        );
    }
}

fn measure(db: &vect_db::Database, img: vect_db::ImageInput, name: &str, base: u64, t: &mut Tally) {
    let before = vect_perf::governor::private_now().unwrap_or(0);
    let phase = PhaseMeter::start(CpuSource::Thread);
    let started = Instant::now();
    let answer = module_types_answer(db, img, ModuleBase::new(db, base));
    let ms = started.elapsed().as_millis();
    let peak = phase.finish().peak_private.unwrap_or(0).saturating_sub(before);
    let row = t.add(answer);
    eprintln!("TYPES {name:<28} {ms:>7} ms  peak +{:>5} MiB  {row}", peak >> 20);
    for line in answer.diagnostics.iter().take(3) {
        eprintln!("TYPES   {}", line.chars().take(260).collect::<String>());
    }
}

#[test]
#[ignore = "measurement on the owner's dump folder: cargo xtask measure types_measure"]
fn type_recovery_cost_and_answer() {
    let total = PhaseMeter::start(CpuSource::Process);
    let folder =
        test_input::local_input_or_missing("VECTRE_TYPES_FOLDER", "dump folder").map(PathBuf::from);
    if let Some(folder) = folder {
        measure_folder(&folder);
    }
    let files = test_input::local_input_or_missing("VECTRE_TYPES_FILES", "module files")
        .unwrap_or_default();
    let mut tally = Tally::default();
    for path in files.split(';').filter(|p| !p.is_empty()) {
        if !test_input::present(path) {
            continue;
        }
        let bytes = std::fs::read(path).expect("read");
        let (db, img) = vect_db::open(&bytes).expect("the module file opens as a PE");
        let image = img.parsed(&db);
        let text: u64 =
            image.sections().iter().filter(|s| s.executable).map(|s| s.end - s.start).sum();
        let name =
            format!("{} (file, code {} MiB)", path.rsplit('\\').next().unwrap_or(path), text >> 20);
        measure(&db, img, &name, image.base(), &mut tally);
    }
    tally.print("files");
    let m = total.finish();
    eprintln!(
        "TYPES total {:.1} s, process peak private {} MiB",
        m.wall.as_secs_f64(),
        m.peak_private.unwrap_or(0) >> 20
    );
}

fn measure_folder(folder: &std::path::Path) {
    if folder.join(vect_image::MANIFEST_NAME).is_file() {
        let (db, img) = vect_db::open_path(folder).expect("the folder opens");
        let image = img.parsed(&db);
        let mut tally = Tally::default();
        for m in image.modules() {
            let name = m.name.rsplit_once(['/', '\\']).map_or(m.name.as_str(), |(_, n)| n);
            measure(&db, img, name, m.base, &mut tally);
        }
        tally.print("dump folder");
    } else {
        test_input::missing(format_args!("dump folder {}", folder.display()));
    }
}
