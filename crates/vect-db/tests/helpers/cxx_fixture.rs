//! Build `tests/fixtures/<stem>.cpp` with MSVC: the C++ fixtures of the EH
//! tests (`cxx_exception_view_test`, `c_reliability_gate`). Needs the
//! including test crate's `oracle3` module at its root.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::oracle3;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Compile and link `tests/fixtures/<stem>.cpp` with MSVC for `bits` and
/// `flags`; the linked image and its link map (symbol → VA).
pub fn build(stem: &str, bits: u32, flags: &[&str]) -> Option<(Vec<u8>, BTreeMap<String, u64>)> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let Some(msvc) = oracle3::find_msvc(bits) else {
        vect_image::test_input::missing(format_args!("x{bits} MSVC for the C++ EH fixture"));
        return None;
    };
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("vectre-{stem}-{bits}-{}-{serial}", std::process::id()));
    fs::create_dir(&path).expect("create private compiler scratch directory");
    let dir = Scratch(path);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/{stem}.cpp"));
    let compiled = Command::new(&msvc.cl)
        .env_clear()
        .envs(&msvc.env)
        .env("TMP", &dir.0)
        .env("TEMP", &dir.0)
        .current_dir(&dir.0)
        .args(["/nologo", "/W4", "/WX", "/TP"])
        .args(flags)
        .args(["/Foeh.obj", "/Feeh.exe"])
        .arg(source)
        .args(["/link", "/MAP:eh.map", "/INCREMENTAL:NO", "/OPT:NOICF"])
        .output()
        .expect("run x86 MSVC");
    assert!(
        compiled.status.success(),
        "compile x{bits} C++ fixture {stem} {flags:?}:\n{}\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr),
    );
    let map = fs::read_to_string(dir.0.join("eh.map")).expect("compiler link map");
    let symbols = map
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let (section, name, addr) = (columns.next()?, columns.next()?, columns.next()?);
            section.split_once(':')?;
            Some((name.to_owned(), u64::from_str_radix(addr, 16).ok()?))
        })
        .collect();
    Some((fs::read(dir.0.join("eh.exe")).expect("compiled fixture"), symbols))
}

pub fn entry(symbols: &BTreeMap<String, u64>, name: &str) -> u64 {
    let prefix = format!("?{name}@@");
    symbols
        .iter()
        .find_map(|(symbol, &addr)| symbol.starts_with(&prefix).then_some(addr))
        .unwrap_or_else(|| panic!("{name} in the link map"))
}
