//! `cargo xtask traps [--rebuild]` — корпус ловушек.
//!
//! `corpus/traps/` — девять маленьких функций с приёмами, на которых
//! статические декомпиляторы застревают (переход в середину инструкции,
//! мусор за `jmp`, `push/ret`, `call $+5; pop`, уплощение, непрозрачный
//! предикат, SEH, таблица указателей, виртуальная машина), и `driver.c`
//! с `main`, который зовёт каждую. Собирается в `corpus/build/
//! traps-<arch>-Od.exe` с PDB рядом, только `/Od`: ловушки помечены
//! `noinline`, а асм-версии оптимизатору и так не по зубам.
//!
//! Ловушки на байтах — четыре: у каждой `.asm` для x64 (`ml64 /c /Zi /Fl`)
//! и `.c` с `__asm` для x86 (`cl` x86 умеет встроенный ассемблер, x64 —
//! нет). На x64 такой `.c` не компилируется — его место занимает объект из
//! `.asm`; на x86 `.asm` не трогается. Остальные — обычный C для обеих
//! архитектур. Линкуется всё с `/OPT:NOREF /OPT:NOICF`: каждая ловушка
//! должна остаться в exe на своём месте и в своих байтах.
//!
//! Без MSVC команда говорит об этом и выходит нулём: бинари закоммичены.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};

use crate::corpus::{Keep, cl_link, repo_root};
use crate::msvc::{Arch, Msvc, find_msvc};

/// Исходники одной архитектуры: `.asm` — только x64, `.c` — все или без
/// тех, у кого есть `.asm`-близнец.
#[derive(Debug, PartialEq, Eq)]
pub struct Sources {
    pub asm: Vec<PathBuf>,
    pub c: Vec<PathBuf>,
}

/// Разложить `corpus/traps/*` по архитектуре.
pub fn sources(dir: &Path, arch: Arch) -> anyhow::Result<Sources> {
    let mut files: Vec<PathBuf> =
        fs::read_dir(dir)?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    files.sort();
    let ext = |p: &Path| p.extension().and_then(|e| e.to_str()).map(str::to_owned);
    let asm_stems: Vec<PathBuf> = files
        .iter()
        .filter(|p| ext(p).as_deref() == Some("asm"))
        .map(|p| p.with_extension(""))
        .collect();
    let asm = match arch {
        Arch::X64 => files.iter().filter(|p| ext(p).as_deref() == Some("asm")).cloned().collect(),
        Arch::X86 => Vec::new(),
    };
    let c = files
        .iter()
        .filter(|p| ext(p).as_deref() == Some("c"))
        .filter(|p| arch == Arch::X86 || !asm_stems.contains(&p.with_extension("")))
        .cloned()
        .collect();
    let out = Sources { asm, c };
    ensure!(!out.c.is_empty(), "no trap sources in {}", dir.display());
    Ok(out)
}

/// Имя бинаря ловушек: `traps-<arch>-Od`.
pub fn stem(arch: Arch) -> String {
    format!("traps-{}-Od", arch.name())
}

/// `ml64 /c /Zi /Fo<obj> /Fl<lst> <asm>` — объект и листинг: по листингу
/// сверяются смещения, записанные в комментариях `.asm`.
fn assemble(msvc: &Msvc, obj_dir: &Path, asm: &Path) -> anyhow::Result<PathBuf> {
    let name = asm.file_stem().and_then(|s| s.to_str()).context("asm file name")?;
    let obj = obj_dir.join(format!("{name}.obj"));
    let lst = obj_dir.join(format!("{name}.lst"));
    let ml64 = msvc.sibling("ml64.exe");
    let mut cmd = msvc.tool_command(&ml64);
    cmd.current_dir(obj_dir)
        .args(["/nologo", "/c", "/Zi"])
        .arg({
            let mut a = std::ffi::OsString::from("/Fo");
            a.push(&obj);
            a
        })
        .arg({
            let mut a = std::ffi::OsString::from("/Fl");
            a.push(&lst);
            a
        })
        .arg(asm);
    println!("ml64 {name}.asm");
    let out = cmd.output().with_context(|| format!("spawning {}", ml64.display()))?;
    if !out.status.success() {
        println!("{}", String::from_utf8_lossy(&out.stdout));
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        bail!("ml64 failed on {name}.asm");
    }
    ensure!(obj.is_file(), "{name}.asm: ml64 succeeded but the object is missing");
    Ok(obj)
}

fn build(root: &Path, msvc: &Msvc, arch: Arch) -> anyhow::Result<()> {
    let stem = stem(arch);
    let src = sources(&root.join("corpus").join("traps"), arch)?;
    let obj_dir = root.join("target").join("corpus-obj").join(&stem);
    fs::create_dir_all(&obj_dir)?;
    let mut inputs = src.c.clone();
    for asm in &src.asm {
        inputs.push(assemble(msvc, &obj_dir, asm)?);
    }
    cl_link(root, msvc, &obj_dir, &stem, "Od", &inputs, Keep::Everything)
}

pub fn traps(raw: &[String]) -> anyhow::Result<()> {
    let rebuild = match raw {
        [] => false,
        [a] if a == "--rebuild" => true,
        other => bail!("unknown arguments {other:?}; usage: cargo xtask traps [--rebuild]"),
    };
    let root = repo_root();
    let build_dir = root.join("corpus").join("build");
    let mut built = 0usize;
    for arch in [Arch::X64, Arch::X86] {
        let stem = stem(arch);
        let exe = build_dir.join(format!("{stem}.exe"));
        let pdb = build_dir.join(format!("{stem}.pdb"));
        if !rebuild && exe.is_file() && pdb.is_file() {
            continue;
        }
        let Some(msvc) = find_msvc(arch) else {
            println!("MSVC не найден, ловушки из репозитория ({stem} ждёт пересборки)");
            return Ok(());
        };
        build(&root, &msvc, arch)?;
        built += 1;
    }
    println!("{:<22}{:>10}{:>10}", "binary", "exe", "pdb");
    for arch in [Arch::X64, Arch::X86] {
        let stem = stem(arch);
        let size = |ext: &str| {
            fs::metadata(build_dir.join(format!("{stem}.{ext}"))).map(|m| m.len()).unwrap_or(0)
        };
        println!("{stem:<22}{:>10}{:>10}", size("exe"), size("pdb"));
    }
    println!("built {built}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x64_assembles_the_asm_and_skips_their_c_halves_while_x86_compiles_every_c() {
        let dir = repo_root().join("corpus").join("traps");
        let name = |p: &PathBuf| p.file_name().unwrap().to_str().unwrap().to_owned();

        let x64 = sources(&dir, Arch::X64).unwrap();
        let asm: Vec<String> = x64.asm.iter().map(name).collect();
        assert_eq!(asm, ["callpop.asm", "junk.asm", "overlap.asm", "pushret.asm"]);
        let c: Vec<String> = x64.c.iter().map(name).collect();
        assert_eq!(c, ["driver.c", "flatten.c", "indirect.c", "opaque.c", "seh.c", "vm.c"]);

        let x86 = sources(&dir, Arch::X86).unwrap();
        assert!(x86.asm.is_empty());
        let c: Vec<String> = x86.c.iter().map(name).collect();
        assert_eq!(
            c,
            [
                "callpop.c",
                "driver.c",
                "flatten.c",
                "indirect.c",
                "junk.c",
                "opaque.c",
                "overlap.c",
                "pushret.c",
                "seh.c",
                "vm.c"
            ]
        );
    }

    #[test]
    fn the_binary_is_named_after_the_arch_and_od() {
        assert_eq!(stem(Arch::X64), "traps-x64-Od");
        assert_eq!(stem(Arch::X86), "traps-x86-Od");
    }
}
