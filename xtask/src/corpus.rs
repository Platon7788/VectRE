//! `cargo xtask corpus [--rebuild] [--only <name>]` — корпус round-trip.
//!
//! Для каждого `corpus/src/<name>.c` и для lua 5.4.7 собирается матрица
//! `{x86, x64} × {Od, O1, O2}` (lua — только `{Od, O2}`, ради размера) в
//! `corpus/build/<name>-<arch>-<opt>.exe` с PDB рядом. Готовые пары без
//! `--rebuild` не пересобираются. Без MSVC на хосте команда печатает, что
//! компилятора нет, и выходит нулём: корпус закоммичен, ворота ходят по нему.
//!
//! Исходники lua тоже закоммичены (`corpus/src/lua-5.4.7/src`); если их нет,
//! тарбол скачивается `curl`, сверяется по sha256, приколоченному в
//! `corpus/README.md`, и распаковывается.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail, ensure};
use sha2::{Digest, Sha256};

use crate::msvc::{Arch, Msvc, find_msvc};

/// Откуда берётся lua и куда кладётся.
const LUA_URL: &str = "https://www.lua.org/ftp/lua-5.4.7.tar.gz";
const LUA_DIR: &str = "corpus/src/lua-5.4.7";

/// Уровни оптимизации матрицы, в порядке файлов.
const OPTS: [&str; 3] = ["Od", "O1", "O2"];

/// Одна ячейка матрицы.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub arch: Arch,
    pub opt: &'static str,
    pub sources: Vec<PathBuf>,
}

impl Target {
    pub fn stem(&self) -> String {
        format!("{}-{}-{}", self.name, self.arch.name(), self.opt)
    }
}

/// Корень репозитория — `xtask/..`.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask sits in the workspace")
        .to_path_buf()
}

/// Аргументы после `corpus`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub rebuild: bool,
    pub only: Option<String>,
    /// STR-1: эталон строк `corpus/strings/literals.c` вместо корпуса.
    pub strings: bool,
    /// The x87 programs `corpus/x87` instead of the corpus.
    pub x87: bool,
}

pub fn parse_args(args: &[String]) -> anyhow::Result<Args> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rebuild" => out.rebuild = true,
            "--strings" => out.strings = true,
            "--x87" => out.x87 = true,
            "--only" => {
                out.only = Some(it.next().context("--only needs a name")?.clone());
            }
            other => bail!(
                "unknown argument {other:?}; usage: cargo xtask corpus [--rebuild] [--only <name>] [--strings] [--x87]"
            ),
        }
    }
    Ok(out)
}

/// Матрица: маленькие программы — полная, lua — `{Od, O2}`.
pub fn targets(src_dir: &Path) -> anyhow::Result<Vec<Target>> {
    let mut names: Vec<(String, Vec<PathBuf>)> = Vec::new();
    let mut entries: Vec<PathBuf> =
        fs::read_dir(src_dir)?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for path in entries {
        if path.extension().and_then(|e| e.to_str()) == Some("c")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            names.push((stem.to_string(), vec![path.clone()]));
        }
    }
    let lua_src = src_dir.join("lua-5.4.7").join("src");
    if lua_src.join("lua.c").is_file() {
        names.push(("lua".to_string(), lua_sources(&lua_src)?));
    }

    let mut out = Vec::new();
    for (name, sources) in names {
        let opts: &[&'static str] = if name == "lua" { &["Od", "O2"] } else { &OPTS };
        for arch in [Arch::X64, Arch::X86] {
            for &opt in opts {
                out.push(Target { name: name.clone(), arch, opt, sources: sources.clone() });
            }
        }
    }
    Ok(out)
}

/// Все `src/*.c` lua, кроме `luac.c`: `lua.c` даёт `main`, второй `main`
/// компилятора байткода в один exe не помещается.
fn lua_sources(lua_src: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = fs::read_dir(lua_src)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
        .filter(|p| p.file_name().and_then(|n| n.to_str()) != Some("luac.c"))
        .collect();
    out.sort();
    ensure!(!out.is_empty(), "no lua sources in {}", lua_src.display());
    Ok(out)
}

/// Контрольная сумма тарбола, приколоченная в README: первый 64-значный
/// шестнадцатеричный токен на строке, где упомянут `sha256`.
pub fn pinned_sha256(readme: &str) -> Option<String> {
    readme.lines().filter(|l| l.contains("sha256")).find_map(|l| {
        l.split(|c: char| !c.is_ascii_hexdigit())
            .find(|tok| tok.len() == 64)
            .map(|tok| tok.to_ascii_lowercase())
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Исходники lua на месте — или скачать, сверить, распаковать.
fn ensure_lua_sources(root: &Path) -> anyhow::Result<()> {
    let lua_dir = root.join(LUA_DIR);
    if lua_dir.join("src").join("lua.c").is_file() {
        return Ok(());
    }
    let readme = fs::read_to_string(root.join("corpus/README.md")).context("corpus/README.md")?;
    let pinned = pinned_sha256(&readme).context("corpus/README.md has no pinned sha256")?;

    let dl = root.join("target").join("corpus-dl");
    fs::create_dir_all(&dl)?;
    let tarball = dl.join("lua-5.4.7.tar.gz");
    if !tarball.is_file() {
        println!("downloading {LUA_URL}");
        let status = Command::new("curl").args(["-L", "-o"]).arg(&tarball).arg(LUA_URL).status()?;
        ensure!(status.success(), "curl failed");
    }
    let bytes = fs::read(&tarball)?;
    let actual = sha256_hex(&bytes);
    println!("lua-5.4.7.tar.gz sha256 {actual}");
    ensure!(actual == pinned, "sha256 mismatch: README pins {pinned}, tarball has {actual}");

    let status = Command::new("tar").arg("-xzf").arg(&tarball).arg("-C").arg(&dl).status()?;
    ensure!(status.success(), "tar failed");
    let unpacked = dl.join("lua-5.4.7");
    fs::create_dir_all(lua_dir.join("src"))?;
    for entry in fs::read_dir(unpacked.join("src"))? {
        let path = entry?.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("c") | Some("h")) {
            fs::copy(&path, lua_dir.join("src").join(path.file_name().unwrap()))?;
        }
    }
    let license = lua_dir.join("LICENSE");
    if !license.is_file() {
        let html = fs::read_to_string(unpacked.join("doc").join("readme.html"))?;
        fs::write(&license, license_from_readme(&html))?;
    }
    Ok(())
}

/// Текст лицензии из `doc/readme.html`: теги сняты, взят кусок от строки
/// `Copyright` до `THE SOFTWARE.` включительно.
fn license_from_readme(html: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    let text = text.replace("&copy;", "(C)").replace("&ndash;", "-");
    let start = text.find("Copyright").unwrap_or(0);
    let end = text[start..].find("THE SOFTWARE.").map(|i| start + i + "THE SOFTWARE.".len());
    let body = &text[start..end.unwrap_or(text.len())];
    let lines: Vec<&str> = body.lines().map(str::trim).collect();
    let mut out =
        String::from("Lua 5.4.7 - license (MIT), from doc/readme.html of the distribution.\n\n");
    let mut blank = false;
    for l in lines {
        if l.is_empty() {
            if !blank {
                out.push('\n');
            }
            blank = true;
        } else {
            out.push_str(l);
            out.push('\n');
            blank = false;
        }
    }
    out
}

/// Что линкер оставляет в exe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// `/Gy /OPT:REF /OPT:ICF` — только живой код, как в поставляемых
    /// сборках; одинаковые функции складываются.
    Referenced,
    /// `/OPT:NOREF /OPT:NOICF` — всё, что есть в объектах: для ловушек,
    /// где каждая функция нужна на месте и в своих байтах.
    Everything,
}

/// Собрать одну ячейку: `cl … /link …` над `t.sources` в `<stem>.exe`.
fn build(root: &Path, msvc: &Msvc, t: &Target) -> anyhow::Result<()> {
    let stem = t.stem();
    let obj_dir = root.join("target").join("corpus-obj").join(&stem);
    cl_link(root, msvc, &obj_dir, &stem, t.opt, &t.sources, Keep::Referenced)
}

/// `cl /Zi /MD /<opt> <inputs> /link /DEBUG:FULL …` в `corpus/build/<stem>.exe`
/// с плотным PDB рядом. `inputs` — `.c` и готовые `.obj` вперемешку: `cl`
/// компилирует первые и отдаёт линкеру всё. Объектные файлы `.c` уходят в
/// `obj_dir`, чтобы в `corpus/build` лежали только exe и pdb.
pub fn cl_link(
    root: &Path,
    msvc: &Msvc,
    obj_dir: &Path,
    stem: &str,
    opt: &str,
    inputs: &[PathBuf],
    keep: Keep,
) -> anyhow::Result<()> {
    let build_dir = root.join("corpus").join("build");
    cl_link_in(&build_dir, msvc, obj_dir, stem, opt, inputs, keep, &[])
}

/// [`cl_link`] в каталог `build_dir` с дополнительными ключами компилятора
/// `extra` (STR-1: эталон строк — `/std:c11` в `corpus/strings/build`).
#[allow(clippy::too_many_arguments)]
pub fn cl_link_in(
    build_dir: &Path,
    msvc: &Msvc,
    obj_dir: &Path,
    stem: &str,
    opt: &str,
    inputs: &[PathBuf],
    keep: Keep,
    extra: &[&str],
) -> anyhow::Result<()> {
    fs::create_dir_all(build_dir)?;
    fs::create_dir_all(obj_dir)?;
    let exe = build_dir.join(format!("{stem}.exe"));
    let pdb = build_dir.join(format!("{stem}.pdb"));
    // Старый PDB линкер не перезаписывает, а дописывает (возраст растёт,
    // старые страницы остаются); сборка всегда с чистого листа.
    for stale in [&exe, &pdb] {
        if stale.exists() {
            fs::remove_file(stale)?;
        }
    }

    let mut obj_prefix = obj_dir.as_os_str().to_owned();
    obj_prefix.push("\\");
    let mut cmd = msvc.cl_command();
    cmd.current_dir(obj_dir).args(["/nologo", "/utf-8", "/W3", "/Zi", "/MD"]);
    if keep == Keep::Referenced {
        // `/Gy` — функция как отдельный COMDAT и при `/Od`, чтобы `/OPT:REF`
        // мог выбросить то, на что никто не ссылается: правда о функциях —
        // это живой код, как в поставляемых сборках (`/DEBUG` сам по себе
        // выключает `/OPT:REF,ICF`).
        cmd.arg("/Gy");
    }
    cmd.args(extra);
    cmd.arg(format!("/{opt}"))
        .arg("/D_CRT_SECURE_NO_WARNINGS")
        .arg({
            let mut a = std::ffi::OsString::from("/Fo:");
            a.push(&obj_prefix);
            a
        })
        .arg({
            let mut a = std::ffi::OsString::from("/Fd:");
            a.push(obj_dir.join("compiler.pdb"));
            a
        })
        .arg({
            let mut a = std::ffi::OsString::from("/Fe:");
            a.push(&exe);
            a
        })
        .args(inputs)
        .args(["/link", "/DEBUG:FULL", "/INCREMENTAL:NO"])
        .args(match keep {
            Keep::Referenced => ["/OPT:REF", "/OPT:ICF"],
            Keep::Everything => ["/OPT:NOREF", "/OPT:NOICF"],
        })
        .arg("/PDBALTPATH:%_PDB%")
        .arg({
            let mut a = std::ffi::OsString::from("/PDB:");
            a.push(&pdb);
            a
        });
    println!("cl {stem}: {} input(s), /{opt}", inputs.len());
    let out = cmd.output().with_context(|| format!("spawning {}", msvc.cl.display()))?;
    if !out.status.success() {
        println!("{}", String::from_utf8_lossy(&out.stdout));
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        bail!("cl failed on {stem}");
    }
    ensure!(exe.is_file() && pdb.is_file(), "{stem}: cl succeeded but exe/pdb missing");
    pack_pdb(stem, &pdb)
}

/// Переписать PDB плотно. Линкер оставляет в нём мегабайты пустых страниц;
/// в репозиторий идёт копия с теми же потоками (см. `msf`).
fn pack_pdb(stem: &str, pdb: &Path) -> anyhow::Result<()> {
    let raw = fs::read(pdb)?;
    let packed = crate::msf::compact(&raw).with_context(|| format!("{stem}: compacting pdb"))?;
    // Равенство поток в поток — гарантия сборки, а не тестов: то, что
    // ляжет в репозиторий, содержит ровно то, что выдал линкер.
    ensure!(
        crate::msf::read(&packed)? == crate::msf::read(&raw)?,
        "{stem}: packed pdb differs from the linker's stream by stream"
    );
    fs::write(pdb, &packed)?;
    println!("    pdb {} -> {} bytes", raw.len(), packed.len());
    Ok(())
}

/// STR-1: эталон строк `corpus/strings/literals.c` — x64/x86 × `/Od`, `/O2`
/// в `corpus/strings/build` (не `corpus/build`: иначе программа вошла бы в
/// счёт всех ворот корпуса), C11 ради литералов `u8""`, `U""`.
fn strings_corpus(root: &Path, rebuild: bool) -> anyhow::Result<()> {
    let dir = root.join("corpus").join("strings");
    let build_dir = dir.join("build");
    let src = dir.join("literals.c");
    ensure!(src.is_file(), "{} is missing", src.display());
    for arch in [Arch::X64, Arch::X86] {
        for opt in ["Od", "O2"] {
            let stem = format!("literals-{}-{opt}", arch.name());
            let (exe, pdb) =
                (build_dir.join(format!("{stem}.exe")), build_dir.join(format!("{stem}.pdb")));
            if !rebuild && exe.is_file() && pdb.is_file() {
                continue;
            }
            let Some(msvc) = find_msvc(arch) else {
                println!("MSVC не найден, эталон строк из репозитория ({stem} ждёт пересборки)");
                return Ok(());
            };
            let obj_dir = root.join("target").join("corpus-obj").join(&stem);
            let inputs = [src.clone()];
            cl_link_in(
                &build_dir,
                &msvc,
                &obj_dir,
                &stem,
                opt,
                &inputs,
                Keep::Referenced,
                &["/std:c11"],
            )?;
        }
    }
    println!("strings: corpus/strings/build");
    Ok(())
}

/// `corpus/x87/src/x87.c` for the x87 stack: 32-bit, `/arch:IA32`, both
/// floating-point models × `/Od`, `/O2`, in `corpus/x87/build` (not
/// `corpus/build`: the corpus gates count what is there).
fn x87_corpus(root: &Path, rebuild: bool) -> anyhow::Result<()> {
    let dir = root.join("corpus").join("x87");
    let build_dir = dir.join("build");
    let inputs = [dir.join("src").join("x87.c")];
    let Some(msvc) = find_msvc(Arch::X86) else {
        println!("MSVC not found: corpus/x87 stays as committed");
        return Ok(());
    };
    for model in ["precise", "fast"] {
        for opt in ["Od", "O2"] {
            let stem = format!("x87-{model}-{opt}");
            let built = ["exe", "pdb"].map(|e| build_dir.join(format!("{stem}.{e}")));
            if !rebuild && built.iter().all(|p| p.is_file()) {
                continue;
            }
            let obj_dir = root.join("target").join("corpus-obj").join(&stem);
            let extra = ["/arch:IA32", &format!("/fp:{model}")];
            let keep = Keep::Referenced;
            cl_link_in(&build_dir, &msvc, &obj_dir, &stem, opt, &inputs, keep, &extra)?;
        }
    }
    println!("x87: corpus/x87/build");
    Ok(())
}

pub fn corpus(raw: &[String]) -> anyhow::Result<()> {
    let args = parse_args(raw)?;
    let root = repo_root();
    if args.x87 {
        return x87_corpus(&root, args.rebuild);
    }
    if args.strings {
        return strings_corpus(&root, args.rebuild);
    }
    ensure_lua_sources(&root)?;
    let all = targets(&root.join("corpus").join("src"))?;
    let wanted: Vec<&Target> =
        all.iter().filter(|t| args.only.as_deref().is_none_or(|o| o == t.name)).collect();
    ensure!(!wanted.is_empty(), "nothing matches --only {:?}", args.only);

    let build_dir = root.join("corpus").join("build");
    let mut msvc: [Option<Option<Msvc>>; 2] = [None, None];
    let mut built = 0usize;
    for t in &wanted {
        let stem = t.stem();
        let exe = build_dir.join(format!("{stem}.exe"));
        let pdb = build_dir.join(format!("{stem}.pdb"));
        if !args.rebuild && exe.is_file() && pdb.is_file() {
            continue;
        }
        let slot = &mut msvc[(t.arch == Arch::X86) as usize];
        let found = slot.get_or_insert_with(|| find_msvc(t.arch));
        let Some(m) = found else {
            println!("MSVC не найден, корпус из репозитория ({} ждёт пересборки)", stem);
            return Ok(());
        };
        build(&root, m, t)?;
        built += 1;
    }

    let mut total = 0u64;
    println!("{:<22}{:>10}{:>10}", "binary", "exe", "pdb");
    for t in &wanted {
        let stem = t.stem();
        let exe = fs::metadata(build_dir.join(format!("{stem}.exe"))).map(|m| m.len()).unwrap_or(0);
        let pdb = fs::metadata(build_dir.join(format!("{stem}.pdb"))).map(|m| m.len()).unwrap_or(0);
        total += exe + pdb;
        println!("{stem:<22}{exe:>10}{pdb:>10}");
    }
    println!(
        "built {built}, {} binaries, {:.1} MB in corpus/build",
        wanted.len(),
        total as f64 / 1e6
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_parse_rebuild_and_only() {
        let a = parse_args(&["--rebuild".into(), "--only".into(), "lua".into()]).unwrap();
        let want = Args { rebuild: true, only: Some("lua".into()), ..Args::default() };
        assert_eq!(a, want);
        assert!(parse_args(&["--strings".into()]).unwrap().strings);
        assert!(parse_args(&["--x87".into()]).unwrap().x87);
        assert_eq!(parse_args(&[]).unwrap(), Args::default());
        assert!(parse_args(&["--what".into()]).is_err());
        assert!(parse_args(&["--only".into()]).is_err());
    }

    #[test]
    fn the_pinned_checksum_is_the_hex_token_on_the_sha256_line() {
        let readme = "# corpus\n\n`lua-5.4.7.tar.gz` — sha256 `9FBF5E28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30`.\n";
        assert_eq!(
            pinned_sha256(readme).as_deref(),
            Some("9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30")
        );
        assert_eq!(pinned_sha256("no checksum here"), None);
    }

    #[test]
    fn sha256_of_empty_input_is_the_known_constant() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn the_matrix_is_full_for_programs_and_od_o2_for_lua() {
        let src = repo_root().join("corpus").join("src");
        let all = targets(&src).unwrap();
        let cond: Vec<String> = all.iter().filter(|t| t.name == "cond").map(Target::stem).collect();
        assert_eq!(
            cond,
            [
                "cond-x64-Od",
                "cond-x64-O1",
                "cond-x64-O2",
                "cond-x86-Od",
                "cond-x86-O1",
                "cond-x86-O2"
            ]
        );
        let lua: Vec<String> = all.iter().filter(|t| t.name == "lua").map(Target::stem).collect();
        assert_eq!(lua, ["lua-x64-Od", "lua-x64-O2", "lua-x86-Od", "lua-x86-O2"]);
        let lua_t = all.iter().find(|t| t.name == "lua").unwrap();
        assert!(lua_t.sources.iter().any(|p| p.ends_with("lua.c")));
        assert!(!lua_t.sources.iter().any(|p| p.ends_with("luac.c")));
        assert_eq!(all.iter().filter(|t| t.name != "lua").count(), 14 * 6);
    }

    #[test]
    fn the_license_is_cut_out_of_the_readme_html() {
        let html = "<P>Copyright &copy; 1994&ndash;2024 Lua.org, PUC-Rio.\n<P>\nPermission is hereby granted\n<P>\nTHE SOFTWARE.\n<P>trailing";
        let text = license_from_readme(html);
        assert!(text.contains("Copyright (C) 1994-2024 Lua.org, PUC-Rio."));
        assert!(text.ends_with("THE SOFTWARE.\n"));
        assert!(!text.contains("trailing"));
    }
}
