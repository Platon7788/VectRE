//! Q0: preprocess only checked-in corpus/Lua translation units with MSVC.

use std::path::{Component, Path};
use std::process::Command;

use anyhow::{Context, ensure};

use crate::corpus::{Target, repo_root};
use crate::msvc::Msvc;

#[derive(Clone, Copy)]
enum Mode {
    Plain,
    LineDirectives,
}

impl Mode {
    fn flag(self) -> &'static str {
        match self {
            Self::Plain => "/EP",
            Self::LineDirectives => "/E",
        }
    }
}

/// Canonical preprocessed text, without line directives.
pub(crate) fn preprocess(msvc: &Msvc, target: &Target, source: &Path) -> anyhow::Result<String> {
    run(msvc, target, source, Mode::Plain)
}

/// Companion /E stream for source ownership. It is not the measured text;
/// the caller must align it with /EP and never open a path from a directive.
pub(crate) fn preprocess_with_line_directives(
    msvc: &Msvc,
    target: &Target,
    source: &Path,
) -> anyhow::Result<String> {
    run(msvc, target, source, Mode::LineDirectives)
}

fn run(msvc: &Msvc, target: &Target, source: &Path, mode: Mode) -> anyhow::Result<String> {
    let root = repo_root();
    validate_source(&root, target, source)?;
    check_plain_work_path(source, true).context("corpus source must be a plain local file")?;
    let tmp = std::env::temp_dir();
    validate_scratch(&root, &tmp)?;
    check_plain_work_path(&tmp, false).context("set TMP/TEMP to existing plain D:/E: scratch")?;

    let arch = target.arch.name();
    ensure!(
        msvc.env.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("VSCMD_ARG_TGT_ARCH") && value.eq_ignore_ascii_case(arch)
        }),
        "expected the MSVC environment for {arch}"
    );
    let cl_name = msvc.cl.file_name().and_then(|name| name.to_str());
    ensure!(
        msvc.cl.is_absolute() && cl_name.is_some_and(|name| name.eq_ignore_ascii_case("cl.exe")),
        "expected an absolute cl.exe path from the MSVC resolver"
    );

    let mut cmd = command(msvc, target, source, &tmp, mode)?;
    let out =
        cmd.output().with_context(|| format!("run cl {} for {}", mode.flag(), source.display()))?;
    ensure!(
        out.status.success(),
        "cl {} {}: {}\n{}",
        mode.flag(),
        source.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(
        !out.stdout.is_empty(),
        "cl {} returned empty output for {}",
        mode.flag(),
        source.display()
    );
    String::from_utf8(out.stdout).with_context(|| format!("cl {} output is not UTF-8", mode.flag()))
}

fn validate_source(root: &Path, target: &Target, source: &Path) -> anyhow::Result<()> {
    // Bind the path lexically before any filesystem call, without accepting
    // arbitrary path-dependency configuration, include roots, or command flags.
    let relative = source
        .strip_prefix(root.join("corpus/src"))
        .context("Q0 source is outside the checked-in corpus source root")?;
    ensure!(
        relative.components().all(|part| matches!(part, Component::Normal(_))),
        "Q0 does not accept a path traversal"
    );
    let name =
        relative.file_name().and_then(|name| name.to_str()).context("missing C source name")?;
    let stem = name.strip_suffix(".c").context("Q0 input must be a .c translation unit")?;
    ensure!(
        !stem.is_empty()
            && stem.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
        "unexpected Q0 source name"
    );
    if target.name == "lua" {
        ensure!(
            relative.parent() == Some(Path::new("lua-5.4.7/src")) && name != "luac.c",
            "expected one Lua 5.4.7 runtime translation unit (not luac)"
        );
    } else {
        ensure!(
            relative.components().count() == 1 && stem == target.name,
            "expected the target's single corpus translation unit"
        );
    }
    ensure!(
        target.sources.iter().any(|candidate| candidate == source),
        "source not in corpus target"
    );
    Ok(())
}

fn validate_scratch(root: &Path, tmp: &Path) -> anyhow::Result<()> {
    // An isolated checkout may itself live in the owner's target/verification.
    // Accept its own target tree or its containing target tree.
    // Never inherit an arbitrary temp directory outside VectRE.
    let own = root.join("target");
    let in_scratch = |base: &Path| tmp != base && tmp.starts_with(base);
    ensure!(
        in_scratch(&own)
            || root.ancestors().skip(1).any(|p| p.ends_with("target") && in_scratch(p)),
        "Q0 requires TMP/TEMP in VectRE target scratch"
    );
    Ok(())
}

#[cfg(windows)]
fn check_plain_work_path(path: &Path, file: bool) -> anyhow::Result<()> {
    use std::fs;
    use std::os::windows::fs::MetadataExt;
    use std::path::{PathBuf, Prefix};
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let mut parts = path.components().peekable();
    let Some(Component::Prefix(drive)) = parts.next() else {
        anyhow::bail!("Q0 requires an absolute D:/E: path");
    };
    ensure!(
        matches!(drive.kind(), Prefix::Disk(b'D' | b'd' | b'E' | b'e'))
            && parts.next() == Some(Component::RootDir),
        "Q0 requires a plain local D:/E: drive path"
    );
    let mut current = PathBuf::from(drive.as_os_str());
    current.push(r"\");
    ensure!(parts.peek().is_some(), "Q0 cannot use the volume root");
    while let Some(part) = parts.next() {
        let Component::Normal(value) = part else {
            anyhow::bail!("Q0 path contains traversal");
        };
        current.push(value);
        let meta = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect {}", current.display()))?;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Q0 does not follow links: {}",
            current.display()
        );
        let want_file = parts.peek().is_none() && file;
        ensure!(
            if want_file { meta.is_file() } else { meta.is_dir() },
            "wrong Q0 path type: {}",
            current.display()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_plain_work_path(_path: &Path, _file: bool) -> anyhow::Result<()> {
    anyhow::bail!("Q0 MSVC preprocessing is only available on Windows")
}

fn command(
    msvc: &Msvc,
    target: &Target,
    source: &Path,
    tmp: &Path,
    mode: Mode,
) -> anyhow::Result<Command> {
    let opt = match target.opt {
        "Od" => "/Od",
        "O1" => "/O1",
        "O2" => "/O2",
        other => anyhow::bail!("unsupported corpus optimization {other:?}"),
    };
    let mut cmd = msvc.cl_command();
    // vcvars inherits arbitrary user CL flags. Do not let them add @response,
    // /FI, /I, /P, /Fo or other writes/inputs behind the fixed argv.
    for name in ["CL", "_CL_", "LINK", "_LINK_", "VS_UNICODE_OUTPUT"] {
        cmd.env_remove(name);
    }
    cmd.current_dir(tmp)
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .env("TMP", tmp)
        .env("TEMP", tmp)
        .env("TMPDIR", tmp)
        .args([
            "/nologo",
            "/utf-8",
            "/W3",
            "/MD",
            "/Gy",
            opt,
            "/D_CRT_SECURE_NO_WARNINGS",
            mode.flag(),
        ])
        .arg(source);
    // No /Zi, /Fo, /Fd, /Fe, /P, compile mode or link mode: stdout only.
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msvc::Arch;

    fn target(name: &str, paths: &[&Path]) -> Target {
        Target {
            name: name.into(),
            arch: Arch::X86,
            opt: "Od",
            sources: paths.iter().map(|path| path.to_path_buf()).collect(),
        }
    }

    #[test]
    fn only_a_corpus_member_can_reach_the_child_command() {
        let root = Path::new("workspace");
        let good = root.join("corpus/src/lua-5.4.7/src/lvm.c");
        let luac = root.join("corpus/src/lua-5.4.7/src/luac.c");
        let traversal = root.join("corpus/src/lua-5.4.7/src/../src/lapi.c");
        let external = root.join("lua-5.4.7/src/lapi.c");
        let target = target("lua", &[&good, &luac, &traversal, &external]);
        assert!(validate_source(root, &target, &good).is_ok());
        for path in [&luac, &traversal, &external, &root.join("corpus/src/lua-5.4.7/src/lapi.c")] {
            assert!(validate_source(root, &target, path).is_err(), "{}", path.display());
        }
    }

    #[test]
    fn stdout_only_argv_and_scratch_environment() {
        let source = Path::new("D:/ws/corpus/src/loops.c");
        let tmp = Path::new("D:/ws/target/tmp");
        let mut target = target("loops", &[source]);
        let msvc = Msvc {
            cl: "C:/tool/cl.exe".into(),
            env: [
                ("CL".into(), "/P /FIoutside.h".into()),
                ("_CL_".into(), "/Fo:C:/outside".into()),
            ]
            .into(),
        };
        for mode in [Mode::Plain, Mode::LineDirectives] {
            let cmd = command(&msvc, &target, source, tmp, mode).unwrap();
            let argv: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
            let expected = [
                "/nologo",
                "/utf-8",
                "/W3",
                "/MD",
                "/Gy",
                "/Od",
                "/D_CRT_SECURE_NO_WARNINGS",
                mode.flag(),
                source.to_str().unwrap(),
            ];
            assert_eq!(argv, expected);
            assert_eq!(cmd.get_current_dir(), Some(tmp));
            let env: std::collections::BTreeMap<_, _> = cmd.get_envs().collect();
            for key in ["TMP", "TEMP", "TMPDIR"] {
                assert_eq!(env[std::ffi::OsStr::new(key)], Some(tmp.as_os_str()));
            }
            for key in ["CL", "_CL_"] {
                assert!(env.get(std::ffi::OsStr::new(key)).is_none_or(Option::is_none));
            }
        }
        target.opt = "Fo:C:/owner";
        assert!(command(&msvc, &target, source, tmp, Mode::Plain).is_err());
    }

    #[test]
    fn scratch_does_not_fall_through_to_owner_data() {
        let root = Path::new("D:/ws/target/verification/.q1");
        assert!(validate_scratch(root, Path::new("D:/ws/target/tmp/run")).is_ok());
        assert!(validate_scratch(root, Path::new("D:/tmp/q0")).is_err());
        assert!(validate_scratch(root, Path::new("C:/tmp/q0")).is_err());
        assert!(validate_scratch(root, Path::new("D:/vt/q0")).is_err());
    }
}
