//! Source-side Q0 census: actual corpus compiler text, independent ownership.
mod preprocess;
mod provenance;
mod snapshot;

use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail, ensure};
use serde::Serialize;

use crate::corpus::{self, Target};
use crate::msvc::{Msvc, find_msvc};
use vect_decomp::{CShape, c_function_headers, c_function_shapes};

#[derive(Serialize)]
struct TargetShapes {
    target: String,
    sources: Vec<SourceShapes>,
}

#[derive(Serialize)]
struct SourceShapes {
    source: String,
    functions: Vec<FunctionShape>,
}

#[derive(Serialize)]
struct FunctionShape {
    name: String,
    logical_and: usize,
    logical_or: usize,
    ternary: usize,
    for_loops: usize,
    while_loops: usize,
    do_loops: usize,
    if_depth: usize,
    gotos: usize,
    parentheses: usize,
}

impl From<(&str, CShape)> for FunctionShape {
    fn from((name, s): (&str, CShape)) -> Self {
        Self {
            name: name.into(),
            logical_and: s.logical_and,
            logical_or: s.logical_or,
            ternary: s.ternary,
            for_loops: s.for_loops,
            while_loops: s.while_loops,
            do_loops: s.do_loops,
            if_depth: s.if_depth,
            gotos: s.gotos,
            parentheses: s.parentheses,
        }
    }
}

struct SourcePlan {
    snapshot: bool,
    dir: std::path::PathBuf,
    inputs: snapshot::Inputs,
    targets: Vec<Target>,
}

fn source_plan(root: &Path, args: &[String]) -> anyhow::Result<SourcePlan> {
    let snapshot = matches!(args, [flag] if flag == "--snapshot");
    let only = if snapshot { None } else { only(args)? };
    let dir = root.join("corpus/src");
    // All report modes must prove the same input inventory before walking
    // target paths or invoking the preprocessor.
    let inputs = snapshot::inputs(root)?;
    let targets: Vec<_> = corpus::targets(&dir)?
        .into_iter()
        .filter(|t| only.is_none_or(|name| name == t.name))
        .collect();
    ensure!(!targets.is_empty(), "no checked-in corpus targets for {only:?}");
    for target in &targets {
        for source in &target.sources {
            let path = source.strip_prefix(root)?.to_str().context("non-UTF-8 Q0 input")?;
            ensure!(
                inputs.contains_key(&path.replace('\\', "/")),
                "Q0 selected a translation unit outside the checked input inventory: {path}"
            );
        }
    }
    Ok(SourcePlan { snapshot, dir, inputs, targets })
}

pub(super) fn run(args: &[String]) -> anyhow::Result<()> {
    let root = corpus::repo_root();
    let SourcePlan { snapshot, dir, inputs, targets } = source_plan(&root, args)?;
    let mut compilers = Vec::<(_, Msvc)>::new();
    let mut rows = Vec::new();
    for target in &targets {
        let arch = target.arch;
        let index = if let Some(index) = compilers.iter().position(|(kind, _)| *kind == arch) {
            index
        } else {
            let msvc =
                find_msvc(arch).with_context(|| format!("MSVC {} is required", arch.name()))?;
            compilers.push((arch, msvc));
            compilers.len() - 1
        };
        let row = target_shapes(&compilers[index].1, target, &dir)?;
        rows.push(row);
    }
    ensure!(inputs == snapshot::inputs(&root)?, "Q0 source inputs changed during preprocessing");
    let mut out = std::io::stdout().lock();
    if snapshot {
        snapshot::write(&mut out, inputs, rows)?;
    } else {
        serde_json::to_writer_pretty(&mut out, &rows)?;
        writeln!(out)?;
    }
    Ok(())
}

fn only(args: &[String]) -> anyhow::Result<Option<&str>> {
    match args {
        [] => Ok(None),
        [flag, name] if flag == "--only" && !name.is_empty() => Ok(Some(name)),
        _ => bail!("usage: cargo xtask q0-source [--only <corpus-name> | --snapshot]"),
    }
}

fn target_shapes(msvc: &Msvc, target: &Target, dir: &Path) -> anyhow::Result<TargetShapes> {
    let stem = target.stem();
    let sources = target
        .sources
        .iter()
        .map(|source| {
            let rel = source.strip_prefix(dir)?.to_string_lossy().replace('\\', "/");
            source_shapes(msvc, target, source, rel)
                .with_context(|| format!("{stem}, {}", source.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(TargetShapes { target: stem, sources })
}

fn source_shapes(
    msvc: &Msvc,
    target: &Target,
    source: &Path,
    relative: String,
) -> anyhow::Result<SourceShapes> {
    let plain = preprocess::preprocess(msvc, target, source)?;
    let marked = preprocess::preprocess_with_line_directives(msvc, target, source)?;
    Ok(SourceShapes { source: relative, functions: owned_shapes(&plain, &marked, source)? })
}

fn owned_shapes(plain: &str, marked: &str, source: &Path) -> anyhow::Result<Vec<FunctionShape>> {
    let origin = provenance::source_ownership(plain, marked, source).map_err(anyhow::Error::msg)?;
    let mut names = Vec::new();
    for head in c_function_headers(plain)? {
        let owned = origin.owns(head.byte).context("C definition has no aligned origin")?;
        if owned {
            names.push(head.name);
        }
    }
    Ok(c_function_shapes(plain, &names)?.into_iter().map(FunctionShape::from).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_ignores_header_definitions_without_using_pdb_names() {
        let header = "static int h(int x) { if (x) return 1; return 0; }";
        let c = "int f(int x) { return x && 1; }";
        let plain = format!("{header}\n{c}\n");
        let marked =
            format!("#line 1 \"D:/corpus/inc.h\"\n{header}\n#line 1 \"D:/corpus/one.c\"\n{c}\n");
        let rows = owned_shapes(&plain, &marked, Path::new("D:/corpus/one.c")).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "f");
        assert_eq!(rows[0].logical_and, 1);
        assert_eq!(rows[0].if_depth, 0);
    }

    #[test]
    fn every_mode_refuses_untracked_source_before_msvc() {
        use std::{
            fs,
            path::PathBuf,
            process::Command,
            time::{SystemTime, UNIX_EPOCH},
        };

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let name = format!(
            "vectrex-q0-source-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        );
        let root = std::env::temp_dir().join(name);
        fs::create_dir(&root).unwrap();
        let _scratch = Scratch(root.clone());
        let corpus = root.join("corpus/src");
        fs::create_dir_all(&corpus).unwrap();
        fs::write(corpus.join("owned.c"), "int owned(void) { return 1; }\n").unwrap();
        for argv in [["init", "--quiet"].as_slice(), &["add", "--", "corpus/src/owned.c"]] {
            let status = Command::new("git")
                .current_dir(&root)
                .env("LC_ALL", "C")
                .env("LANG", "C.UTF-8")
                .env_remove("GIT_INDEX_FILE")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .args(argv)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let selected = ["--only".into(), "owned".into()];
        let snapshot = ["--snapshot".into()];
        for args in [&[][..], &selected[..], &snapshot[..]] {
            let plan = source_plan(&root, args).unwrap();
            assert_eq!(plan.targets.len(), 6);
        }

        fs::write(corpus.join("not-indexed.c"), "#error not an approved source\n").unwrap();
        for args in [&[][..], &selected[..], &snapshot[..]] {
            let Err(error) = source_plan(&root, args) else {
                panic!("untracked C input reached a preprocessing plan for {args:?}");
            };
            assert!(error.to_string().contains("corpus/src/not-indexed.c"), "{error:#}");
        }
    }
}
