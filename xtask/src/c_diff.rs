//! Quality gate: compare the owned corpus's printed C across build inputs.
mod archive;
mod capture;
mod checkout;
mod command;
mod counts;
mod fs_guard;
mod hunk;
mod inventory;
mod manifest;
mod provenance;
mod render;
mod snapshot;

use std::io::{self, Write};

use anyhow::{Result, anyhow};

fn base_arg(args: &[String]) -> Result<&str> {
    match args {
        [flag, rev] if flag == "--base" => {
            archive::rev_arg(rev).map_err(|e| anyhow!(e))?;
            Ok(rev)
        }
        _ => Err(anyhow!("usage: cargo xtask c-diff --base <rev>")),
    }
}

pub(super) fn run(args: &[String]) -> Result<()> {
    if args == ["--help"] {
        println!("usage: cargo xtask c-diff --base <rev>");
        println!("Compare the repository's corpus against a trusted local Git revision.");
        println!("Requires a populated offline CARGO_HOME on D: or E:. Unchanged output is empty.");
        return Ok(());
    }
    let base = base_arg(args)?;
    let source = checkout::source_root(&std::env::current_dir()?)?;
    let result = capture::run(&source, base)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    render::write_diff(&result.before, &result.after, &mut out)?;
    out.flush()?;
    eprintln!("c-diff: verified both exports; evidence {}", result.evidence.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_named_revision_is_accepted() {
        let args = ["--base", "HEAD~1"].map(String::from);
        assert_eq!(base_arg(&args).unwrap(), "HEAD~1");
        for bad in [&[][..], &["HEAD"], &["--base", "-c"], &["--base", "HEAD", "extra"]] {
            assert!(base_arg(&bad.iter().map(|&s| s.to_owned()).collect::<Vec<_>>()).is_err());
        }
    }
}
