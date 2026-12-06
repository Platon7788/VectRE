//! Child command for the fixed, owned-corpus C honesty exporter.

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

pub(super) struct Side<'a> {
    pub(super) source: &'a Path,
    pub(super) target: &'a Path,
    pub(super) build: &'a Path,
    pub(super) tmp: &'a Path,
    pub(super) app: &'a Path,
    pub(super) text: &'a Path,
}

/// The caller checks source, tool/cache configuration and directory isolation,
/// and owns launching the process, capturing output, and checking its result.
/// The owned-corpus selection and side-specific write locations do not depend
/// on the corresponding variables in the parent environment.
pub(super) fn cargo_child(
    cargo: &OsStr,
    side: &Side<'_>,
    cargo_home: &Path,
    xipc: &Path,
) -> Command {
    let mut cmd = Command::new(cargo);
    cmd.current_dir(side.source)
        .args([
            "test",
            "--offline",
            "--locked",
            "--workspace",
            "--release",
            "--test",
            "c_honesty_gate",
            "printed_c_reads_only_defined_values",
            "--",
            "--exact",
            "--nocapture",
        ])
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TARGET_DIR", side.target)
        .env("CARGO_BUILD_BUILD_DIR", side.build)
        .env("VECTRE_GATES_STRICT", "1")
        .env("VECTRE_HONESTY_TEXT", side.text)
        .env("VECTRE_APP_DIR", side.app)
        .env("TMP", side.tmp)
        .env("TEMP", side.tmp)
        .env("TMPDIR", side.tmp)
        .env("XIPC_SOURCE_DIR", xipc)
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        // Extra images and output directories are not part of this comparison.
        .env_remove("VECTRE_HONESTY_IMAGES")
        .env_remove("VECTRE_HONESTY_OUT")
        .env_remove("XIPC_SDK_PREFIX")
        // Do not inherit an alternate target triple or output-root alias.
        // Ordinary compilation flags and selected toolchain are left intact.
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_TARGET_DIR");
    cmd
}

#[cfg(test)]
mod tests;
