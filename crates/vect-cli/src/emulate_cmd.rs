//! One explicitly selected function in a fresh Windows guest.

mod report;
mod request;

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rdex::facts::probe_from_flag;
use vect_image::Image;
use vect_image::emulate::{DumpRun, run_dump_with_limits, run_file_bytes_with_limits};

pub(crate) use request::Options;
use request::open_file;

pub(crate) fn run(options: Options) -> Result<Vec<u8>> {
    let thread = options.thread;
    let stop_at_unmodelled = options.stop_at_unmodelled;
    let (path, request, limits) = options.into_request()?;
    request.validate()?;
    let cancel = vect_db::job_flag().map(probe_from_flag);
    let observed = if is_dump(&path)? {
        let image = Image::open_path(&path).context("opening the dump")?;
        ensure!(image.is_dump() && !image.is_region(), "the dump has no process to run in");
        let dump = DumpRun { thread, heaps: None, stop_at_unmodelled };
        run_dump_with_limits(&image, dump, request, limits, cancel)?
    } else {
        ensure!(thread.is_none(), "--thread is for a dump: a PE runs alone");
        ensure!(!stop_at_unmodelled, "--stop-at-unmodelled is for a dump: a PE always stops there");
        let bytes = open_file(&path)?;
        run_file_bytes_with_limits(bytes, request, limits, cancel)?
    };
    let mut output = Vec::new();
    report::write(&mut output, &observed)?;
    Ok(output)
}

/// A dump folder, or a file that starts with the minidump signature `MDMP`.
fn is_dump(path: &Path) -> Result<bool> {
    #[cfg(windows)]
    ensure!(request::ordinary_spelling(path), "the input must be an ordinary path, not a device");
    if path.is_dir() {
        return Ok(true);
    }
    let mut magic = [0u8; 4];
    let mut file = std::fs::File::open(path).context("opening the input")?;
    Ok(file.read_exact(&mut magic).is_ok() && &magic == b"MDMP")
}
