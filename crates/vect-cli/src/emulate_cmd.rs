//! One explicitly selected function in a fresh Windows guest.

mod report;
mod request;

use anyhow::Result;
use rdex::facts::probe_from_flag;
use vect_image::emulate::run_file_bytes;

pub(crate) use request::Options;
use request::open_file;

pub(crate) fn run(options: Options) -> Result<Vec<u8>> {
    let (path, request) = options.into_request();
    request.validate()?;
    let bytes = open_file(&path)?;
    let cancel = vect_db::job_flag().map(probe_from_flag);
    let observed = run_file_bytes(bytes, request, cancel)?;
    let mut output = Vec::new();
    report::write(&mut output, &observed)?;
    Ok(output)
}
