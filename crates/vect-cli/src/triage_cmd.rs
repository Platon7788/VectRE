//! `vectre triage <файл>` и `vectre threads <дамп>` (W1).
//!
//! `triage`: сводка файла PE для разбора образца — те же
//! строки, что MCP `triage` и окно «Файл» GUI
//! ([`vect_image::triage::rows`]). Файл читается заново и сверяется с
//! открытым образом; дамп или регион — отказ с причиной.

use std::path::Path;

use anyhow::{Context as _, Result};

pub(crate) fn run(path: &str) -> Result<()> {
    let image = vect_image::Image::open_path(Path::new(path)).with_context(|| path.to_owned())?;
    let triage =
        vect_image::triage::of_file(&image, Path::new(path)).with_context(|| path.to_owned())?;
    print!(
        "{path}: triage of the file on disk\n{}",
        vect_image::triage::rows::render(&triage.rows())
    );
    Ok(())
}

/// `vectre threads <дамп>`: нити со стеками и «где упало» — текст
/// [`vect_image::threads::threads_text`], как у MCP `threads`.
pub(crate) fn threads(path: &str) -> Result<()> {
    let image = vect_image::Image::open_path(Path::new(path)).with_context(|| path.to_owned())?;
    let Some(meta) = image.dump_meta() else {
        anyhow::bail!("{path} is a PE file, not a minidump: threads belong to a captured process");
    };
    let t = vect_image::threads::threads_of(meta, image.bits());
    print!("{path}: {}", vect_image::threads::threads_text(&t));
    Ok(())
}
