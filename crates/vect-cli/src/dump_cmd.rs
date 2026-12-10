//! Команды дампа (W1): `vectre threads` — нити со стеками и «где упало»,
//! `vectre objects` — перепись живых объектов C++ по классам. Текст — тот
//! же, что у MCP `threads` и `objects` ([`vect_image::threads`],
//! [`vect_db::census_text`]).

use std::path::Path;

use anyhow::{Context, Result, bail};
use vect_db::ObjectCensus;

use crate::open;

/// `vectre threads <дамп>`.
pub(crate) fn threads(path: &str) -> Result<()> {
    let mut image =
        vect_image::Image::open_path(Path::new(path)).with_context(|| path.to_owned())?;
    // SYM-2: имена кадров из PDB модулей (как у `vectre-mcp` и GUI).
    vect_db::attach_dump_symbols(&mut image);
    let Some(meta) = image.dump_meta() else {
        bail!("{path} is a PE file, not a minidump: threads belong to a captured process");
    };
    let t = vect_image::threads::threads_of(meta, image.bits());
    print!("{path}: {}", vect_image::threads::threads_text(&t));
    Ok(())
}

/// `vectre objects <дамп>`.
pub(crate) fn objects(path: &str) -> Result<()> {
    let (db, img) = open(path)?;
    match vect_db::object_census(&db, img) {
        ObjectCensus::Done(_, summary) => {
            print!("{path}: {}", vect_db::census_text(&summary));
            Ok(())
        }
        ObjectCensus::NotADump => {
            bail!("{path} is a PE file, not a minidump: objects belong to a captured process")
        }
        ObjectCensus::Unavailable(why) => bail!("{path}: {why}"),
    }
}
