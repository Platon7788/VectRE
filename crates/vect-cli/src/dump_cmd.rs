//! Команды дампа (W1): `vectre threads` — нити со стеками и «где упало»,
//! `vectre objects` — перепись живых объектов C++ по классам,
//! `vectre receivers` — объекты, на которых можно звать метод. Текст — тот
//! же, что у MCP `threads`, `objects` и `receivers` ([`vect_image::threads`],
//! [`vect_db::census_text`], [`vect_db::receivers_text`]).

use std::path::Path;

use anyhow::{Context, Result, bail};
use vect_db::{ObjectCensus, Receivers};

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

/// `vectre receivers <дамп> <метод>`.
pub(crate) fn receivers(path: &str, method: u64) -> Result<()> {
    let (db, img) = open(path)?;
    match vect_db::receivers(&db, img, method) {
        Receivers::Found(found) => {
            print!("{path}: {}", vect_db::receivers_text(method, &found));
            Ok(())
        }
        Receivers::Refused { code, text } => bail!("{path}: {method:#x}: refused {code}: {text}"),
        Receivers::NotADump => {
            bail!("{path} is a PE file, not a minidump: objects belong to a captured process")
        }
        Receivers::Unavailable(why) => bail!("{path}: {why}"),
    }
}
