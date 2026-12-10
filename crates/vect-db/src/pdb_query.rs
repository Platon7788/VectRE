//! A single checked attachment boundary for names, seeds, types and diagnostics.
use crate::{Db, ImageInput};
use std::sync::Arc;

/// Status of a supplied PDB. Absent symbols are optional; rejected symbols
/// must never become compiler truth for this image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdbStatus {
    Absent,
    Accepted,
    Rejected(String),
}

/// Validate supplied bytes against the image's RSDS GUID and linker age.
pub fn validate_pdb(image: &vect_image::Image, bytes: Option<&[u8]>) -> PdbStatus {
    let Some(bytes) = bytes else { return PdbStatus::Absent };
    let result = image
        .pdb_key()
        .map_err(|e| format!("PDB linkage: {e}"))
        .and_then(|k| {
            k.ok_or_else(|| "PDB linkage unavailable: image has no supported RSDS identity".into())
        })
        .and_then(|rsds| pdb_matches(&rsds, bytes));
    match result {
        Ok(()) => PdbStatus::Accepted,
        Err(message) => PdbStatus::Rejected(message),
    }
}

/// One rule, rdex's: GUID exact, information age not older than the key's,
/// DBI linker age exact when recorded.
pub(crate) fn pdb_matches(rsds: &rdex::facts::PdbInfo, bytes: &[u8]) -> Result<(), String> {
    let identity = vect_symbols::pdb_identity(bytes).map_err(|e| format!("invalid PDB: {e}"))?;
    if !rsds.matches_pdb_identity(identity.guid, identity.info_age, identity.linker_age) {
        return Err(format!(
            "PDB GUID/age mismatch: image {:02x?}/{}; PDB {:02x?}/{} (DBI {:?})",
            rsds.guid, rsds.age, identity.guid, identity.info_age, identity.linker_age
        ));
    }
    Ok(())
}

/// Shared high-durability identity check, recomputed if supplied bytes change.
#[salsa::tracked(returns(ref))]
pub fn pdb_status(db: &dyn Db, img: ImageInput) -> PdbStatus {
    validate_pdb(img.parsed(db), img.pdb(db).as_deref())
}

pub(crate) fn accepted_pdb(db: &dyn Db, img: ImageInput) -> Option<&Arc<[u8]>> {
    matches!(pdb_status(db, img), PdbStatus::Accepted).then(|| img.pdb(db).as_ref()).flatten()
}

/// Function labels from the accepted PDB, parsed once per image. Non-code
/// symbols and out-of-image RVAs cannot seed discovery or name functions.
#[salsa::tracked(returns(ref))]
pub(crate) fn pdb_symbols(
    db: &dyn Db,
    img: ImageInput,
) -> Result<Vec<vect_symbols::PdbFunction>, String> {
    let Some(bytes) = accepted_pdb(db, img) else { return Ok(Vec::new()) };
    let image = img.parsed(db);
    vect_symbols::pdb_function_symbols(bytes, image.base())
        .map(|symbols| symbols.into_iter().filter(|f| image.is_executable(f.addr)).collect())
        .map_err(|e| format!("PDB function symbols unavailable: {e}"))
}

/// Checked procedure and public labels. Read errors are surfaced separately
/// by image diagnostics; they never become an unvalidated symbol table.
pub fn pdb_function_symbols(db: &dyn Db, img: ImageInput) -> &[vect_symbols::PdbFunction] {
    pdb_symbols(db, img).as_deref().unwrap_or_default()
}

/// Отказы каталога отладки (rdex, с кодом) — PE-файла и каждого модуля
/// дампа ([`vect_image::Image::debug_directory_diagnostics`]); считаются
/// один раз на образ.
#[salsa::tracked(returns(ref))]
pub(crate) fn debug_directory_diagnostics(db: &dyn Db, img: ImageInput) -> Vec<String> {
    img.parsed(db).debug_directory_diagnostics()
}

#[salsa::tracked(returns(ref))]
pub(crate) fn pdb_aliases(
    db: &dyn Db,
    img: ImageInput,
) -> std::collections::BTreeMap<u64, Vec<String>> {
    let mut out: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    for f in pdb_function_symbols(db, img) {
        out.entry(f.addr).or_default().push(f.name.clone());
    }
    for names in out.values_mut() {
        names.sort();
        names.dedup();
    }
    out
}

#[salsa::tracked(returns(ref))]
pub(crate) fn pdb_fingerprint(db: &dyn Db, img: ImageInput) -> Option<[u8; 32]> {
    use sha2::Digest as _;
    accepted_pdb(db, img).map(|bytes| sha2::Sha256::digest(bytes.as_ref()).into())
}

/// Locate the image's PDB: next to the file under the recorded basename,
/// then under the image's own basename, then — unless module files from
/// disk are off (offline) — where rdex looks ([`vect_image::find_pdb`]):
/// the drive-absolute path the linker recorded, then the local stores of
/// `_NT_SYMBOL_PATH`. Prefer a matching candidate; preserve a rejection if
/// none match so callers receive a diagnostic instead of silent absence.
pub fn sidecar_pdb_for_image(path: &std::path::Path, image: &vect_image::Image) -> Option<Vec<u8>> {
    locate_pdb(path, image).0
}

/// [`sidecar_pdb_for_image`] with the lines naming where rdex looked and
/// found nothing (`PDB search: …`); empty when a PDB was found, the image
/// names none, or module files from disk are off.
pub(crate) fn locate_pdb(
    path: &std::path::Path,
    image: &vect_image::Image,
) -> (Option<Vec<u8>>, Vec<String>) {
    let recorded = image.pdb_key().ok().flatten();
    let mut candidates = Vec::new();
    if let Some(name) = recorded.as_ref().and_then(|r| vect_image::pdb_basename(&r.filename))
        && let Some(dir) = path.parent()
    {
        candidates.push(dir.join(name));
    }
    let legacy = path.with_extension("pdb");
    if !candidates.contains(&legacy) {
        candidates.push(legacy);
    }
    let mut rejected = None;
    for candidate in candidates {
        // Имя выбрал автор образа: ссылка под ним может вести на сервер.
        if let Ok(bytes) = vect_perf::recorded_path::read_own(&candidate) {
            if validate_pdb(image, Some(&bytes)) == PdbStatus::Accepted {
                return (Some(bytes), Vec::new());
            }
            if rejected.is_none() {
                rejected = Some(bytes);
            }
        }
    }
    let Some(key) = recorded.as_ref() else { return (rejected, Vec::new()) };
    let (found, notes) = vect_image::find_pdb(key);
    // The path may come from the linker's record, which the image's
    // author wrote: read it under the same rule as the candidates above.
    if let Some(bytes) = found.and_then(|f| vect_perf::recorded_path::read_own(&f).ok()) {
        // rdex matched GUID and age already; the bytes are checked again
        // by the one rule every attached PDB goes through.
        if validate_pdb(image, Some(&bytes)) == PdbStatus::Accepted {
            return (Some(bytes), Vec::new());
        }
        if rejected.is_none() {
            rejected = Some(bytes);
        }
    }
    if rejected.is_none() && vect_image::module_files() && vect_symsrv::is_windows_module(path) {
        let mut notes = notes;
        match download_pdb(key) {
            Ok(Some((bytes, line))) => return (Some(bytes), vec![line]),
            Ok(None) => {}
            Err(line) => notes.push(line),
        }
        return (None, notes);
    }
    (rejected, notes)
}

/// SYM-1: PDB модуля Windows с сервера символов: скачать, сверить с образом
/// тем же правилом, что любой PDB, и положить в хранилище VectRE. `Ok(None)`
/// — скачивание выключено (по умолчанию в библиотеке; бинари включают).
pub(crate) fn download_pdb(
    key: &rdex::facts::PdbInfo,
) -> Result<Option<(Vec<u8>, String)>, String> {
    let Some(server) = vect_symsrv::server().map_err(|e| format!("PDB download: {e}"))? else {
        return Ok(None);
    };
    let name = vect_symsrv::file_name(&key.filename)
        .ok_or_else(|| format!("PDB download: {:?} is not a plain *.pdb name", key.filename))?;
    let store_key = vect_symsrv::store_key(&key.guid, key.age);
    let bytes = vect_symsrv::download(&server, name, &store_key)
        .map_err(|e| format!("PDB download: {e}"))?;
    if let Err(why) = pdb_matches(key, &bytes) {
        return Err(format!("PDB download: {name} from {} is refused: {why}", server.host));
    }
    let stored = vect_perf::locations::symbols_dir()
        .ok_or_else(|| "no app dir for the symbol store".to_owned())
        .and_then(|l| {
            vect_symsrv::put(&l.path, name, &store_key, &bytes).map_err(|e| e.to_string())
        });
    let line = match stored {
        Ok(at) => format!("PDB downloaded from {}: {}", server.host, at.display()),
        Err(e) => format!("PDB downloaded from {} (not stored: {e})", server.host),
    };
    Ok(Some((bytes, line)))
}

/// Parse the image once, then locate its PDB next to the file.
pub fn open_path_with_sidecar(
    path: &std::path::Path,
    cancel: &vect_image::Cancel,
) -> Result<(crate::Database, ImageInput), crate::OpenError> {
    let mut image = vect_image::Image::open_path_with(path, cancel)?;
    crate::module_pdb_query::attach_dump_symbols(&mut image);
    let (pdb, notes) = locate_pdb(path, &image);
    // Where the PDB was looked for: found once here, at open, not by a
    // query (a query must not depend on the file system).
    for note in notes {
        image.push_diagnostic(note);
    }
    crate::build_database(Arc::new(image), pdb.as_deref(), crate::default_fixpoint_cap())
}
