//! `vectre project …`: создать, открыть, добавить образ, переименовать,
//! комментировать, отменить — короткие записи `.vectre` под его замком.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use vect_project::{Project, input_annotation_key};

pub(super) fn project_new(path: &str) -> Result<()> {
    Project::create(Path::new(path))?;
    println!("created {path}");
    Ok(())
}

/// `.vectre` на чтение: общий замок, без миграции старой схемы; занятый
/// файл (UI пишет) ждём с заявкой, как MCP.
pub(super) fn open_read(path: &str) -> Result<vect_project::Held> {
    vect_project::open_patiently(Path::new(path), true, vect_project::PEER_WAIT)
        .with_context(|| format!("opening {path}"))
}

/// `.vectre` на запись (старая схема мигрирует с копией `.v<N>.bak`).
fn open_write(path: &str) -> Result<vect_project::Held> {
    let p = vect_project::open_patiently(Path::new(path), false, vect_project::PEER_WAIT)
        .with_context(|| format!("opening {path}"))?;
    if let Some(m) = p.migration() {
        eprintln!(
            "{path}: migrated from schema {}; the old file is kept as {}",
            m.from,
            m.backup.display()
        );
    }
    Ok(p)
}

/// RVA адреса `addr` образа `image_id`: запись — короткое чтение проекта,
/// разбор образа — с отпущенным проектом (UI в это время пишет).
fn rva_in_project(project: &str, image_id: u64, addr: u64) -> Result<u64> {
    let rec = open_read(project)?
        .image(image_id)?
        .with_context(|| format!("no image {image_id} in {project}"))?;
    if vect_project::is_share_or_device(&rec.path) {
        bail!("{}: network paths and devices are not opened", rec.path.display());
    }
    let image = vect_image::Image::open_path(&rec.path)
        .with_context(|| format!("parsing {}", rec.path.display()))?;
    Ok(input_annotation_key(addr, image.base(), rec.kind))
}

pub(super) fn project_open(path: &str) -> Result<()> {
    let p = open_read(path)?;
    let images = p.images()?;
    println!("{path}: {} images", images.len());
    for img in &images {
        let kind = img.kind.as_str();
        match &img.pdb {
            Some(pdb) => {
                println!("  {}  {kind}  {}  pdb {}", img.id, img.path.display(), pdb.display())
            }
            None => println!("  {}  {kind}  {}", img.id, img.path.display()),
        }
    }
    Ok(())
}

pub(super) fn project_add(project: &str, image: &str, pdb: Option<&str>) -> Result<()> {
    let sidecar = Path::new(image).with_extension("pdb");
    let pdb_buf: Option<PathBuf> =
        pdb.map(PathBuf::from).or_else(|| sidecar.is_file().then_some(sidecar));
    // Хеш образа — до открытия проекта: файл не заперт, пока он считается.
    let prepared = vect_project::prepare_image(Path::new(image), pdb_buf.as_deref())?;
    let id = open_write(project)?.add_prepared(&prepared)?;
    println!("added {id} {image}");
    Ok(())
}

pub(super) fn project_rename(project: &str, image_id: u64, addr: u64, name: &str) -> Result<()> {
    let rva = rva_in_project(project, image_id, addr)?;
    open_write(project)?.rename_function(image_id, rva, name)?;
    println!("renamed {image_id} {addr:#x} -> {name}");
    Ok(())
}

/// Overlay-комментарий по адресу — тот же контракт, что у
/// `project_rename`: путь образа резолвится по `image_id`, `addr`
/// (VA, часто PDB) сворачивается в ключ через `input_annotation_key`. Пустой
/// `text` — маркер удаления (`Project::set_comment` пишет обе версии
/// в журнал OPS, undo вернёт).
pub(super) fn project_comment(project: &str, image_id: u64, addr: u64, text: &str) -> Result<()> {
    let rva = rva_in_project(project, image_id, addr)?;
    open_write(project)?.set_comment(image_id, rva, text)?;
    let shown = if text.is_empty() { "<cleared>" } else { text };
    println!("comment {image_id} {addr:#x} := {shown}");
    Ok(())
}

pub(super) fn project_undo(project: &str) -> Result<()> {
    open_write(project)?.undo()?;
    println!("undone");
    Ok(())
}
