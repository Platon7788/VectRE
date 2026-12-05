//! `vectre project …`: создать, открыть, добавить образ, переименовать,
//! комментировать, отменить — короткие записи `.vectre` под его замком; и
//! что `--project` даёт командам анализа (имена, семена).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use vect_db::{Database, ImageInput};
use vect_perf::chosen_paths::ChosenPaths;
use vect_perf::recorded_path::{destination, is_own_file, recorded_path_in, shown_path};
use vect_project::{Project, input_annotation_key};

pub(super) fn project_new(path: &str) -> Result<()> {
    Project::create(Path::new(path))?;
    println!("created {path}");
    Ok(())
}

/// `.vectre` на чтение: общий замок; занятый файл (UI пишет) ждём с
/// заявкой, как MCP. Файл другой схемы — отказ (файл не меняется).
pub(super) fn open_read(path: &str) -> Result<vect_project::Held> {
    vect_project::open_patiently(Path::new(path), true, vect_project::PEER_WAIT)
        .with_context(|| format!("opening {path}"))
}

/// `.vectre` на запись.
fn open_write(path: &str) -> Result<vect_project::Held> {
    vect_project::open_patiently(Path::new(path), false, vect_project::PEER_WAIT)
        .with_context(|| format!("opening {path}"))
}

/// RVA адреса `addr` образа `image_id`: запись — короткое чтение проекта,
/// разбор образа — с отпущенным проектом (UI в это время пишет). `image` —
/// файл, который назвал пользователь; без него — записанный путь, если его
/// можно открыть: его выбрал автор проекта.
fn rva_in_project(project: &str, image_id: u64, addr: u64, image: Option<&str>) -> Result<u64> {
    let rec = open_read(project)?
        .image(image_id)?
        .with_context(|| format!("no image {image_id} in {project}"))?;
    let path = match image {
        Some(image) => PathBuf::from(image),
        None => recorded_image(project, &rec.path)?,
    };
    let image = vect_image::Image::open_path(&path)
        .with_context(|| format!("parsing {}", path.display()))?;
    Ok(input_annotation_key(addr, image.base(), rec.kind))
}

/// Записанный путь образа, если его можно открыть (обычный или выбранный
/// этим пользователем); иначе — причина, куда он ведёт и как назвать файл
/// самому. Путь — последним: его написал автор проекта.
fn recorded_image(project: &str, recorded: &Path) -> Result<PathBuf> {
    let project = std::path::absolute(project)?;
    let folder = project.parent().unwrap_or(&project);
    match recorded_path_in(recorded, folder) {
        Ok(path) => Ok(path.to_path_buf()),
        Err(_) if ChosenPaths::of_user().contains(recorded) => Ok(recorded.to_path_buf()),
        Err(refused) => bail!(
            "the path recorded in the project is not opened: {refused}; name the file with \
             --image. It leads to {}: {}",
            destination(&refused.leads_to),
            shown_path(recorded)
        ),
    }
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
        pdb.map(PathBuf::from).or_else(|| is_own_file(&sidecar).then_some(sidecar));
    // Хеш образа — до открытия проекта: файл не заперт, пока он считается.
    let prepared = vect_project::prepare_image(Path::new(image), pdb_buf.as_deref())?;
    let id = open_write(project)?.add_prepared(&prepared)?;
    ChosenPaths::of_user().remember(prepared.path());
    println!("added {id} {image}");
    Ok(())
}

pub(super) fn project_rename(
    project: &str,
    image_id: u64,
    addr: u64,
    name: &str,
    image: Option<&str>,
) -> Result<()> {
    let rva = rva_in_project(project, image_id, addr, image)?;
    open_write(project)?.rename_function(image_id, rva, name)?;
    println!("renamed {image_id} {addr:#x} -> {name}");
    Ok(())
}

/// Overlay-комментарий по адресу — тот же контракт, что у
/// `project_rename`: путь образа резолвится по `image_id`, `addr`
/// (VA, часто PDB) сворачивается в ключ через `input_annotation_key`. Пустой
/// `text` — маркер удаления (`Project::set_comment` пишет обе версии
/// в журнал OPS, undo вернёт).
pub(super) fn project_comment(
    project: &str,
    image_id: u64,
    addr: u64,
    text: &str,
    image: Option<&str>,
) -> Result<()> {
    let rva = rva_in_project(project, image_id, addr, image)?;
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

/// Что `--project` даёт команде: overlay имён образа, его
/// пользовательские seed'ы («Make function» UI) и решения об областях кода
/// (MEM-1b).
pub(super) struct ProjectView {
    pub(super) overlay: BTreeMap<u64, String>,
    seeds: Vec<u64>,
    regions: BTreeMap<u64, String>,
}

pub(super) fn load_project(project: Option<&str>, image_path: &str) -> Result<Option<ProjectView>> {
    let Some(path) = project else {
        return Ok(None);
    };
    let p = open_read(path)?;
    let given = Path::new(image_path);
    let key = vect_project::canonical_path(given).unwrap_or_else(|_| given.to_path_buf());
    let found = p
        .images()?
        .into_iter()
        .find(|img| img.path == given || vect_project::same_image_path(&img.path, &key));
    let Some(id) = found.map(|i| i.id) else {
        let empty = BTreeMap::new();
        return Ok(Some(ProjectView { overlay: empty.clone(), seeds: Vec::new(), regions: empty }));
    };
    let overlay = p.names_of_image(id).with_context(|| format!("reading overlay of {path}"))?;
    let seeds =
        p.user_functions_of_image(id).with_context(|| format!("reading seeds of {path}"))?;
    let regions =
        p.region_policies_of_image(id).with_context(|| format!("reading regions of {path}"))?;
    Ok(Some(ProjectView { overlay, seeds, regions }))
}

/// Seed'ы проекта (RVA) — во вход базы, как делает UI при открытии образа:
/// у `vectre` с `--project` тот же список функций, что у UI и сервера. И
/// решения об областях кода (MEM-1b) — те же, что у GUI.
pub(super) fn apply_seeds(db: &mut Database, img: ImageInput, view: Option<&ProjectView>) {
    let Some(view) = view else { return };
    let base = img.parsed(db).base();
    if !view.regions.is_empty() {
        let policy: std::sync::Arc<[(u64, vect_db::RegionPolicy)]> = view
            .regions
            .iter()
            .filter_map(|(&key, word)| {
                let p = vect_db::RegionPolicy::from_key(word)?;
                (p != vect_db::RegionPolicy::Auto)
                    .then_some((vect_project::annotation_va(key, base), p))
            })
            .collect();
        vect_db::set_region_policy(db, img, policy);
    }
    if view.seeds.is_empty() {
        return;
    }
    let vas: Vec<u64> =
        view.seeds.iter().map(|&key| vect_project::annotation_va(key, base)).collect();
    vect_db::set_user_seeds(db, img, std::sync::Arc::from(vas));
}
