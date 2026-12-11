//! Добавление образов в проект: хеши — параллельно на рабочем потоке и его
//! помощниках, без открытого проекта; в писателя — одно чтение списка и одна
//! запись на все образы (одна фиксация на диск, а не по одной на файл).
//!
//! DUP-1: образец с тем же хешем уже записан в проекте (или раньше в той же
//! пачке) — второй записи нет, ответ — прежняя (`true`): две записи одного
//! образца дали бы две вкладки и два набора имён одного файла.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use vect_project::{ImageRecord, PreparedImage};

use super::ProjectSink;
use super::project_jobs::OpenRefusal;
use crate::view::ImageTab;

/// Сколько файлов хешируются разом: чтение диска, а не процессор, — больше
/// потоков только толкаются на одном диске.
const HASH_THREADS: usize = 4;

/// Ответ на один путь: вкладка записи и «уже была».
pub(super) type Added = Result<(ImageTab, bool), OpenRefusal>;

type Prepared = Result<PreparedImage, OpenRefusal>;

/// Добавить образ `image_path` в проект.
pub(super) fn add_image_to_project(
    io: &ProjectSink,
    project_path: &Path,
    image_path: &Path,
) -> Added {
    add_image_by(io, project_path, image_path, &vect_project::same_image_path)
}

/// Добавить образы `paths` в проект; ответы — в порядке `paths`.
/// `progress(готово, всего)` зовётся после хеша каждого файла.
pub(super) fn add_images_to_project(
    io: &ProjectSink,
    project_path: &Path,
    paths: &[PathBuf],
    progress: &dyn Fn(usize, usize),
) -> Vec<Added> {
    add_images_by(io, project_path, paths, &vect_project::same_image_path, progress)
}

/// [`add_image_to_project`] со сравнением путей `same`.
pub(super) fn add_image_by(
    io: &ProjectSink,
    project_path: &Path,
    image_path: &Path,
    same: &dyn Fn(&Path, &Path) -> bool,
) -> Added {
    let paths = [image_path.to_path_buf()];
    let mut out = add_images_by(io, project_path, &paths, same, &|_, _| {});
    out.pop().unwrap_or_else(|| Err(OpenRefusal::Failed("no answer for the image".into())))
}

/// [`add_images_to_project`] со сравнением путей `same`: оно может ждать
/// диск (отключённый сетевой диск — десятки секунд), поэтому идёт **без**
/// открытого проекта, а запись проверяет, что список образов с тех пор не
/// изменился (изменился — сверка заново с новым списком).
pub(super) fn add_images_by(
    io: &ProjectSink,
    project_path: &Path,
    paths: &[PathBuf],
    same: &dyn Fn(&Path, &Path) -> bool,
    progress: &dyn Fn(usize, usize),
) -> Vec<Added> {
    let mut out: Vec<Option<Added>> = paths.iter().map(|_| None).collect();
    let mut ready: Vec<(usize, PreparedImage)> = Vec::new();
    for (i, prepared) in prepare_all(paths, progress).into_iter().enumerate() {
        match prepared.and_then(|p| p.recordable().map(|()| p).map_err(OpenRefusal::from)) {
            Ok(p) => ready.push((i, p)),
            Err(refusal) => out[i] = Some(Err(refusal)),
        }
    }
    if let Err(err) = write_all(io, project_path, &mut ready, &mut out, same) {
        for (i, _) in &ready {
            out[*i] = Some(Err(OpenRefusal::Failed(err.clone())));
        }
    }
    out.into_iter()
        .map(|a| a.unwrap_or_else(|| Err(OpenRefusal::Failed("no answer for the image".into()))))
        .collect()
}

/// Сверить пути с записями проекта и записать `ready` одной записью; ответы
/// — в `out`. `Err` — чтение или запись проекта не удались (у всех, кто ещё
/// в `ready`).
fn write_all(
    io: &ProjectSink,
    project_path: &Path,
    ready: &mut Vec<(usize, PreparedImage)>,
    out: &mut [Option<Added>],
    same: &dyn Fn(&Path, &Path) -> bool,
) -> Result<(), String> {
    if ready.is_empty() {
        return Ok(());
    }
    let mut seen = io.read(project_path, |p| p.images())?;
    let (answers, records) = loop {
        // Пути — без открытого проекта: только у образцов, которых по хешу
        // ещё нет (у записанного путь не важен).
        let mut kept = Vec::with_capacity(ready.len());
        for (i, image) in ready.drain(..) {
            let known = seen.iter().any(|r| r.sha256 == image.sha256());
            let refusal = if known { None } else { refuse_other_answer(&image, &seen, same) };
            match refusal {
                Some(refusal) => out[i] = Some(Err(refusal.into())),
                None => kept.push((i, image)),
            }
        }
        *ready = kept;
        if ready.is_empty() {
            return Ok(());
        }
        let images: Vec<PreparedImage> = ready.iter().map(|(_, p)| p.clone()).collect();
        let checked = std::mem::take(&mut seen);
        let written = io.write(project_path, move |project| {
            let records = project.images()?;
            if records != checked {
                return Ok(Err(records));
            }
            let (fresh, answers) = plan_records(&images, &records);
            let new: Vec<PreparedImage> = fresh.iter().map(|&k| images[k].clone()).collect();
            let ids = project.add_prepared_many(&new)?;
            let answers = answers.into_iter().map(|a| a.resolve(&ids)).collect::<Vec<_>>();
            Ok(Ok((answers, project.images()?)))
        })?;
        match written {
            Ok(done) => break done,
            // Список поправил другой процесс — сверить новый.
            Err(changed) => seen = changed,
        }
    };
    for ((i, _), (id, existed)) in ready.drain(..).zip(answers) {
        out[i] = Some(tab_of(&records, id, existed));
    }
    Ok(())
}

/// Чем станет образ пачки: прежней записью проекта, новой записью (номер
/// `k`-й новой) или тем же, что более ранний образ пачки с тем же хешем.
enum Answer {
    Existing(u64),
    New(usize),
    SameAsNew(usize),
}

impl Answer {
    fn resolve(self, ids: &[u64]) -> (u64, bool) {
        match self {
            Self::Existing(id) => (id, true),
            Self::New(k) => (ids[k], false),
            Self::SameAsNew(k) => (ids[k], true),
        }
    }
}

/// Какие образы пачки записываются (индексы в `images`) и ответ каждого.
fn plan_records(images: &[PreparedImage], records: &[ImageRecord]) -> (Vec<usize>, Vec<Answer>) {
    let mut fresh: Vec<usize> = Vec::new();
    let answers = images
        .iter()
        .enumerate()
        .map(|(k, image)| {
            let sha = image.sha256();
            if let Some(r) = records.iter().find(|r| r.sha256 == sha) {
                Answer::Existing(r.id)
            } else if let Some(n) = fresh.iter().position(|&f| images[f].sha256() == sha) {
                Answer::SameAsNew(n)
            } else {
                fresh.push(k);
                Answer::New(fresh.len() - 1)
            }
        })
        .collect();
    (fresh, answers)
}

fn tab_of(records: &[ImageRecord], id: u64, existed: bool) -> Added {
    let rec = records
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| OpenRefusal::Failed(format!("image {id} missing after add")))?;
    tracing::info!(
        image_id = id,
        existed,
        path = %rec.path.display(),
        kind = rec.kind.as_str(),
        "sample added to project (metadata only; analysis locked)"
    );
    Ok((ImageTab::from_path_with_hash(id, &rec.path, rec.kind, rec.sha256), existed))
}

/// Хеши файлов `paths` — до [`HASH_THREADS`] разом; ответы — в порядке путей.
/// `progress` зовётся на этом потоке.
fn prepare_all(paths: &[PathBuf], progress: &dyn Fn(usize, usize)) -> Vec<Prepared> {
    let total = paths.len();
    let prepare = |path: &PathBuf| vect_project::prepare_image(path, None).map_err(Into::into);
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(HASH_THREADS)
        .min(total);
    if threads <= 1 {
        return paths
            .iter()
            .enumerate()
            .map(|(k, path)| {
                let r = prepare(path);
                progress(k + 1, total);
                r
            })
            .collect();
    }
    let mut out: Vec<Option<Prepared>> = paths.iter().map(|_| None).collect();
    let next = AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Prepared)>();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let next = &next;
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = paths.get(i) else { break };
                    if tx.send((i, prepare(path))).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (done, (i, r)) in rx.iter().enumerate() {
            out[i] = Some(r);
            progress(done + 1, total);
        }
    });
    out.into_iter()
        .map(|r| {
            r.unwrap_or_else(|| {
                Err(OpenRefusal::Failed(
                    "the image was not hashed (a hashing thread failed)".into(),
                ))
            })
        })
        .collect()
}

/// Запись проекта с тем же путём, но другим ответом, — отказ. Пути сверяются
/// только у записей, чей ответ другой: у PE и минидампов он один.
fn refuse_other_answer(
    prepared: &PreparedImage,
    records: &[ImageRecord],
    same: &dyn Fn(&Path, &Path) -> bool,
) -> Option<vect_project::Error> {
    for r in records {
        // NOMIGR-R2: та же папка дампа с другим ключом — не вторая запись.
        if let Err(other_key) = prepared.check_same_folder_key(r)
            && same(&r.path, prepared.path())
        {
            return Some(other_key);
        }
        // RGN-3: процесс держит один ответ на путь — тот же файл региона с
        // другим ответом в одном проекте переоткрывался бы чужим ответом.
        if let Some(region) = r.region
            && prepared.region() != Some(region)
            && same(&r.path, prepared.path())
        {
            return Some(vect_project::Error::NotAnImage(format!(
                "{}: the project already holds this region file as {} (#{}); remove it first",
                prepared.path().display(),
                region.to_text(),
                r.id
            )));
        }
    }
    None
}
