//! MEM-1b: области кода образа и решения пользователя о них (дизайн
//! 2026-10-05 §2.7e): правдоподобие (`vect_db::region_plausibility`) для
//! окна «Диагностики» и полосы листинга, и смена решения
//! (`auto | include | exclude`) — вход базы слота барьером записи и, если
//! вкладка в проекте, строка `.vectre` (до SCR-1 знание хранит проект).

use std::path::PathBuf;
use std::sync::Arc;

use vect_db::{RegionPolicy, RegionVerdict};

use super::opened::slot_for;
use super::project_jobs::file_image_id;
use super::slots::Slots;
use super::{Msg, Opened, ProjectSink};

/// Решения из проекта (ключ — `vect_project::annotation_key` начала) — входом базы при открытии
/// слота. Незнакомое слово — `auto` (пропускается).
pub(super) fn policy_from_project(
    rows: &std::collections::BTreeMap<u64, String>,
    base: u64,
) -> Arc<[(u64, RegionPolicy)]> {
    rows.iter()
        .filter_map(|(&key, word)| {
            let p = RegionPolicy::from_key(word)?;
            (p != RegionPolicy::Auto).then_some((vect_project::annotation_va(key, base), p))
        })
        .collect()
}

/// [`super::Job::Regions`]: области образа и решения (ждёт факты образа,
/// если их ещё нет: CFG всех функций).
pub(super) fn regions(slot: &Opened) -> Arc<[RegionVerdict]> {
    Arc::clone(vect_db::region_plausibility(&slot.db, slot.img))
}

/// [`super::Job::SetRegionPolicy`]: записать решение об области `start` —
/// в проект (если вкладка в нём), затем во вход базы барьером; прогретые
/// сигнатуры забыты (их ответ зависит от решения).
pub(super) fn set_policy(
    opened: &Slots,
    io: &ProjectSink,
    epoch: u64,
    image_id: u64,
    start: u64,
    policy: RegionPolicy,
    project: Option<PathBuf>,
) -> Msg {
    let reply = |result| Msg::RegionPolicySet { image_id, result };
    // База — с клоном слота, отпущенным до барьера (он ждал бы его).
    let Some(base) = slot_for(opened, image_id, epoch).map(|slot| slot.img.parsed(&slot.db).base())
    else {
        return reply(Err("image is not loaded".into()));
    };
    if let Some(project) = project {
        let key = vect_project::annotation_key(start, base);
        let word = policy.key();
        if let Err(err) = io.write(&project, move |p| {
            p.set_region_policy(file_image_id(p, image_id)?, key, word).map(drop)
        }) {
            return reply(Err(err));
        }
    }
    let written = opened.write(image_id, epoch, |slot| {
        let mut all: Vec<(u64, RegionPolicy)> =
            slot.img.region_policy(&slot.db).iter().copied().filter(|(a, _)| *a != start).collect();
        if policy != RegionPolicy::Auto {
            all.push((start, policy));
        }
        all.sort_unstable_by_key(|(a, _)| *a);
        vect_db::set_region_policy(&mut slot.db, slot.img, all.into());
        slot.sig_ready.clear();
    });
    reply(written.ok_or_else(|| "image is not loaded".to_owned()))
}
