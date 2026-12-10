//! MEM-1b: задания пула под сторожем памяти процесса
//! (`vect_perf::governor`, дизайн 2026-10-05 §2.7f): у каждого задания
//! анализа — корень (что и где считается) и свой флаг отмены
//! ([`super::queue::JobFlag`]); на срыве сторож поднимает флаг задания с
//! наибольшим ростом памяти, запрос раскручивается отменой, и задание
//! отвечает отказом `memory_ceiling` с числами — процесс жив, UI показывает
//! причину ([`Msg::MemoryRefusal`]). Автоматическая работа (автоанализ,
//! прогрев, факты образа) с корнем, уже срывавшимся, отказывает сразу;
//! действие пользователя (клик, чанк, поиск, открытие) — явный повтор.

use super::slots::Slots;
use super::{Job, Msg};

/// Корень задания для сторожа и `true`, если это действие пользователя
/// (явный повтор сорвавшегося корня). `None` — не анализ (запись seed'ов,
/// закрытие, проект, хеш файла): сторожем не останавливается.
pub(super) fn job_root(job: &Job, slots: &Slots) -> Option<(String, bool)> {
    let name = |id: u64| slots.name_of(id).unwrap_or_else(|| format!("image {id}"));
    let (what, image, user) = match job {
        Job::LoadFunctions { image_id, .. } => ("discovery".to_owned(), *image_id, true),
        Job::Snapshot { image_id, addr, light: true, .. } => {
            (format!("autoanalysis of {addr:#x}"), *image_id, false)
        }
        Job::Snapshot { image_id, addr, .. } => {
            (format!("decompile of {addr:#x}"), *image_id, true)
        }
        Job::ListingChunk { image_id, key, .. } => {
            (format!("listing at {key:#x}"), *image_id, true)
        }
        Job::Xrefs { image_id, addr, .. } => (format!("xrefs of {addr:#x}"), *image_id, true),
        Job::Search { image_id, .. } => ("search".to_owned(), *image_id, true),
        Job::LoadCatalog { image_id, .. } => ("catalog".to_owned(), *image_id, true),
        Job::LoadStrings { image_id } => ("strings".to_owned(), *image_id, true),
        Job::LoadVtables { image_id, .. } => ("vftables".to_owned(), *image_id, true),
        Job::StringXrefs { image_id, .. } => ("string xrefs".to_owned(), *image_id, false),
        Job::DataNames { image_id } => ("data names".to_owned(), *image_id, false),
        Job::Diagnostics { image_id } => ("diagnostics".to_owned(), *image_id, true),
        Job::Triage { image_id } => ("file triage".to_owned(), *image_id, true),
        Job::WarmSignatures { image_id, .. } => ("signature warm-up".to_owned(), *image_id, false),
        Job::ImageFacts { image_id } => ("image facts".to_owned(), *image_id, false),
        Job::Regions { image_id } => ("code regions".to_owned(), *image_id, false),
        Job::RefreshFunctions { image_id } => ("function list".to_owned(), *image_id, false),
        Job::ProbeSample { image_id, .. } => ("sample probe".to_owned(), *image_id, true),
        _ => return None,
    };
    Some((format!("{what} in {}", name(image)), user))
}

/// Ответ-отказ сторожа для UI: тост с причиной (сам ответ задания несёт её
/// в своём тексте ошибки).
pub(super) fn refusal_msg(refusal: &vect_perf::governor::Refusal) -> Msg {
    Msg::MemoryRefusal { text: refusal.to_string() }
}
