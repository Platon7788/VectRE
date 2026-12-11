//! Хаб для тестов приложения: поставить семплы в проект, раскрыть проект,
//! счётчики пересборок и чтений списков.

use std::path::{Path, PathBuf};

use super::ProjectModalState;
use super::model::{Op, Open, SampleMeta, Src, path_key};
use crate::i18n::Locale;

impl ProjectModalState {
    /// Отложить «добавить файлы в проект `to`», как диалог выбора файлов.
    pub fn stage_attach_for_test(&mut self, to: &Path, paths: Vec<PathBuf>) {
        paths.iter().for_each(|p| self.choose(p));
        let ops = paths
            .into_iter()
            .map(|p| Op::Attach {
                src: Src::File,
                meta: SampleMeta::of_path(p),
                to: to.to_path_buf(),
            })
            .collect();
        self.stage(Open::default(), Locale::En, ops);
    }

    /// Раскрыть проект в дереве (его список читается).
    pub fn expand_for_test(&mut self, project: &Path) {
        self.expanded.insert(path_key(project));
        self.expanded_gen += 1;
    }

    /// Сколько раз пересобраны строки.
    #[must_use]
    pub fn rebuilds_for_test(&self) -> u64 {
        self.rows_version
    }

    /// Сколько раз сменились прочитанные списки проектов.
    #[must_use]
    pub fn peeks_gen_for_test(&self) -> u64 {
        self.peeks_gen
    }
}

/// Пока план исполняется, ответы шагов не сбрасывают прочитанные списки
/// проектов: их перечитывает один раз конец плана.
#[test]
fn a_running_plan_forgets_peeks_once_at_its_end() {
    let mut hub = ProjectModalState::default();
    hub.exec_for_test(Vec::new());
    let before = hub.peeks_gen_for_test();
    hub.forget_peeks();
    hub.forget_peeks();
    assert_eq!(hub.peeks_gen_for_test(), before, "no reread while the plan runs");
    assert!(matches!(hub.exec_next(), Some(super::ExecNext::Done { .. })));
    assert_eq!(hub.peeks_gen_for_test(), before + 1, "one reread at the end");
}
