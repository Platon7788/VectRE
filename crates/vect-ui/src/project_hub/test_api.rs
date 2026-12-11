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
