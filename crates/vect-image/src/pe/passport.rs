//! Затравки паспорта дампера в образе ([`crate::snapshot::passport`]):
//! семена загрузчика и диагностика-объяснение.

use std::path::Path;

use super::Image;
use crate::seeds::merge_seeds;
use crate::snapshot::passport::{Passport, of_folder, of_module_file};

impl Image {
    /// Добавить затравки паспорта к семенам образа. Адрес, который уже
    /// назвала таблица загрузчика PE, остаётся за ней.
    pub(super) fn with_passport(mut self, passport: Option<Passport>) -> Self {
        if let Some(p) = passport {
            self.seeds = merge_seeds(std::mem::take(&mut self.seeds), p.seeds);
            self.diagnostics.push(p.note);
        }
        self
    }

    /// [`with_passport`](Self::with_passport) для образа папки дампа
    /// `path`: семена — только по адресам его кода.
    pub(super) fn with_folder_passport(self, path: &Path) -> Self {
        let passport = of_folder(path, &|a| self.is_executable(a));
        self.with_passport(passport)
    }

    /// [`with_passport`](Self::with_passport) для PE-файла `path`, если он
    /// — модуль папки дампа с той же базой.
    pub(super) fn with_module_passport(self, path: &Path) -> Self {
        let passport = self.modules.first().and_then(|m| of_module_file(path, m.base, m.size));
        self.with_passport(passport)
    }
}
