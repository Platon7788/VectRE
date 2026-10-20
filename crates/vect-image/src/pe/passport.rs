//! Затравки паспорта дампера в образе ([`crate::snapshot::passport`]):
//! семена загрузчика и диагностика-объяснение.

use std::path::Path;

use super::Image;
use crate::seeds::{SeedEntry, SeedKind, merge_seeds};
use crate::snapshot::passport::{Passport, collect, of_module_file};

impl Image {
    /// Добавить затравки паспорта к семенам образа. Адрес, который уже
    /// назвала таблица загрузчика PE, остаётся за ней.
    pub(super) fn with_passport(mut self, passport: Option<Passport>) -> Self {
        if let Some(p) = passport {
            self.seeds.extra = merge_seeds(std::mem::take(&mut self.seeds.extra), p.seeds);
            self.diagnostics.push(p.note);
        }
        self
    }

    /// [`with_passport`](Self::with_passport) для образа папки дампа:
    /// затравки снимка (`seeds`) — только по адресам его кода; и первый байт
    /// каждого исполняемого региона (RGN-2, [`SeedKind::RegionStart`]).
    pub(super) fn with_folder_passport(self, seeds: Vec<SeedEntry>) -> Self {
        let passport = collect(seeds, &|a| self.is_executable(a), "dump folder");
        self.with_passport(passport).with_region_starts()
    }

    /// Семена [`SeedKind::RegionStart`]: база каждого отображённого региона
    /// папки, которая — код (`is_executable`: исполняемый и не
    /// отображённая секция файла), и строка-объяснение.
    fn with_region_starts(mut self) -> Self {
        let regions = self.dump_meta.as_ref().and_then(|m| m.snapshot.as_deref());
        let starts: Vec<SeedEntry> = regions
            .into_iter()
            .flat_map(|info| &info.regions)
            // Строка карты памяти под модулем (v2 `type: image`) — байты
            // модуля, не регион: их затравки — его таблицы.
            .filter(|r| {
                r.mapped > 0
                    && self.is_executable(r.base)
                    && !self.modules.iter().any(|m| m.base <= r.base && r.base < m.base + m.size)
            })
            .map(|r| SeedEntry { addr: r.base, kind: SeedKind::RegionStart })
            .collect();
        if starts.is_empty() {
            return self;
        }
        let note = format!(
            "dump folder: the first byte of {} executable region(s) seeded as a function start \
             where it reads as code",
            starts.len()
        );
        self.seeds.extra = merge_seeds(std::mem::take(&mut self.seeds.extra), starts);
        self.diagnostics.push(note);
        self
    }

    /// [`with_passport`](Self::with_passport) для PE-файла `path`, если он
    /// — модуль папки дампа с той же базой.
    pub(super) fn with_module_passport(self, path: &Path) -> Self {
        let passport = self.modules.first().and_then(|m| of_module_file(path, m.base, m.size));
        self.with_passport(passport)
    }
}
