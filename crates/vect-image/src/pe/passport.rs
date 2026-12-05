//! Затравки паспорта дампера в образе ([`crate::snapshot::passport`]):
//! семена загрузчика и диагностика-объяснение.

use std::path::Path;

use super::Image;
use crate::seeds::{SeedEntry, SeedKind, merge_seeds};
use crate::snapshot::neighbours::Neighbours;
use crate::snapshot::passport::{FolderRead, Passport, collect, of_module_file};
use crate::snapshot::{MANIFEST_NAME, has_manifest};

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
    ///
    /// F24: лениво — папку открывает rdex (манифест, страница заголовков,
    /// файлы кусков: на папке AdenLand ~0,17 с), а нужны затравки только
    /// обходу; переоткрытие с кэшем анализа их не ждёт. При открытии
    /// запоминается лишь путь и манифест рядом ([`Self::module_passport_manifest`]
    /// — для ключа кэша); затравки и строка о них — с первым вопросом о
    /// семенах ([`Self::seed_entries_with`], строка — в
    /// [`Self::seed_diagnostics_with`]).
    pub(super) fn with_module_passport(mut self, path: &Path) -> Self {
        let in_folder = path.parent().is_some_and(has_manifest);
        if in_folder && let Some(m) = self.modules.first() {
            self.seeds.module_file = Some((path.to_path_buf(), m.base, m.size));
        }
        self
    }

    /// Манифест папки дампа рядом с PE-файлом образа, чьи затравки паспорта
    /// читаются лениво; `None` — файл не из папки дампа. Ключ кэша анализа
    /// учитывает его байты вместо самих затравок.
    #[must_use]
    pub fn module_passport_manifest(&self) -> Option<std::path::PathBuf> {
        let (path, _, _) = self.seeds.module_file.as_ref()?;
        Some(path.parent()?.join(MANIFEST_NAME))
    }

    /// Затравки паспорта PE-файла из папки дампа (ленивое чтение).
    pub(super) fn module_passport(&self) -> Option<&Passport> {
        self.module_folder()?.passport.as_ref()
    }

    /// N1: the other modules of the dump folder this PE file was taken from
    /// ([`Neighbours`]), read with the passport's one open of the folder, at
    /// the first question. Empty for any other image: a PE file without a
    /// dump manifest beside it, or one the manifest does not list at its base.
    pub fn neighbours(&self) -> &Neighbours {
        static NONE: std::sync::OnceLock<Neighbours> = std::sync::OnceLock::new();
        match self.module_folder() {
            Some(f) => &f.neighbours,
            None => NONE.get_or_init(Neighbours::default),
        }
    }

    fn module_folder(&self) -> Option<&FolderRead> {
        let (path, base, size) = self.seeds.module_file.as_ref()?;
        let bits = self.bits();
        Some(self.seeds.folder.get_or_init(|| of_module_file(path, *base, *size, bits)))
    }
}
