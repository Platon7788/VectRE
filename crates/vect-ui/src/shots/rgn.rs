//! Сцены RGN-1: маленькая папка дампа регионов (`snapshot_fixture`: модуль
//! корпуса x86 в раскладке памяти, регионы RW / RX / R) открыта одной
//! вкладкой «SNAP» — сегменты и паспорт в баннере, листинг региона и раздел
//! «Регионы папки» окна «Отладка» с подсказками дампера.

use anyhow::{Context, Result};

use super::Stage;

/// Модуль папки (32-битный, как процесс AdenLand).
const MODULE: &str = "calls-x86-Od.exe";

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    (
        "rgn-folder",
        "a dump folder opened by its manifest: one SNAP tab; segments — the module's sections, then the regions; the banner — the folder's passport and RGN0017",
    ),
    (
        "rgn-listing",
        "the dump folder's tab, the listing at its RW region: the region's bytes at their address",
    ),
    (
        "rgn-regions",
        "the dump folder's Debug window, «Folder regions»: protection, the dumper's category and hints (dim — hints, not facts), mapped",
    ),
];

impl Stage {
    /// Сцена RGN по имени; `None` — не этого модуля.
    pub(super) fn scene_rgn(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "rgn-folder" => self.rgn_folder(),
            "rgn-listing" => self.rgn_listing(),
            "rgn-regions" => self.rgn_regions(),
            _ => return None,
        })
    }

    /// Открыть папку (через манифест) без проекта; ответ — id вкладки.
    fn open_folder(&mut self) -> Result<u64> {
        let folder = self.work.join("calls.exe_dump_13-10-2026_10_00_00");
        // Папка уже открыта прошлой сценой — та же вкладка (DUP-1).
        if let Some(id) = self.app.shots_tab_of(&folder) {
            return Ok(id);
        }
        let manifest = crate::snapshot_fixture::write(&folder, &self.corpus.join(MODULE))
            .context("write the dump folder")?;
        let tabs = self.app.shots_tab_count();
        self.app.shots_open_loose(manifest);
        self.wait("the folder's tab opens", move |app| app.shots_tab_count() == tabs + 1)?;
        let id = self.app.shots_tab_of(&folder).context("the folder's tab")?;
        self.wait("the folder's probe", move |app| app.shots_offer_of(id))?;
        self.app.shots_offer_later();
        self.app.shots_activate(id);
        self.wait("the folder's tab is ready", move |app| app.shots_tab_ready(id))?;
        Ok(id)
    }

    fn rgn_folder(&mut self) -> Result<()> {
        let id = self.open_folder()?;
        self.app.shots_activate(id);
        self.settle(vec![])
    }

    fn rgn_listing(&mut self) -> Result<()> {
        let id = self.open_folder()?;
        self.app.shots_activate(id);
        self.app.listing_goto(crate::snapshot_fixture::REGION_RW + 0x100);
        self.settle(vec![])
    }

    fn rgn_regions(&mut self) -> Result<()> {
        let id = self.open_folder()?;
        self.app.shots_activate(id);
        self.wait("the folder's dump context", move |app| app.shots_has_dump_meta(id))?;
        self.app.shots_debug_section(id, 6);
        self.settle(vec![])
    }
}
