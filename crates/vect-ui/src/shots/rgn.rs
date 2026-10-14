//! Сцены RGN-1: маленькая папка дампа регионов (`snapshot_fixture`: модуль
//! корпуса x86 в раскладке памяти, регионы RW / RX / R) открыта одной
//! вкладкой «SNAP» — сегменты и паспорт в баннере, листинг региона и раздел
//! «Регионы папки» окна «Отладка» с подсказками дампера.
//!
//! Сцены RGN-3: один файл сырого региона — по имени дампера (вкладка «RGN»,
//! паспорт региона в баннере, тост «Открыть папку дампа», листинг кода по
//! базе) и без имени (вопрос «база и разрядность», вкладка после ответа).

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
    (
        "rgn3-region",
        "one raw region file named by the dumper, inside a dump folder: an RGN tab, the region's passport in the banner, the toast «Открыть папку дампа»",
    ),
    (
        "rgn3-listing",
        "the raw region's listing at its base: code at the address from the file name, the two functions found from the region start",
    ),
    (
        "rgn3-ask",
        "a raw .bin without the dumper's name: the decision modal «База и разрядность» with a typed base",
    ),
    ("rgn3-answered", "the same .bin after «Открыть»: its tab at the answered base"),
];

/// Сцены, снимок которых — открытый вопрос (модалка — не утечка).
pub(super) fn wants_modal(name: &str) -> bool {
    name == "rgn3-ask"
}

/// RGN-3: база региона по имени.
const REGION_BASE: u64 = 0x06CD_0000;
/// RGN-3: база, которую «пользователь» отвечает на вопрос.
const ANSWER_BASE: &str = "10000000";

impl Stage {
    /// Сцена RGN по имени; `None` — не этого модуля.
    pub(super) fn scene_rgn(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "rgn-folder" => self.rgn_folder(),
            "rgn-listing" => self.rgn_listing(),
            "rgn-regions" => self.rgn_regions(),
            "rgn3-region" => self.rgn3_region(),
            "rgn3-listing" => self.rgn3_listing(),
            "rgn3-ask" => self.rgn3_ask(),
            "rgn3-answered" => self.rgn3_answered(),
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

    /// RGN-3: файл региона с именем дампера в маленькой папке дампа;
    /// ответ — id вкладки.
    fn open_named_region(&mut self) -> Result<u64> {
        let path = self.named_region();
        let folder = path.parent().context("the region's folder")?.to_path_buf();
        if let Some(id) = self.app.shots_tab_of(&path) {
            return Ok(id);
        }
        std::fs::create_dir_all(&folder)?;
        std::fs::write(
            folder.join(vect_image::MANIFEST_NAME),
            br#"{"schema_version":1,"process":{"name":"app.exe","bitness":32},"sidecars":[]}"#,
        )?;
        std::fs::write(&path, vect_image::test_input::region_code32())?;
        let tabs = self.app.shots_tab_count();
        self.app.shots_open_loose(path.clone());
        self.wait("the region's tab opens", move |app| app.shots_tab_count() == tabs + 1)?;
        let id = self.app.shots_tab_of(&path).context("the region's tab")?;
        self.wait("the region's probe", move |app| app.shots_offer_of(id))?;
        self.app.shots_offer_later();
        self.app.shots_activate(id);
        self.wait("the region's tab is ready", move |app| app.shots_tab_ready(id))?;
        Ok(id)
    }

    /// RGN-3: путь файла региона с именем дампера (в папке дампа).
    fn named_region(&self) -> std::path::PathBuf {
        self.work
            .join("app.exe_dump_14-10-2026_10_00_00")
            .join(format!("region_{REGION_BASE:016X}_00001000_RX.bin"))
    }

    fn rgn3_region(&mut self) -> Result<()> {
        self.app.shots_clear_toasts();
        let fresh = self.app.shots_tab_of(&self.named_region()).is_none();
        let id = self.open_named_region()?;
        if fresh && self.app.shots_toast_count() == 0 {
            anyhow::bail!("no toast offers the dump folder");
        }
        self.app.shots_activate(id);
        self.settle(vec![])
    }

    fn rgn3_listing(&mut self) -> Result<()> {
        let id = self.open_named_region()?;
        self.app.shots_activate(id);
        self.app.listing_goto(REGION_BASE + vect_image::test_input::REGION_CALLEE);
        self.settle(vec![])
    }

    /// Файл без имени дампера открыт, вопрос задан, база набрана.
    fn ask_fragment(&mut self) -> Result<std::path::PathBuf> {
        let path = self.work.join("fragment.bin");
        std::fs::write(&path, vect_image::test_input::region_code32())?;
        vect_image::forget_region(&path);
        self.app.shots_open_loose(path.clone());
        self.wait("the base and bitness question", |app| app.shots_region_asked())?;
        self.app.shots_region_type_base(ANSWER_BASE);
        Ok(path)
    }

    fn rgn3_ask(&mut self) -> Result<()> {
        self.ask_fragment()?;
        self.settle(vec![])
    }

    fn rgn3_answered(&mut self) -> Result<()> {
        let path = self.ask_fragment()?;
        let tabs = self.app.shots_tab_count();
        self.app.shots_region_answer();
        self.wait("the answered region's tab", move |app| app.shots_tab_count() == tabs + 1)?;
        let id = self.app.shots_tab_of(&path).context("the answered region's tab")?;
        self.wait("its probe", move |app| app.shots_offer_of(id))?;
        self.app.shots_offer_later();
        self.app.shots_activate(id);
        self.wait("its tab is ready", move |app| app.shots_tab_ready(id))?;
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
