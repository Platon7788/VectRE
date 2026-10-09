//! Тесты обхода чанка (`chunk_build`): слот образа без воркера и сообщений.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use egui_listing::Line;
use vect_db::data_refs;
use vect_db::queries::functions as functions_of;

use super::Opened;
use super::chunk::{Code, build_chunk, crossing_insn, doc_sections};
use super::opened::open_slot;
use crate::listing_doc::{ChunkArrow, DocSection};

/// Слот образа для тестов обхода чанка (`chunk_build`): открыть файл,
/// досчитать discovery, собрать чанк — без воркера и сообщений.
#[cfg(test)]
pub(crate) struct ChunkProbe(Opened);

#[cfg(test)]
impl ChunkProbe {
    pub(crate) fn open(path: &Path) -> Self {
        Self(open_slot(path, None, Arc::from(Vec::<u64>::new())).expect("open the sample"))
    }

    /// Control for comparisons whose older scope deliberately had no symbols.
    pub(crate) fn open_without_pdb(path: &Path) -> Self {
        let missing = path.with_extension("vectre-no-pdb-control");
        assert!(!missing.exists(), "the no-symbol control needs an absent sidecar");
        Self(
            open_slot(path, Some(&missing), Arc::from(Vec::<u64>::new()))
                .expect("open the sample without symbols"),
        )
    }

    /// Discovery до конца и флаг D3 — как после `Msg::Functions`.
    pub(crate) fn finish_discovery(&self) -> Vec<u64> {
        let funcs = functions_of(&self.0.db, self.0.img).clone();
        self.0.functions_final.store(true, Ordering::Relaxed);
        self.0.facts.mark_ready();
        funcs
    }

    pub(crate) fn sections(&self) -> Vec<DocSection> {
        doc_sections(self.0.img.parsed(&self.0.db))
    }

    /// Чанк с сырыми именами (`NameDisplay::Mangled`): тесты раскладки
    /// сверяют символы rdex как есть.
    pub(crate) fn chunk(&self, key: u64) -> (Vec<Line>, Vec<ChunkArrow>) {
        self.chunk_shown(key, vect_db::NameDisplay::Mangled)
    }

    /// Чанк в режиме имён `mode` (LST-1).
    pub(crate) fn chunk_shown(
        &self,
        key: u64,
        mode: vect_db::NameDisplay,
    ) -> (Vec<Line>, Vec<ChunkArrow>) {
        build_chunk(&self.0, key, &Arc::default(), &BTreeMap::new(), mode, Default::default())
    }

    /// Свёрнутые имена функций образа (PDB, экспорт, rdex; без overlay
    /// проекта) — та же карта, что GUI передаёт чанку из `names_arc`: строки
    /// функций GUI — `fold_names` (`names_parity_test`). Звать после
    /// [`Self::finish_discovery`].
    pub(crate) fn folded_names(&self) -> Arc<BTreeMap<u64, String>> {
        let found = functions_of(&self.0.db, self.0.img);
        Arc::new(vect_db::fold_names(&self.0.db, self.0.img, found, &BTreeMap::new()))
    }

    /// Чанк в режиме имён `mode` с картой имён функций `names`, как в GUI
    /// (CS-0: ворота имён без неё меряли листинг без имён).
    pub(crate) fn chunk_named(
        &self,
        key: u64,
        mode: vect_db::NameDisplay,
        names: &Arc<BTreeMap<u64, String>>,
    ) -> (Vec<Line>, Vec<ChunkArrow>) {
        build_chunk(&self.0, key, names, &BTreeMap::new(), mode, Default::default())
    }

    /// Чанк с видом листинга `look` (LST-2: имена кадра, предел XREF).
    pub(crate) fn chunk_look(
        &self,
        key: u64,
        look: crate::listing_look::ListingLook,
    ) -> (Vec<Line>, Vec<ChunkArrow>) {
        let mode = vect_db::NameDisplay::Mangled;
        build_chunk(&self.0, key, &Arc::default(), &BTreeMap::new(), mode, look)
    }

    /// Структуры rdex модуля адреса: `(начало, вид, символ)`.
    pub(crate) fn layout_at(&self, addr: u64) -> Vec<(u64, vect_db::LayoutKind, String)> {
        vect_db::layout_near(&self.0.db, self.0.img, addr).map_or_else(Vec::new, |l| {
            l.all().iter().map(|x| (x.start, x.kind, x.symbol.clone())).collect()
        })
    }

    /// `UNWIND_INFO` образа.
    pub(crate) fn unwind_infos(&self) -> Vec<u64> {
        vect_db::unwind_infos(&self.0.db, self.0.img).clone()
    }

    /// Инструкция CFG на границе чанков (`crossing_insn`).
    pub(crate) fn crossing(&self, boundary: u64) -> Option<(u64, u64)> {
        let funcs = functions_of(&self.0.db, self.0.img);
        crossing_insn(&Code::of(&self.0, true), funcs, boundary)
    }

    /// База и образ слота (LST-3: доказательства по байтам при сверке с IDA).
    pub(crate) fn db_img(&self) -> (&vect_db::Database, vect_db::ImageInput) {
        (&self.0.db, self.0.img)
    }

    /// Число ссылок кода на данные (`data_refs`: CFG всех функций).
    pub(crate) fn code_refs(&self) -> usize {
        data_refs(&self.0.db, self.0.img).all().len()
    }

    /// Число слотов-указателей по релокациям и ссылок «данные → данные».
    pub(crate) fn pointer_counts(&self) -> (usize, usize) {
        (
            vect_db::pointer_relocations(&self.0.db, self.0.img).sites.len(),
            vect_db::data_pointer_refs(&self.0.db, self.0.img).all().len(),
        )
    }
}
