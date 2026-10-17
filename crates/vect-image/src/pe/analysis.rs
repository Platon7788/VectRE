//! Образ для анализов: источник кода и память оракула 2.

use std::borrow::Cow;

use super::{Image, Section};

/// Образ как источник кода для анализов.
///
/// Направление зависимости именно такое: `vect-image` знает про
/// `vect-analysis`, а не наоборот. Анализ не должен знать, что бывают форматы
/// образов, — иначе его нельзя будет прогнать на голом срезе в тесте.
impl vect_analysis::CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        Image::bytes_at(self, addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        Image::is_executable(self, addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        Image::is_read_only(self, addr, len)
    }

    /// Модуль по адресу ([`Image::module_at`]): у PE — сам образ, у дампа —
    /// модуль дампа, регион папки — `None`.
    fn module_of(&self, addr: u64) -> Option<u64> {
        self.module_at(addr).map(|m| m.base)
    }

    /// Только «read-only-ish»-секции — там живут vtable-ы и статические
    /// массивы указателей на функции (MSVC/Rust складывают их в `.rdata`,
    /// MinGW — туда же). `.data`/`.bss`/`.tls` из sweep исключены: там
    /// пишущий код и случайные биты дают ложные срабатывания на серединах
    /// функций (arrays-x86 corpus_gate `functions_match_the_pdb_on_every_corpus_binary`).
    fn data_ranges(&self) -> Vec<(u64, u64)> {
        self.sections
            .iter()
            .filter(|s| !s.executable && Self::is_pointer_bearing_section(&s.name))
            .map(|s| (s.start, s.end))
            .collect()
    }
}

impl Image {
    /// Имя секции — из тех, где обычно лежат `[fn]`-таблицы: `.rdata`
    /// (MSVC/Rust/MinGW), `.data.rel.ro` (Clang/LLD), `.rodata`
    /// (кросс-собранные). Плюс варианты с суффиксом (`$zz`, `$00`).
    fn is_pointer_bearing_section(name: &str) -> bool {
        name.starts_with(".rdata")
            || name.starts_with(".data.rel.ro")
            || name.starts_with(".rodata")
    }
}

/// Образ как память машины оракула 2: каждая секция — сегмент.
///
/// Правило записи — грубое, но честное: **исполняемые секции и `.rdata` —
/// read-only, всё остальное (`.data`, `.bss`, `.idata`, …) — записываемо**.
/// MSVC кладёт константы в `.rdata`, и запись туда — то, что процессор
/// отверг бы; секций с точными флагами `IMAGE_SCN_MEM_WRITE` образ наружу
/// не отдаёт, и до стадии, где это понадобится, имени хватает. Запись в
/// исполняемую секцию (самомодифицирующийся код) обе стороны оракула
/// отказывают одинаково — `read-only memory`; диагностика `SelfModifying`
/// — дело B3.
///
/// Секции идут по возрастанию адреса; секция, залезающая на предыдущую
/// или за конец образа, урезается — сегменты машины не пересекаются.
/// Заголовки PE (до первой секции) не отображаются.
impl From<&Image> for vect_analysis::oracle2::ImageMap {
    fn from(image: &Image) -> Self {
        let mut sections: Vec<&Section> = image.sections().iter().collect();
        sections.sort_by_key(|s| s.start);
        let mut segments = Vec::with_capacity(sections.len());
        let mut floor = 0u64;
        for s in sections {
            let start = s.start.max(floor);
            let end = s.end.min(image.end());
            if start >= end {
                continue;
            }
            // R4: секция дампа — ровно один захваченный регион rdex, секция PE
            // — внутри образа; оба читаются одним `bytes_at`. (IMG-8 резал
            // секцию дампа по регионам: до контракта R4 регион мог быть
            // другим.) `None` у дампа — нарушение контракта rdex: ловим в
            // debug здесь и только здесь — вход прошёл загрузчик rdex, а
            // `never_panics` карту из мутированного PE не строит.
            let Some(bytes) =
                usize::try_from(end - start).ok().and_then(|len| image.bytes_at(start, len))
            else {
                debug_assert!(
                    !image.is_dump(),
                    "section {:?} [{start:#x}, {end:#x}) is not one captured region",
                    s.name
                );
                floor = end;
                continue;
            };
            segments.push(vect_vir_interp::Segment {
                base: start,
                bytes: std::sync::Arc::from(bytes),
                writable: !s.executable && s.name != ".rdata",
            });
            floor = end;
        }
        vect_analysis::oracle2::ImageMap::from_segments(segments)
    }
}
