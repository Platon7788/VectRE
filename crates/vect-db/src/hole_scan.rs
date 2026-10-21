//! F24 `hole_prologue`: поздние затравки обнаружения функций — начала по
//! строгому прологу в секциях кода, до которых обход не дошёл.

use vect_analysis::CodeSource;

use crate::queries::SeedSets;
use crate::{Db, ImageInput};

/// Байты образа как есть, любой длины (у [`crate::PageSource`] — не
/// длиннее инструкции).
struct WholeImage<'a>(&'a vect_image::Image);

impl CodeSource for WholeImage<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.0.bytes_at(addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.0.is_executable(addr)
    }
}

/// F24 `hole_prologue`: начала функций в исполняемых секциях модулей, где
/// затравки есть, но до функции не доходит ни один путь — её никто не
/// вызывает из найденного кода (у дампа — код, вызываемый только из чужих
/// модулей или по указателю, который вычислили во время работы). Признак
/// строгий ([`vect_analysis::hole_starts`]), каждый кандидат — семя с
/// проверкой кода. Секции, уже прочёсанные поиском без затравок (DUMP-SEED), и регионы
/// папки дампа вне модулей (RGN-2: точность важнее полноты) не трогаются;
/// адрес, который уже назвал другой источник, — не кандидат.
pub(crate) fn hole_scan(db: &dyn Db, img: ImageInput, sets: &SeedSets) -> Vec<u64> {
    let image = img.parsed(db);
    let mut known = sets.trusted();
    known.sort_unstable();
    let scanned = |s: &vect_image::Section| {
        let i = sets.scan.partition_point(|&a| a < s.start);
        sets.scan.get(i).is_some_and(|&a| a < s.end)
    };
    let in_module =
        |s: &vect_image::Section| image.modules().is_empty() || image.module_at(s.start).is_some();
    // Кусками по 64 КиБ из образа: страницы (`PageSource`) отдают не
    // больше одной инструкции. Патчи кандидат не видит, а проверка кода
    // обходом — видит (она идёт по страницам).
    let code = WholeImage(image);
    let mut out = Vec::new();
    for s in image.sections().iter().filter(|s| s.executable && s.start < s.end) {
        if scanned(s) || !in_module(s) {
            continue;
        }
        out.extend(
            vect_analysis::hole_starts(&code, image.bits(), s.start, s.end)
                .into_iter()
                .filter(|a| known.binary_search(a).is_err()),
        );
    }
    out.sort_unstable();
    out.dedup();
    out
}
