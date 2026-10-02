//! Модель навигатора (IDA-like map): адресное пространство образа, разложенное
//! по секциям на пиксельные полосы, и статус каждой пиксельной колонки.
//!
//! Чистые функции без egui: раскладку и агрегацию можно проверить без окна.
//! Инвариант раскладки — **ничего не выходит за `width`**: полоса, уехавшая
//! за край формы, была багом, который этот модуль закрывает.

use crate::analysis::MapStatus;

/// Секция, как её видит навигатор: имя и `[start, end)` в адресах образа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavSection {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

/// Полоса одной секции: пиксельные колонки `[x0, x1)` внутри навигатора.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    /// Индекс в исходном срезе секций.
    pub section: usize,
    pub x0: u32,
    pub x1: u32,
}

/// Меньше этого секция не бывает, пока хватает ширины: иначе `.text` рядом
/// с гигантской упакованной секцией схлопнулся бы в ноль.
pub const MIN_BAND_PX: u32 = 24;
/// Разделитель между полосами — «деление» навигатора.
pub const DIVIDER_PX: u32 = 1;

/// Колонки `[x0, x1)` каждой секции `sorted` (по возрастанию адреса, без
/// пустых) и есть ли между полосами разделители.
///
/// Пока каждой секции хватает пикселя и разделителя — ширина ∝ размеру, но
/// не меньше [`MIN_BAND_PX`] (если влезает), между полосами [`DIVIDER_PX`];
/// у каждой полосы ≥ 1 колонки. RV-H H4 (13): иначе (у дампа регионов
/// больше, чем пикселей) — без разделителей, поровну: секция получает
/// `width / n` колонки, у части секций своей колонки нет (`x0 == x1`) —
/// они делят колонку с соседями, и их функции красят её. Прежде разделители
/// съедали всю ширину, полос не оставалось ни одной, и навигатор дампа был
/// пуст.
fn layout_spans(sorted: &[NavSection], width: u32) -> (Vec<(u32, u32)>, bool) {
    let n = sorted.len() as u32;
    if n == 0 || width == 0 {
        return (Vec::new(), false);
    }
    let dividers = DIVIDER_PX * (n - 1);
    if n.saturating_add(dividers) > width {
        let spans = (0..u64::from(n))
            .map(|k| {
                let x0 = (k * u64::from(width) / u64::from(n)) as u32;
                let x1 = ((k + 1) * u64::from(width) / u64::from(n)) as u32;
                (x0, x1)
            })
            .collect();
        return (spans, false);
    }
    let available = width - dividers;
    let total: f64 = sorted.iter().map(|s| (s.end - s.start) as f64).sum();
    // Пока ширины хватает на минимумы — минимум каждому, остаток по размеру;
    // иначе — поровну (не меньше пикселя: `available >= n`).
    let floor =
        if available >= MIN_BAND_PX * n { MIN_BAND_PX as f64 } else { available as f64 / n as f64 };
    let spare = (available as f64 - floor * n as f64).max(0.0);
    let mut spans = Vec::with_capacity(sorted.len());
    let mut cum = 0.0f64;
    let mut x0 = 0u32;
    for (k, s) in sorted.iter().enumerate() {
        let size = (s.end - s.start) as f64;
        cum += floor + if total > 0.0 { spare * size / total } else { 0.0 };
        // Конец полосы — от накопленной суммы, не от округлённой ширины: так
        // ошибки округления не копятся, и последняя полоса кончается ровно на
        // `available` (+ разделители).
        let x1 = (cum.round() as u32).min(available) + DIVIDER_PX * k as u32;
        let x1 = x1.max(x0).min(width);
        spans.push((x0, x1));
        x0 = (x1 + DIVIDER_PX).min(width);
    }
    (spans, true)
}

/// Разложить секции по `width` пикселям ([`layout_spans`]): полосы по
/// возрастанию адреса, `section` — индекс во **входном** срезе. Пустые
/// секции (`end <= start`) и секции без своей колонки полос не получают.
/// Последняя полоса кончается не позже `width` — всегда.
#[cfg(test)]
pub fn layout_bands(sections: &[NavSection], width: u32) -> Vec<Band> {
    let mut order: Vec<usize> =
        (0..sections.len()).filter(|&i| sections[i].end > sections[i].start).collect();
    order.sort_by_key(|&i| sections[i].start);
    let sorted: Vec<NavSection> = order.iter().map(|&i| sections[i].clone()).collect();
    let (spans, _) = layout_spans(&sorted, width);
    order
        .iter()
        .zip(spans)
        .filter(|(_, (x0, x1))| x1 > x0)
        .map(|(&section, (x0, x1))| Band { section, x0, x1 })
        .collect()
}

/// Навигатор фиксированной ширины: полосы секций и отображение
/// колонка ↔ адрес. Пересчитывается только при смене ширины или секций.
#[derive(Debug, Clone)]
pub struct NavMap {
    /// По возрастанию адреса, без пустых.
    sections: Vec<NavSection>,
    /// Колонки `[x0, x1)` секции `i` (у секции без своей колонки
    /// `x0 == x1` — колонка соседа, в которую она попадает).
    spans: Vec<(u32, u32)>,
    /// Полосы — секции со своими колонками; `section` — индекс в `sections`.
    bands: Vec<Band>,
    width: u32,
    dividers: bool,
}

impl NavMap {
    pub fn new(mut sections: Vec<NavSection>, width: u32) -> Self {
        sections.retain(|s| s.end > s.start);
        sections.sort_by_key(|s| s.start);
        let (spans, dividers) = layout_spans(&sections, width);
        let bands = spans
            .iter()
            .enumerate()
            .filter(|(_, (x0, x1))| x1 > x0)
            .map(|(section, &(x0, x1))| Band { section, x0, x1 })
            .collect();
        Self { sections, spans, bands, width, dividers }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn bands(&self) -> &[Band] {
        &self.bands
    }

    /// Рисовать ли разделители между полосами: у плотного навигатора (секций
    /// больше, чем пикселей) их нет — каждая колонка была бы разделителем.
    pub fn dividers(&self) -> bool {
        self.dividers
    }

    /// Секции навигатора по возрастанию адреса (пустые выброшены) — к ним
    /// относится `Band.section`. Нужен рисующему коду, чтобы связать полосу
    /// с именем/диапазоном и, например, покрасить упакованные секции
    /// (`MapStatus::Packed`) поверх статусов функций.
    pub fn sections(&self) -> &[NavSection] {
        &self.sections
    }

    /// Колонка, в которую попадает адрес, или `None` вне всех секций.
    /// RV-H H4 (13): секция — двоичным поиском (прежде перебор полос на
    /// каждую функцию: O(функций × полос) на пересборку).
    pub fn column_of(&self, addr: u64) -> Option<u32> {
        if self.width == 0 {
            return None;
        }
        let i = self.sections.partition_point(|s| s.start <= addr).checked_sub(1)?;
        let s = &self.sections[i];
        if addr >= s.end {
            return None;
        }
        let (x0, x1) = self.spans[i];
        if x1 <= x0 {
            // Своей колонки нет — колонка соседа, в которую секция попала.
            return Some(x0.min(self.width - 1));
        }
        let px = u128::from(x1 - x0);
        let off = u128::from(addr - s.start);
        let len = u128::from(s.end - s.start);
        let col = u128::from(x0) + off * px / len;
        let col = (col as u32).min(x1 - 1).max(x0);
        // Инвариант модуля: колонка всегда внутри `[0, width)`.
        (col < self.width).then_some(col)
    }

    /// Имя секции и первый адрес диапазона колонки `x`, или `None`, если
    /// колонка — разделитель или за последней полосой.
    pub fn addr_at(&self, x: u32) -> Option<(&str, u64)> {
        let b = self.bands.partition_point(|b| b.x0 <= x).checked_sub(1)?;
        let band = self.bands[b];
        if x >= band.x1 {
            return None;
        }
        let s = &self.sections[band.section];
        let px = u128::from((band.x1 - band.x0).max(1));
        let len = u128::from(s.end - s.start);
        let addr = u128::from(s.start) + u128::from(x - band.x0) * len / px;
        Some((s.name.as_str(), addr as u64))
    }

    /// Статус каждой колонки: худший среди функций, начинающихся в ней
    /// (`Loading` > `Failed` > `Unknown` > `Ready`); без функций — `Empty`.
    pub fn column_statuses(
        &self,
        functions: impl Iterator<Item = (u64, MapStatus)>,
    ) -> Vec<MapStatus> {
        let mut out = vec![MapStatus::Empty; self.width as usize];
        for (addr, status) in functions {
            let Some(slot) = self.column_of(addr).and_then(|col| out.get_mut(col as usize)) else {
                continue;
            };
            *slot = worst(*slot, status);
        }
        out
    }
}

/// По какому ключу навигатор считается заново: другой образ, другая ширина,
/// другие секции или изменившаяся карта снимков
/// (`ViewState::image_map_version`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavKey {
    pub image_id: u64,
    pub width: u32,
    pub version: u64,
    /// RV-H H4 (13): отпечаток секций ([`sections_fingerprint`]) — секции
    /// копируются в навигатор только при пересборке, не каждый кадр.
    pub sections: u64,
}

/// Отпечаток списка секций для [`NavKey`]: число, начало первой, конец
/// последней — секции образа приходят пробой один раз; другой список с
/// теми же тремя числами у того же образа не бывает.
#[must_use]
pub fn sections_fingerprint(len: usize, first_start: u64, last_end: u64) -> u64 {
    (len as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ first_start.rotate_left(17)
        ^ last_end.rotate_left(41)
}

/// Готовый навигатор: раскладка, статус каждой колонки и, для
/// [`MapStatus::Suspicious`] колонок, бит-OR масок
/// [`crate::view::SuspiciousKind`] (opaque / flatten / vm / …). Нулевая
/// маска — не-Suspicious колонка; hover-подсказка её не показывает.
#[derive(Debug, Clone)]
pub struct NavEntry {
    pub map: NavMap,
    pub statuses: Vec<MapStatus>,
    pub suspicious_kinds: Vec<u8>,
}

/// Что возвращает build-замыкание в [`NavCache::get_or_build`]: статусы
/// и параллельно масок Suspicious-kind'ов по каждой колонке.
pub type StatusesWithKinds = (Vec<MapStatus>, Vec<u8>);

/// Кэш на один текущий образ. Раньше статусы 50k функций пересчитывались
/// на каждый кадр — это и была «нагрузка от мыши».
#[derive(Debug, Default)]
pub struct NavCache {
    key: Option<NavKey>,
    entry: Option<NavEntry>,
    built_at: Option<std::time::Instant>,
}

/// UI-V-7: не чаще этого навигатор пересобирается от новых снимков того же
/// образа той же ширины — автоанализ бампает версию на каждый снимок.
pub const NAV_REBUILD_MIN: std::time::Duration = std::time::Duration::from_millis(250);

impl NavCache {
    /// Вернуть кэш по ключу или собрать заново: `build` получает раскладку и
    /// отдаёт статусы колонок вместе с маской Suspicious-kind'ов (когда
    /// статус колонки — [`MapStatus::Suspicious`]).
    #[cfg(test)]
    pub fn get_or_build(
        &mut self,
        key: NavKey,
        sections: &[NavSection],
        build: &mut dyn FnMut(&NavMap) -> StatusesWithKinds,
    ) -> &NavEntry {
        self.get_or_build_throttled(key, &|| sections.to_vec(), std::time::Duration::ZERO, build).0
    }

    /// То же, но пересборка из-за одной лишь новой версии (тот же образ и
    /// ширина) — не чаще `min_interval`: до тех пор отдаётся прежний
    /// навигатор и время, через которое стоит перерисовать кадр.
    pub fn get_or_build_throttled(
        &mut self,
        key: NavKey,
        sections: &dyn Fn() -> Vec<NavSection>,
        min_interval: std::time::Duration,
        build: &mut dyn FnMut(&NavMap) -> StatusesWithKinds,
    ) -> (&NavEntry, Option<std::time::Duration>) {
        let now = std::time::Instant::now();
        let mut retry = None;
        let stale = self.key != Some(key) || self.entry.is_none();
        let only_version = self.key.is_some_and(|k| {
            k.image_id == key.image_id
                && k.width == key.width
                && k.sections == key.sections
                && k.version != key.version
        });
        let since = self.built_at.map(|t| now.saturating_duration_since(t));
        let wait = match since {
            Some(since) if only_version && self.entry.is_some() && since < min_interval => {
                Some(min_interval - since)
            }
            _ => None,
        };
        if stale && wait.is_none() {
            let map = NavMap::new(sections(), key.width);
            let (statuses, suspicious_kinds) = build(&map);
            debug_assert_eq!(statuses.len(), suspicious_kinds.len());
            self.entry = Some(NavEntry { map, statuses, suspicious_kinds });
            self.key = Some(key);
            self.built_at = Some(now);
        } else if stale {
            retry = wait;
        }
        (self.entry.as_ref().expect("entry was just built"), retry)
    }
}

pub fn worst(a: MapStatus, b: MapStatus) -> MapStatus {
    fn rank(s: MapStatus) -> u8 {
        // Higher rank = louder signal, wins on collision. Packed always
        // wins over Ready (the section, not one function, is the point);
        // Loading wins over everything so an in-flight snapshot never
        // shows as Failed/Suspicious while it is still running.
        match s {
            MapStatus::Loading => 6,
            MapStatus::Failed => 5,
            MapStatus::Suspicious => 4,
            MapStatus::Packed => 3,
            MapStatus::Unknown => 2,
            MapStatus::Ready => 1,
            MapStatus::Empty => 0,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::MapStatus;

    fn sec(name: &str, start: u64, end: u64) -> NavSection {
        NavSection { name: name.into(), start, end }
    }

    /// Crash 2026-09-24 (`navmap.rs:136`, «len 1491, index 1491»): у дампа
    /// регионов больше, чем пикселей навигатора, разделители съедают всю
    /// ширину, и хвостовые полосы получались нулевыми с `x0 == x1 == width`.
    /// `column_of` для адреса такой секции возвращал `width` — индекс за
    /// концом `statuses`.
    #[test]
    fn more_sections_than_pixels_never_yield_a_column_past_the_width() {
        let width = 1491;
        let sections: Vec<NavSection> = (0..4000u64)
            .map(|i| {
                sec(&format!("r{i}"), 0x1000_0000 + i * 0x2000, 0x1000_0000 + i * 0x2000 + 0x1000)
            })
            .collect();
        let map = NavMap::new(sections.clone(), width);
        for b in map.bands() {
            assert!(b.x0 < b.x1 && b.x1 <= width, "empty or overflowing band: {b:?}");
        }
        for s in &sections {
            for addr in [s.start, s.end - 1] {
                if let Some(col) = map.column_of(addr) {
                    assert!(col < width, "{} -> column {col} (width {width})", s.name);
                }
            }
        }
        let statuses = map.column_statuses(sections.iter().map(|s| (s.start, MapStatus::Ready)));
        assert_eq!(statuses.len(), width as usize);
    }

    /// RV-H H4 (13): 20 000 регионов дампа в 1 500 пикселях — навигатор не
    /// пуст (прежде разделители съедали всю ширину: 0 полос, 0 колонок),
    /// без разделителей, каждая колонка — полоса, каждая функция — в своей
    /// колонке по порядку адресов, колонка → адрес → та же колонка.
    #[test]
    fn a_dump_with_more_regions_than_pixels_fills_the_navigator() {
        let width = 1500;
        let sections: Vec<NavSection> = (0..20_000u64)
            .map(|i| {
                sec(
                    &format!("r{i}"),
                    0x1000_0000 + i * 0x2_0000,
                    0x1000_0000 + i * 0x2_0000 + 0x1_0000,
                )
            })
            .collect();
        let map = NavMap::new(sections.clone(), width);
        assert!(!map.dividers());
        let covered: u32 = map.bands().iter().map(|b| b.x1 - b.x0).sum();
        assert_eq!(covered, width, "every column belongs to a band");
        let statuses =
            map.column_statuses(sections.iter().map(|s| (s.start + 0x10, MapStatus::Ready)));
        assert!(statuses.iter().all(|s| *s == MapStatus::Ready), "no blank column");
        let mut last = 0;
        for s in &sections {
            let col = map.column_of(s.start).expect("a column");
            assert!(col >= last && col < width, "{} -> {col}", s.name);
            last = col;
            assert!(map.column_of(s.end).is_none(), "the hole after {}", s.name);
        }
        for x in [0, 1, 777, width - 1] {
            let (_, addr) = map.addr_at(x).expect("on a band");
            assert_eq!(map.column_of(addr), Some(x));
        }
    }

    /// RV-H H4 (13): секции копируются в навигатор только при пересборке —
    /// кадр с тем же ключом их не трогает (прежде копия имён 20 000
    /// регионов каждый кадр).
    #[test]
    fn the_cache_asks_for_sections_only_when_it_rebuilds() {
        let mut cache = NavCache::default();
        let asked = std::cell::Cell::new(0);
        let sections = || {
            asked.set(asked.get() + 1);
            vec![sec(".text", 0x1000, 0x2000)]
        };
        let mut build = |_: &NavMap| (vec![MapStatus::Empty; 10], vec![0u8; 10]);
        let key = NavKey { image_id: 1, width: 10, version: 1, sections: 7 };
        for _ in 0..5 {
            cache.get_or_build_throttled(key, &sections, std::time::Duration::ZERO, &mut build);
        }
        assert_eq!(asked.get(), 1);
        let other = NavKey { sections: 8, ..key };
        cache.get_or_build_throttled(
            other,
            &sections,
            std::time::Duration::from_secs(60),
            &mut build,
        );
        assert_eq!(asked.get(), 2, "other sections rebuild at once, not throttled");
        assert_ne!(
            sections_fingerprint(3, 0x1000, 0x5000),
            sections_fingerprint(4, 0x1000, 0x5000)
        );
    }

    #[test]
    fn bands_never_run_past_the_width_however_lopsided_the_sections() {
        // .text маленький, .aaz1 гигантский и далеко — раньше это уезжало за край.
        let sections = vec![
            sec(".text", 0x1_0000_1000, 0x1_0010_2000),
            sec(".rdata", 0x1_0010_2000, 0x1_0013_F000),
            sec(".aaz1", 0x1_13C4_0000, 0x1_1F81_0000),
        ];
        let width = 1580;
        let bands = layout_bands(&sections, width);
        assert_eq!(bands.len(), 3);
        for w in bands.windows(2) {
            assert!(w[0].x1 + DIVIDER_PX <= w[1].x0, "bands overlap or touch: {w:?}");
        }
        assert!(bands.last().unwrap().x1 <= width, "{bands:?}");
        assert!(bands.iter().all(|b| b.x1 - b.x0 >= MIN_BAND_PX), "{bands:?}");
        // Гигантская секция шире маленькой, но не забирает всё.
        assert!(bands[2].x1 - bands[2].x0 > bands[0].x1 - bands[0].x0);
        assert!(bands[0].x1 - bands[0].x0 > MIN_BAND_PX);
    }

    #[test]
    fn bands_are_ordered_by_address_not_by_input_order() {
        let sections = vec![sec("b", 0x3000, 0x4000), sec("a", 0x1000, 0x2000)];
        let bands = layout_bands(&sections, 200);
        assert_eq!(bands[0].section, 1, "section `a` (lower address) comes first");
        assert_eq!(bands[1].section, 0);
        assert!(bands[0].x1 <= bands[1].x0);
    }

    #[test]
    fn a_width_too_small_for_minimums_still_fits() {
        let sections: Vec<NavSection> =
            (0..10).map(|i| sec("s", i * 0x1000, (i + 1) * 0x1000)).collect();
        let bands = layout_bands(&sections, 50);
        assert_eq!(bands.len(), 10);
        assert!(bands.last().unwrap().x1 <= 50, "{bands:?}");
        assert!(bands.iter().all(|b| b.x1 >= b.x0), "{bands:?}");
    }

    #[test]
    fn bands_never_exceed_the_width_even_when_sections_outnumber_pixels() {
        // 40 секций в 60 px: минимум в 24 px невозможен — он ужимается, а
        // последняя полоса кончается не дальше `width`. Секции, которым не
        // досталось ни пикселя, полосы не получают (пустая полоса давала
        // колонку `== width`, crash 2026-09-24).
        let secs: Vec<NavSection> =
            (0..40u64).map(|i| sec(&format!("s{i}"), i * 0x100, i * 0x100 + 0x80)).collect();
        let bands = layout_bands(&secs, 60);
        assert!(!bands.is_empty() && bands.len() <= 40, "{bands:?}");
        assert_eq!(bands[0].x0, 0);
        assert!(bands.iter().all(|b| b.x0 < b.x1 && b.x1 <= 60), "{bands:?}");
        for w in bands.windows(2) {
            assert!(w[0].x1 <= w[1].x0, "bands overlap: {w:?}");
        }
        assert_eq!(bands.last().map(|b| b.x1), Some(60));
    }

    #[test]
    fn no_sections_means_no_bands() {
        assert!(layout_bands(&[], 500).is_empty());
        assert!(
            layout_bands(&[sec("x", 0x1000, 0x1000)], 500).is_empty(),
            "empty section is dropped"
        );
    }

    #[test]
    fn a_column_maps_to_an_address_inside_its_band_and_back() {
        let sections = vec![sec(".text", 0x1000, 0x3000), sec(".data", 0x3000, 0x5000)];
        let map = NavMap::new(sections, 400);
        let x = map.column_of(0x2000).expect("inside .text");
        let (name, addr) = map.addr_at(x).expect("column is on a band");
        assert_eq!(name, ".text");
        assert!((0x1000..0x3000).contains(&addr), "{addr:#x}");
        assert!(map.column_of(0x9000).is_none(), "outside every section");
        assert!(map.addr_at(map.width()).is_none(), "past the last column");
    }

    #[test]
    fn the_cache_rebuilds_only_when_image_width_or_version_change() {
        let mut cache = NavCache::default();
        let builds = std::cell::Cell::new(0);
        let mut build = |_: &NavMap| {
            builds.set(builds.get() + 1);
            (vec![MapStatus::Empty; 10], vec![0u8; 10])
        };
        let sections = vec![sec(".text", 0x1000, 0x2000)];
        cache.get_or_build(
            NavKey { image_id: 1, width: 10, version: 7, sections: 0 },
            &sections,
            &mut build,
        );
        cache.get_or_build(
            NavKey { image_id: 1, width: 10, version: 7, sections: 0 },
            &sections,
            &mut build,
        );
        assert_eq!(builds.get(), 1, "same key → cached");
        cache.get_or_build(
            NavKey { image_id: 1, width: 10, version: 8, sections: 0 },
            &sections,
            &mut build,
        );
        assert_eq!(builds.get(), 2, "map changed → rebuilt");
        cache.get_or_build(
            NavKey { image_id: 1, width: 12, version: 8, sections: 0 },
            &sections,
            &mut build,
        );
        assert_eq!(builds.get(), 3, "width changed → rebuilt");
        cache.get_or_build(
            NavKey { image_id: 2, width: 12, version: 8, sections: 0 },
            &sections,
            &mut build,
        );
        assert_eq!(builds.get(), 4, "another image → rebuilt");
        let entry = cache.get_or_build(
            NavKey { image_id: 2, width: 12, version: 8, sections: 0 },
            &sections,
            &mut build,
        );
        assert_eq!(entry.statuses.len(), 10);
        assert_eq!(entry.map.width(), 12);
    }

    /// UI-V-7: новая версия того же образа и ширины пересобирает не чаще
    /// интервала — до тех пор старый навигатор и время до перерисовки;
    /// другой образ / ширина — сразу.
    #[test]
    fn a_version_only_change_is_throttled_but_image_and_width_are_not() {
        let mut cache = NavCache::default();
        let builds = std::cell::Cell::new(0);
        let mut build = |_: &NavMap| {
            builds.set(builds.get() + 1);
            (vec![MapStatus::Empty; 10], vec![0u8; 10])
        };
        let sections = vec![sec(".text", 0x1000, 0x2000)];
        let long = std::time::Duration::from_secs(60);
        let key = |image_id, width, version| NavKey { image_id, width, version, sections: 0 };
        let (_, retry) =
            cache.get_or_build_throttled(key(1, 10, 1), &|| sections.clone(), long, &mut build);
        assert_eq!((builds.get(), retry), (1, None));
        let (_, retry) =
            cache.get_or_build_throttled(key(1, 10, 2), &|| sections.clone(), long, &mut build);
        assert_eq!(builds.get(), 1, "a snapshot storm does not rebuild every frame");
        assert!(retry.is_some(), "…but asks for a repaint to catch up");
        cache.get_or_build_throttled(key(1, 12, 2), &|| sections.clone(), long, &mut build);
        assert_eq!(builds.get(), 2, "width change → at once");
        cache.get_or_build_throttled(key(2, 12, 2), &|| sections.clone(), long, &mut build);
        assert_eq!(builds.get(), 3, "another image → at once");
        let zero = std::time::Duration::ZERO;
        cache.get_or_build_throttled(key(2, 12, 3), &|| sections.clone(), zero, &mut build);
        assert_eq!(builds.get(), 4, "past the interval the new version is built");
    }

    #[test]
    fn column_status_is_the_worst_function_that_starts_there() {
        let sections = vec![sec(".text", 0x1000, 0x1000 + 100)];
        let map = NavMap::new(sections, 100); // 1 px ↔ 1 byte
        let statuses = map.column_statuses(
            [
                (0x1000 + 10, MapStatus::Ready),
                (0x1000 + 10, MapStatus::Failed),
                (0x1000 + 20, MapStatus::Ready),
                (0x1000 + 30, MapStatus::Loading),
                (0x1000 + 30, MapStatus::Failed),
            ]
            .into_iter(),
        );
        let col = |addr: u64| map.column_of(addr).unwrap() as usize;
        assert_eq!(statuses[col(0x1000 + 10)], MapStatus::Failed);
        assert_eq!(statuses[col(0x1000 + 20)], MapStatus::Ready);
        assert_eq!(statuses[col(0x1000 + 30)], MapStatus::Loading);
        assert_eq!(statuses[col(0x1000 + 50)], MapStatus::Empty, "no function starts here");
        assert_eq!(statuses.len(), map.width() as usize);
    }
}
