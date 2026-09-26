# Стадия ida-parity — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Статус (2026-09-22)

**Сделано:** A1–A6, A7, A8, A8b, A9, A10, A11, A12, A13 · S1 · B1 · L1a, L1b · C1, C2, C3, C4, C5.
**В работе:** — .
**Осталось:** D1 → D2 → D3 · B-content (B2, B5, B6, B4, B9; **B3/B7/B8 покрыты L1b — см. отметки в задачах**) · A14 · F.
**Ledger:** `.superpowers/sdd/2026-09-18-ida-parity/progress.md`; журнал `docs/superpowers/journals/2026-09-18-ida-parity-journal.md`.
**Drift vs плана:** порядок реального исполнения A → C → D (не A → D → C, как задумывалось): C1–C5 сделаны раньше D1–D3, потому что A13 был запаркован на API `egui-tabs` и было удобнее двигать в analysis-стеке. Всё измеряется — числа полноты и точности после C сохранились (см. журнал).
**Меры полноты (C5, `xtask functions-audit`):** `lua-x64-O2` `pdata=1065 ours=821 missing=0 dangling=0`; `calls-x64-Od` `pdata=28 ours=72 missing=0 dangling=0`; `vectre.exe` `pdata=13883 ours=15106 missing=0 dangling=10 (padded 10)` — цель `≥ 14 600` перевыполнена, все missing из плана закрыты.

**Goal:** левая колонка и таблицы ровно по макету владельца (без сворачивания, «Сегменты»,
Функции `Имя | Сегмент | Старт | Длина`, ни одной линии вне своего прямоугольника); семена
функций из указателей в данных и таблиц загрузчика (≥ 14 600 на `vectre.exe` при нулевых ложных
на корпусе с PDB); листинг с деталями IDA — `сегмент:адрес`, шапка функции из `signature`/`frame`/
`xrefs`, строки и указатели в данных, `.pdata`/`UNWIND_INFO` как структуры, шапка документа,
окно «Строки».

**Architecture:** четыре части одной ветки `stage-ida-parity`, порядок A → D → C → B. D — воркер
берёт клон `Opened` (salsa-хэндл `Database: Clone`) и отпускает мьютекс до запросов; кадр UI не
сортирует и не клонирует; листинг строится линейной развёрткой, пока discovery ещё идёт (D3). A — только
`vect-ui` (`shell.rs`, `vtable.rs`, `app.rs`, `view.rs`, `worker.rs`, `i18n.rs`, `navmap.rs`).
C — `vect-analysis::discovery` (обход таблиц, проход по данным), `vect-image` (`seed_entries`,
`FunctionBounds.parent`), `vect-db::queries::functions`, `xtask functions-audit`. B — `vect-ui`:
`Line` получает новые варианты, `build_chunk` строит их из уже посчитанных salsa-запросов и
снимков, `listing_doc_view` печатает; шапка функции считается в воркере при снимке, чанк
перестраивается при приходе снимка.

**Tech Stack:** Rust 1.98, egui/egui_extras 0.36.2, salsa 0.28.2, rdex/remu64 живой path-dep
`../remu64` (`main`, на 2026-09-18 — `f3a6765`).

**Spec:** `docs/superpowers/specs/2026-09-18-ida-parity-design.md`

## Global Constraints

- Ветка `stage-ida-parity` от `master` после merge `stage-handoff-rdex`. Sibling-worktree не создавать.
- `../remu64` не редактировать; перед воротами C и финальными — `git -C ../remu64 pull --ff-only`.
- Перед каждым коммитом: `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings`
  зелёные (**никогда `cargo fmt --all`**: `--all` форматирует и локальные path-зависимости — `../remu64`,
  `../egui-custom-mods` — чужие репозитории); тесты крейта задачи зелёные (`-p vect-ui` / `-p vect-analysis` / `-p vect-image` / `-p vect-db`).
- `vect-image`: `#![forbid(unsafe_code)]`; арифметика адресов из файла — `checked_*`; индексация — `get`.
- Никаких директорий PE своими парсерами: только структуры rdex; обход массивов по ним — можно.
- Инвариант листинга: каждый байт чанка ровно в одной строке (`Insn`/`Data`/`Str`/`Pointer`/`Struct`/`Gap`).
- Шапка функции/`signature`/`frame` — **только в воркере** при построении снимка; UI-поток
  salsa-запросов не зовёт.
- Тексты UI — через `i18n.rs` (`Key`), русский и английский; `Key::ALL.len()` в тесте обновлять.
- Коммиты завершать `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

## Карта файлов

| Файл | После стадии |
|---|---|
| Файл | Что там сейчас | Стадия |
|---|---|---|
| `crates/vect-ui/src/shell.rs` | `panel_header(ui, title)` без переключателя; `format_va(addr, bits)` | ✓ A1 |
| `crates/vect-ui/src/worker.rs` (D1) | **TODO** `Opened: Clone`; задачи берут клон слота и отпускают мьютекс | ✗ D1 |
| `crates/vect-ui/src/line_build.rs` (**новый L1a**) | `LineBuilder`-обёртки: `section_banner`, `function_header`, `tokens_for_insn` — токенизация через `egui_listing::TokenClass`; `symbol_ref`/`label_ref`/`address_ref` — **уже покрывает B3-tokens** | ✓ L1a |
| `crates/vect-ui/src/listing_pane.rs` (**новый L1b**) | Конфиг виджета (`Selection::Multi`, `context_menu: true`, `keyboard_nav: true`, `KeyMap::default()`), `on_listing_frame` — маршрутизация событий (rename/comment/xrefs/find/goto) — **уже покрывает B8-selection/keys/menu (кроме F5)** | ✓ L1b |
| `crates/vect-ui/src/listing_source.rs` (**новый L1a**) | `impl ListingSource for DocSource`: `line_count`, `build_line`, `find_by_address`, `version`, `resolve_symbol`, `function_header_line`, `line_arrows`, `xrefs_to/from` | ✓ L1a |
| `crates/vect-ui/src/sample_tabs.rs` (**новый A13**) | `SampleTabs` — обёртка над `egui_tabs::TabControl<SampleTabItem>` с `defer_close` и sync к `view.images` | ✓ A13 |
| `crates/vect-ui/src/graph.rs` (**новый A12+**) | `cfg_graph(&FunctionSnapshot) -> egui_graph::Graph`, `xref_flow_graph(...)` | ✓ (бандл к A12) |
| `crates/vect-project/src/lib.rs` (B9) | **TODO** `comments`, `user_functions` таблицы + undo | ✗ B9 |
| `crates/vect-db/src/lib.rs` (B9) | Реэкспорт `DiscoveryProgress`; **TODO** `ImageInput.user_seeds` (salsa input, LOW) | ✗ B9 (частично) |
| `crates/vect-ui/src/vtable.rs` | `filter_sort_functions(rows, filter, sort)`; ключи сортировки 0..1 (Имя, Старт) | ✓ A11 |
| `crates/vect-ui/src/view.rs` | `FunctionRow { addr, rva, name, bits }` (A11: `len`/`segment` убраны); `FunctionSnapshot { .. }`; `reorder_images` (A13) | ✓ A11+A13 |
| `crates/vect-ui/src/worker.rs` | `build_chunk` строит `egui_listing::Line` через `LineBuilder`; heartbeat `DiscoveryProgress`; `PARTIAL_EVERY=64` | ✓ L1a+live-progress |
| `crates/vect-ui/src/app.rs` | `left_stack` без сворачивания; таблица Функций 2 колонки; canvas Night Rider; `PaneBehavior` с CFG-графом; `image_tabs` — на `sample_tabs` | ✓ A1..A13 |
| `crates/vect-ui/src/listing_doc.rs` | `egui_listing::Line` по чанкам, global index, `arrows_in(range)`, `avg_insn_len` калибровка, `known_lines` для устойчивости при подгрузке | ✓ L1a+drift-fix |
| ~~`crates/vect-ui/src/listing_doc_view.rs`~~ | **удалён L1b** (виджет вместо самопального рисовалки) | ✓ L1b |
| ~~`crates/vect-ui/src/tokens.rs`~~ | **не создавался** — токены пришли из `egui_listing::TokenClass` (см. `line_build.rs`) | — |
| ~~`crates/vect-ui/src/listing_select.rs`~~ / ~~`listing_actions.rs`~~ | **не создавались** — курсор/выделение/меню внутри виджета `egui-listing` | — |
| `crates/vect-ui/src/navmap.rs` | `layout_bands` не выходит за `width` при любом числе секций | ✓ A4 |
| `crates/vect-ui/src/analysis.rs` | навигатор через `painter_at`; тест границ фигур; `DiscoveryProgress` heartbeat потребитель | ✓ A4+live-progress |
| `crates/vect-ui/src/i18n.rs` | ключи `SegmentsHeader`, `ColStart`, …; `TabAutoanalyzeTip` удалён A13; `XrefsFrom/To` удалены A12 | ✓ |
| `crates/vect-analysis/src/discovery.rs` | C1 (`MAX_NON_POINTER_RUN`+`is_sentinel_word`), C2 (`data_pointer_seeds`+`starts_with_prologue`), `drain` refactor, `DiscoveryProgress` + thread-local | ✓ C1+C2 |
| `crates/vect-image/src/directories.rs` | `FunctionBounds { start, end, parent }`; `bounds_of_pe` вызывает `chain_parent` | ✓ C4 |
| `crates/vect-image/src/seeds.rs` (**новый C3**) | `Image::seed_entries() -> &[SeedEntry]` через `rdex::pe_seeds` (TLS/CFG/EH-cont/long-jump/SEH/scope) | ✓ C3 |
| `crates/vect-image/tests/pe_fixture/mod.rs` | **синтетическая .rdata-фикстура НЕ построена** — вместо неё покрытие обеспечивается rdex host-oracle корпусом (реальный MSVC c `/guard:cf/xfg/ehcont`), плюс `corpus_gate` следит за отсутствием регресса | ⚠ иначе, но покрыто |
| `crates/vect-db/src/queries.rs` | `functions`: семена из `entry_point` + `exports` + `seed_entries` (C3) + `function_bounds.filter(parent.is_none())` (C4); `PageSource::data_ranges` реэкспорт из образа | ✓ C3+C4 |
| `xtask/src/functions_audit.rs` (**новый C5**) | `xtask functions-audit <exe>` — `pdata=N ours=M missing=K dangling=L (padded P)` + первые 10 адресов | ✓ C5 |
| `docs/superpowers/journals/2026-09-18-ida-parity-journal.md` | Часть C — числа; **TODO** — числа D1/D2 (frame_ms до/после) при выполнении | ✓ (частично) |

---

# Часть A — левая колонка по макету

### Task A1: Заголовок панели без сворачивания; единая раскладка колонки

**Files:**
- Modify: `crates/vect-ui/src/shell.rs:24-81` (`toggle_collapsed`, `PanelHeaderHit`, `panel_header`), тесты `:174-190`
- Modify: `crates/vect-ui/src/app.rs:1724-1756` (`left_stack`), `:1923-1929` (`sections_pane` заголовок), `:2254-2262` (`functions_header`), `:2287-2293` (`functions`), поля `sections_collapsed`/`functions_collapsed` в `struct App` и их инициализация
- Test: `crates/vect-ui/src/shell.rs` (unit)

**Interfaces:**
- Produces: `pub(crate) fn panel_header(ui: &mut Ui, title: &str)` (без возврата).

- [ ] **Step 1: Failing test**

В `shell.rs` заменить тест `panel_header_toggles_collapse_on_click_and_paints_without_a_window` на:

```rust
    #[test]
    fn panel_header_paints_title_only_no_toggle_square() {
        // Макет: заголовок — рамка и название по центру. Квадрата «−» нет,
        // кликать не по чему: сворачивание убрано по просьбе владельца.
        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            panel_header(ui, "Сегменты");
        });
        let rects: Vec<egui::Rect> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.stroke.width > 0.0 => Some(r.rect),
                _ => None,
            })
            .collect();
        assert!(rects.iter().all(|r| r.width() > 40.0), "no 12×12 toggle square: {rects:?}");
        out.drop_without_applying_deltas();
    }
```

- [ ] **Step 2: Убедиться, что красно**

Run: `cargo test -p vect-ui panel_header_paints 2>&1 | grep -E "^error|^test "`
Expected: `E0061` — `panel_header` ждёт 3 аргумента.

- [ ] **Step 3: `panel_header` без переключателя**

```rust
/// Заголовок панели по макету: название по центру, рамка снизу. Сворачивания
/// нет — панели «Сегменты» и «Функции» всегда открыты (решение владельца).
pub(crate) fn panel_header(ui: &mut Ui, title: &str) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), PANEL_HEADER_H), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, chrome_bg());
    painter.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair()));
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        title,
        egui::FontId::proportional(12.0),
        ink(),
    );
}
```

Удалить `toggle_collapsed`, `PanelHeaderHit`, импорт `ink_dim` если больше не нужен.

- [ ] **Step 4: `App` без состояния сворачивания; `left_stack` — одна раскладка**

В `struct App` удалить поля `sections_collapsed`, `functions_collapsed` (и их инициализацию в `new`).
`left_stack`:

```rust
    /// Левая колонка по макету: Сегменты над Функциями, горизонтальный грип
    /// «• • •» между ними. Обе панели всегда открыты.
    fn left_stack(&mut self, ui: &mut Ui) {
        let header_h = crate::shell::PANEL_HEADER_H;
        let top = egui::Panel::top("segments")
            .resizable(true)
            .default_size(180.0)
            .min_size(header_h + 3.0 * crate::vtable::ROW_H)
            .show_separator_line(true)
            .frame(Frame::new().fill(ground()).inner_margin(0))
            .show(ui, |ui| self.sections_pane(ui));
        let r = top.response.rect;
        crate::shell::grip_dots(ui.painter(), egui::pos2(r.center().x, r.bottom()), true);
        self.functions(ui);
    }
```

`sections_pane`: `crate::shell::panel_header(ui, loc.t(Key::SectionsHeader));` и удалить `if self.sections_collapsed { return; }`.
`functions_header`: `crate::shell::panel_header(ui, &title);`. `functions`: удалить `if self.functions_collapsed { return; }`.

- [ ] **Step 5: Зелёный**

Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`
Expected: 0 FAILED. Clippy назовёт неиспользуемое (`ink_dim` в shell, ключи i18n `*Collapse*` если были) — удалить.

- [ ] **Step 6: Commit**

```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): panels never collapse — header is title and frame only, as on the mockup

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task A2: «Сегменты», `format_va`, колонки Сегментов `Имя | Старт`

**Files:**
- Modify: `crates/vect-ui/src/i18n.rs` (ключи + тексты + `ALL` + тест числа)
- Modify: `crates/vect-ui/src/shell.rs` (`format_va`), `crates/vect-ui/src/app.rs:1923-2001` (`sections_pane`)
- Test: `crates/vect-ui/src/shell.rs`

**Interfaces:**
- Produces: `pub(crate) fn format_va(addr: u64, bits: u32) -> String` — `{:08X}` при `bits == 32`, иначе `{:016X}`.
- i18n: `Key::SectionsHeader` → («Сегменты», «Segments»); новые `Key::ColSegment` («Сегмент», «Segment»), `Key::ColStart` («Старт», «Start»), `Key::ColLength` («Длина», «Length»).

- [ ] **Step 1: Failing test**

```rust
    #[test]
    fn format_va_is_eight_hex_digits_on_x86_and_sixteen_on_x64() {
        assert_eq!(format_va(0x0040_1000, 32), "00401000");
        assert_eq!(format_va(0x1_4000_1000, 64), "0000000140001000");
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui format_va 2>&1 | grep -E "^error"`. Expected: `E0425 cannot find function format_va`.

- [ ] **Step 3: Реализация**

`shell.rs`:
```rust
/// VA по разрядности образа: 8 hex-цифр у x86, 16 у x64 — как в IDA, одна
/// функция для таблиц и листинга.
pub(crate) fn format_va(addr: u64, bits: u32) -> String {
    if bits == 32 { format!("{addr:08X}") } else { format!("{addr:016X}") }
}
```

`i18n.rs`: `SectionsHeader => ("Сегменты", "Segments")`; добавить `ColSegment`, `ColStart`, `ColLength` в enum, `ALL`, `text`; тест `Key::ALL.len()` → 203.

`sections_pane`: заголовки колонок `Key::ColName`, `Key::ColStart`; значение —
`crate::shell::format_va(sec.start, bits)`, где `bits = self.view.current_image().map(|i| i.bits).unwrap_or(64)`
(взять до `TableBuilder`). Колонка «Старт»: `Column::auto().at_least(if bits == 32 { 72.0 } else { 128.0 })`.

- [ ] **Step 4: Зелёный** — Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`. Expected: 0 FAILED.

- [ ] **Step 5: Commit**

```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): Segments panel — Name | Start, VA formatted by image width

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task A3: Функции `Имя | Сегмент | Старт | Длина` с сортировкой

**Files:**
- Modify: `crates/vect-ui/src/view.rs:61-65,127-139` (`FunctionRow`), `FunctionSnapshot` (+`end: u64`), `ViewState` (обновление `len` по снимку)
- Modify: `crates/vect-ui/src/worker.rs:1020-1050` (строки), `:1085-1160` (снимок `end`)
- Modify: `crates/vect-ui/src/vtable.rs` (`filter_sort_functions`), `crates/vect-ui/src/app.rs:2287-2432` (таблица)
- Test: `crates/vect-ui/src/vtable.rs`, `crates/vect-ui/src/view.rs`

**Interfaces:**
- Produces: `FunctionRow { addr, rva, name, segment: String, len: Option<u64> }`;
  `FunctionRow::folded(addr, image_base, overlay, export, pdb)` остаётся (segment пусто, len None) +
  `FunctionRow::with_place(self, segment: &str, len: Option<u64>) -> Self`;
  `vtable::filter_sort_functions(rows: &[FunctionRow], filter: &str, sort: SortSpec) -> Vec<usize>`
  (col 0 имя, 1 сегмент, 2 старт, 3 длина; `None` — в конец при любом направлении);
  `FunctionSnapshot.end: u64` (конец последнего блока CFG); `ViewState::set_snapshot` обновляет `len`
  строки, если `len` был `None`.

- [ ] **Step 1: Failing tests (vtable)**

```rust
    fn frow(name: &str, seg: &str, rva: u64, len: Option<u64>) -> crate::view::FunctionRow {
        crate::view::FunctionRow::folded(0x1_4000_0000 + rva, 0x1_4000_0000, Some(name), None, None)
            .with_place(seg, len)
    }

    #[test]
    fn functions_sort_by_segment_then_start_and_unknown_length_goes_last() {
        let rows = vec![
            frow("b", ".text", 0x2000, Some(0x40)),
            frow("a", ".text", 0x1000, None),
            frow("c", ".aaz2", 0x9000, Some(0x10)),
        ];
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(1, true)), vec![2, 1, 0]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(2, false)), vec![2, 0, 1]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(3, true)), vec![2, 0, 1]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(3, false)), vec![0, 2, 1]);
        assert_eq!(filter_sort_functions(&rows, "9000", SortSpec::new(0, true)), vec![2]);
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui functions_sort_by_segment 2>&1 | grep -E "^error"`. Expected: `E0599 with_place` / `E0425 filter_sort_functions`.

- [ ] **Step 3: Модель**

`view.rs`:
```rust
pub struct FunctionRow {
    pub addr: u64,
    pub rva: u64,
    pub name: String,
    /// Секция, содержащая `addr`; пусто вне секций (дамп без заголовков).
    pub segment: String,
    /// Длина в байтах: из `.pdata` при загрузке списка, из CFG снимка после
    /// анализа; `None` — ещё неизвестна («—» в таблице).
    pub len: Option<u64>,
}

impl FunctionRow {
    pub fn folded(/* как было */) -> Self {
        let rva = rva_of(addr, image_base);
        Self {
            addr,
            rva,
            name: folded_function_name(addr, overlay, export, pdb),
            segment: String::new(),
            len: None,
        }
    }

    pub fn with_place(mut self, segment: &str, len: Option<u64>) -> Self {
        self.segment = segment.to_owned();
        self.len = len;
        self
    }
}
```
`FunctionSnapshot`: поле `pub end: u64`. В `ViewState::set_snapshot(image_id, rva, LoadState::Ready(s))`:
после вставки — если у строки функции `len.is_none()` и `s.end > addr`, положить `len = Some(s.end - addr)`
(строки лежат в `functions: HashMap<u64, LoadState<Vec<FunctionRow>>>` — найти по `rva`
бинарным поиском, список отсортирован по `rva`). Тест в `view.rs`:

```rust
    #[test]
    fn a_snapshot_fills_in_the_length_of_a_row_that_had_none() {
        let mut v = ViewState::default();
        let base = 0x1_4000_0000;
        v.open_image_for_test(1, base, 64); // существующий помощник тестов view.rs, иначе — как в соседних тестах
        v.set_functions(1, vec![FunctionRow::folded(base + 0x1000, base, None, None, None)]);
        let mut s = FunctionSnapshot::default();
        s.end = base + 0x1040;
        v.set_snapshot(1, 0x1000, LoadState::Ready(s));
        let rows = match v.functions_of(1) { Some(LoadState::Ready(r)) => r, _ => panic!() };
        assert_eq!(rows[0].len, Some(0x40));
    }
```
(`FunctionSnapshot` уже `Default` — если нет, добавить `#[derive(Default)]`.)

`vtable.rs`:
```rust
/// Отфильтрованные и отсортированные индексы функций: 0 — имя, 1 — сегмент,
/// 2 — старт, 3 — длина (`None` — в конец при любом направлении).
#[must_use]
pub fn filter_sort_functions(rows: &[FunctionRow], filter: &str, sort: SortSpec) -> Vec<usize> {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&r.segment, &needle)
                || filter_matches(&format!("{:x}", r.rva), &needle)
                || filter_matches(&format!("{:X}", r.rva), &needle)
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let (ra, rb) = (&rows[a], &rows[b]);
        match sort.col {
            0 => cmp_str(&ra.name, &rb.name, sort.asc),
            1 => cmp_str(&ra.segment, &rb.segment, sort.asc).then(ra.addr.cmp(&rb.addr)),
            3 => match (ra.len, rb.len) {
                (Some(x), Some(y)) => cmp_ord(&x, &y, sort.asc).then(ra.addr.cmp(&rb.addr)),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => ra.addr.cmp(&rb.addr),
            },
            _ => cmp_ord(&ra.addr, &rb.addr, sort.asc),
        }
    });
    idxs
}
```
(`use crate::view::FunctionRow;` в импорты.)

- [ ] **Step 4: Воркер — сегмент и длина при загрузке, `end` в снимке**

`load_functions` (после `let pdb_names = …`):
```rust
    let sections: Vec<(u64, u64, String)> =
        parsed.sections().iter().map(|s| (s.start, s.end, s.name.clone())).collect();
    let bounds: BTreeMap<u64, u64> =
        parsed.function_bounds().into_iter().map(|b| (b.start, b.end)).collect();
    let place = |addr: u64| -> (String, Option<u64>) {
        let seg = sections
            .iter()
            .find(|(s, e, _)| (*s..*e).contains(&addr))
            .map(|(_, _, n)| n.clone())
            .unwrap_or_default();
        let len = bounds.get(&addr).and_then(|&e| e.checked_sub(addr)).filter(|&l| l > 0);
        (seg, len)
    };
```
и в цикле: `let (segment, len) = place(addr); rows.push(FunctionRow::folded(…).with_place(&segment, len));`.
Та же обработка в ветке кэшированного индекса `.vectre` (там, где строки собираются из индекса — найти
второе место `FunctionRow::folded` в `worker.rs` и применить `with_place`).

Снимок: после `let cfg = …` — `let end = graph.blocks().map(|(_, b)| b.end).max().unwrap_or(addr);`
и `FunctionSnapshot { …, end }`.

- [ ] **Step 5: Таблица**

В `functions()` заменить фильтр+сортировку на `let idxs = crate::vtable::filter_sort_functions(rows, &filter, sort);`
и таблицу на четыре колонки:

```rust
                    let bits = self.view.current_image().map(|i| i.bits).unwrap_or(64);
                    TableBuilder::new(ui)
                        .id_salt("functions_vtable")
                        .striped(false)
                        .resizable(true)
                        .sense(Sense::click())
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::remainder().clip(true).resizable(true))
                        .column(Column::auto().at_least(56.0).resizable(true))
                        .column(Column::auto().at_least(if bits == 32 { 72.0 } else { 128.0 }).resizable(true))
                        .column(Column::auto().at_least(64.0))
                        .header(crate::vtable::HEADER_H, |mut header| {
                            header.col(|ui| crate::vtable::sort_header(ui, loc.t(Key::ColName), &mut sort, 0));
                            header.col(|ui| crate::vtable::sort_header(ui, loc.t(Key::ColSegment), &mut sort, 1));
                            header.col(|ui| crate::vtable::sort_header(ui, loc.t(Key::ColStart), &mut sort, 2));
                            header.col(|ui| crate::vtable::sort_header(ui, loc.t(Key::ColLength), &mut sort, 3));
                        })
                        .body(|body| {
                            body.rows(crate::vtable::ROW_H, filtered_owned.len(), |mut row| {
                                let fr = &filtered_owned[row.index()];
                                let on = current_rva == Some(fr.rva);
                                row.set_selected(on);
                                let name_color = if on { ink() } else { ink_dim() };
                                let num_color = if on { warn() } else { muted() };
                                let mono = |t: String, c: Color32| {
                                    egui::Label::new(RichText::new(t).monospace().size(11.5).color(c)).selectable(false)
                                };
                                row.col(|ui| { ui.add(mono(fr.name.clone(), name_color)); });
                                row.col(|ui| { ui.add(mono(fr.segment.clone(), ink_dim())); });
                                row.col(|ui| { ui.add(mono(crate::shell::format_va(fr.addr, bits), num_color)); });
                                row.col(|ui| {
                                    let t = fr.len.map(|l| format!("{l:X}")).unwrap_or_else(|| "—".into());
                                    ui.add(mono(t, muted()));
                                });
                                let resp = row.response();
                                if resp.clicked() { clicked = Some(fr.rva); }
                                if resp.double_clicked() { double_clicked = Some(fr.rva); }
                            });
                        });
```
`Key::ColRva` больше не используется в Функциях — если не используется нигде, удалить (и число в тесте).

- [ ] **Step 6: Кадр не сортирует — кэш индексов**

В `App`: `functions_index: Option<FunctionsIndex>` где
```rust
struct FunctionsIndex {
    image_id: u64,
    rows_version: u64,
    filter: String,
    sort: SortSpec,
    idxs: Vec<usize>,
}
```
`ViewState::functions_version(image_id) -> u64` — счётчик, растущий на каждое `set_functions` /
`set_functions_partial` / `rename_function` / обновление `len` по снимку (для `len` — отдельный
счётчик не нужен: пересортировка по длине при приходе снимков — редкий случай, инкремент того же
счётчика). В `functions()`: если ключ совпал — `idxs` из кэша; иначе `filter_sort_functions` и
запись. Таблица рисует `rows[idxs[i]]` — без `filtered_owned` и клонов.
Тест (`app.rs`): два вызова `functions_index_for(…)` с одним ключом → одна и та же `Vec`
(сравнить `as_ptr()` или счётчик пересчётов `#[cfg(test)]`), смена фильтра → пересчёт.

- [ ] **Step 7: Зелёный** — Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`. Expected: 0 FAILED (тесты `app.rs`, зовущие `FunctionRow::folded`, компилируются без изменений).

- [ ] **Step 8: Commit**

```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): Functions table — Name | Segment | Start | Length, sortable by any column; index cached per frame key

Length comes from .pdata at load and from the CFG snapshot once analyzed.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task A4: Линии вне своего прямоугольника — воспроизвести, зафиксировать тестом, исправить

**Files:**
- Modify: `crates/vect-ui/src/navmap.rs` (`layout_bands`), `crates/vect-ui/src/analysis.rs:238-359` (`paint_ida_nav_bar`), при необходимости `app.rs` (`image_tabs`, `paint_tools_strip`, `left_stack`)
- Test: `crates/vect-ui/src/analysis.rs`, `crates/vect-ui/src/navmap.rs`

**Interfaces:** нет новых.

- [ ] **Step 1: Воспроизвести**

Собрать debug (`cargo build -p vect-ui`), запустить с `corpus/build/lua-x64-O2.exe`, затем с
`C:\Users\Platon\Desktop\Clmods\clmods.dll`; окно 900 / 1400 / 1920 px (менять через
`ViewportCommand::InnerSize` или руками); снимки — `scratchpad/shot_window.ps1`. Найти линии,
которые пересекают границы своего ряда/панели. Записать в журнал: какой painter, какой rect.

- [ ] **Step 2: Failing test — навигатор рисует только внутри себя**

В `analysis.rs`:
```rust
    #[test]
    fn navigator_never_paints_outside_its_rect() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        for &(width, n_sections) in &[(80.0f32, 12usize), (120.0, 5), (300.0, 1), (1100.0, 5)] {
            let sections: Vec<crate::navmap::NavSection> = (0..n_sections as u64)
                .map(|i| crate::navmap::NavSection {
                    name: format!(".s{i}"),
                    start: 0x1000 * (i + 1),
                    end: 0x1000 * (i + 1) + 0x800 * (i + 1),
                })
                .collect();
            let map = crate::navmap::NavMap::build(&sections, crate::analysis::nav_inner_width(width));
            let nav = crate::navmap::NavEntry { map, statuses: Vec::new() };
            let mut click = None;
            let mut bar_rect = egui::Rect::NOTHING;
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_max_width(width);
                let top = ui.cursor().top();
                paint_ida_nav_bar(ui, &crate::theme::tokens(), Locale::Ru, &AnalysisState::default(), Some(&nav), None, &mut click);
                bar_rect = egui::Rect::from_min_size(egui::pos2(0.0, top), egui::vec2(width, 24.0));
            });
            for s in &out.shapes {
                let r = s.shape.visual_bounding_rect();
                if r.is_positive() {
                    assert!(bar_rect.expand(1.0).contains_rect(r), "width {width}, {n_sections} sections: shape {r:?} escapes {bar_rect:?}");
                }
            }
            out.drop_without_applying_deltas();
        }
    }
```
(Имена `NavSection`/`NavMap::build`/`NavEntry`/`tokens()` — сверить с `navmap.rs`/`theme.rs`; подставить фактические конструкторы.)

- [ ] **Step 3: Красно** — Run: `cargo test -p vect-ui navigator_never_paints 2>&1 | grep -E "escapes|^test "`. Expected: FAILED хотя бы на `(80, 12)`: 12 секций × 24 px минимум = 288 > 80.

- [ ] **Step 4: Исправление**

`navmap.rs::layout_bands`: если `n * MIN_BAND + (n - 1) > width`, минимум ужимается до
`max(1, (width - (n - 1)) / n)`; итоговая `x1` последней полосы = `width` ровно; тест в `navmap.rs`:
```rust
    #[test]
    fn bands_never_exceed_the_width_even_when_sections_outnumber_pixels() {
        let secs: Vec<NavSection> = (0..40u64).map(|i| NavSection { name: format!("s{i}"), start: i * 0x100, end: i * 0x100 + 0x80 }).collect();
        let bands = layout_bands(&secs, 60);
        assert!(bands.iter().all(|b| b.x1 <= 60), "{bands:?}");
        assert_eq!(bands.last().map(|b| b.x1), Some(60));
    }
```
`paint_ida_nav_bar`: все `ui.painter()` → `let painter = ui.painter_at(rect);` один раз; маркер
текущего адреса (треугольник над `inner.top() - 1`) — внутри `rect` (`tip.y - 5.0 >= rect.top()`:
сдвинуть `track.top()` на `rect.top() + 6.0`). Всё найденное в шаге 1 вне навигатора — исправить по
причине и добавить аналогичный тест границ для того painter'а.

- [ ] **Step 5: Зелёный** — Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`. Expected: 0 FAILED. Повторить снимки шага 1 — линий нет.

- [ ] **Step 6: Commit**

```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
fix(ui): nothing paints outside its row — navigator bands fit the width, painters are clipped

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task A5: Рамка таблиц по макету

**Files:**
- Modify: `crates/vect-ui/src/vtable.rs` (`table_frame(ui, |ui| …)`), `app.rs` — обернуть пять таблиц

- [ ] **Step 1: `table_frame`**

```rust
/// Рамка таблицы по макету: 1 px hair вокруг, без скругления, без отступов
/// внутри — ряды прилегают к рамке.
pub fn table_frame<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .stroke(egui::Stroke::new(1.0, crate::theme::hair()))
        .inner_margin(egui::Margin::ZERO)
        .show(ui, add)
        .inner
}
```
Обернуть `TableBuilder` Сегментов, Функций, Импортов, Экспортов, Типов. Проверить визуально
(снимок), что рамка не выходит за панель при ресайзе колонки (`Column::remainder().clip(true)`).

- [ ] **Step 2: Зелёный + commit**

Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`.
```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
style(ui): one framed table style for Segments, Functions, Imports, Exports, Types

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task A6: Несколько образцов одновременно — в проекте и без

**Files:**
- Modify: `crates/vect-ui/src/lib.rs` (`SCRATCH_IMAGE_ID` → `SCRATCH_ID_BASE: u64 = 1 << 63`, `scratch_image_id(digest: &[u8; 32]) -> u64`), `crates/vect-ui/src/worker.rs` (`open_scratch` — id от SHA-256), `crates/vect-ui/src/view.rs` (`set_scratch` → `add_scratch(image)`; `set_project` не выкидывает scratch-вкладки; `is_scratch(id)`), `crates/vect-ui/src/app.rs` (`Msg::OpenedScratch` → `add_scratch`; `analysis_unlocked`, автоанализ и `AnalysisState` — на образ; вкладка показывает ход анализа своего образа), тесты
- Test: `crates/vect-ui/src/view.rs`, `crates/vect-ui/src/app.rs`

**Почему:** владелец 2026-09-18: drag-and-drop второго модуля без проекта **заменял** первый (`set_scratch` = `images = vec![image]`, единый `SCRATCH_IMAGE_ID`), и его анализ пропадал. Программа обязана анализировать несколько модулей одновременно — из любого проекта или вовсе без проекта.

**Interfaces:**
- `scratch_image_id(digest) = SCRATCH_ID_BASE | (u64::from_le_bytes(digest[..8]) >> 1)` — старший бит отличает scratch от id проекта (redb — малые числа); тот же файл, брошенный дважды, — та же вкладка (выбрать её, не открывать вторую).
- `ViewState::add_scratch(image: ImageTab)`: `project_path` не трогает; если вкладка с таким id есть — только `current_tab`; иначе `push` + `current_tab`. `set_project(path, images)`: scratch-вкладки (`id & SCRATCH_ID_BASE != 0`) остаются в конце списка. `remove_image_tab` — как есть (закрытие вкладки — ×).
- Автоанализ: `autoanalyze_total/done/inflight/paused` становятся `HashMap<u64, AutoanalyzeState>` по образу (`inflight` уже `(image_id, rva)`); `kick_autoanalyze` обслуживает **все** открытые образы (по очереди, High-приоритет у текущей вкладки — `JobInbox` уже умеет приоритеты: снимки текущей вкладки — `High`, остальных — `Mid`); пауза — на образ.
- Навигатор/прогресс: полоса показывает состояние **текущей** вкладки (`AnalysisState` → `HashMap<u64, AnalysisState>` или `current: HashMap<u64, ActiveAnalysis>`); у неактивной вкладки с идущим анализом — точка-индикатор после имени (`•` цветом `accent`) и подсказка «autoanalyze N / M».
- Worker: `opened` уже по `image_id` — без изменений; `Job::LoadFunctions` для второго образа встаёт в очередь, первый не прерывается (никаких `Superseded` для чужого образа).
- Drop с открытым проектом — по-прежнему `AddToProject` (сохраняется в `.vectre`); без проекта — `add_scratch`. `Ctrl+O`/кнопка «Открыть файл» — то же.

**Steps**
- [ ] Failing tests: `view.rs` — `a_second_scratch_image_is_added_not_substituted` (две `add_scratch` → две вкладки, current = вторая, функции первой на месте), `the_same_file_dropped_twice_selects_its_tab` (одинаковый digest → одна вкладка), `opening_a_project_keeps_scratch_tabs`; `app.rs` — `autoanalyze_of_the_first_image_survives_a_second_open` (после `OpenedScratch` второго образа `autoanalyze_inflight` первого не очищен и его снимки принимаются).
- [ ] Реализация; `cargo test -p vect-ui`; ручной прогон: lua-x64-O2.exe, затем drop calls-x64-Od.exe — две вкладки, обе с `Функции [N/N]`, переключение сохраняет листинг и позицию каждой.
- [ ] Commit:
```bash
git commit -q -F - <<'EOF'
feat(ui): several samples at once — scratch tabs add up, each image keeps its own analysis
EOF
```

---

### Task A7: `egui-vtable` подключён как живой path-dep; `table_theme()` из `vect-theme`

**Состояние на 2026-09-19 00:20 (владелец: «egui-vtable уже готовый, очень качественный — замени наши
„Функции“ и „Сегменты“ на новый модуль»):** крейт существует в `D:/GitHub/Rust_Projects/egui-custom-mods/egui-vtable`
(workspace: `egui-mods-core`, `egui-vtable`, `egui-vtree`, `egui-modal`, `egui-tabs`; `egui = "0.36"` — сливается с нашим
`=0.36.2`; edition 2024, rust 1.98, `unsafe_code = "forbid"`). `cargo test -p egui-vtable --lib --tests` — 6 + 8 зелёных
(проверено контроллером 00:19); пример `vtable-demo` у них не компилируется — не наша забота, cargo примеры зависимостей
не собирает. **Репозиторий владельца не редактировать никогда** — при несовпадении API читать исходники и адаптироваться;
если крейт не собирается из-за их незавершённой правки — отчёт BLOCKED с текстом ошибки, ждать.

Публичный API (из `egui-vtable/src/api.rs`, `state.rs`, `widget.rs` — перед кодом перечитать, он живой):
```rust
pub trait TableRow {
    fn cell(&self, col: usize, out: &mut String);            // out.clear() обязателен в начале
    fn row_style(&self) -> Option<RowStyle> { None }         // RowStyle { bg, fg, weak }
    fn cell_style(&self, col: usize) -> Option<CellStyle> { None }
    fn cell_kind(&self, col: usize) -> CellKind { Text }     // Text | Icon | Checkbox(bool) | Button
    fn cell_editable(&self, col: usize) -> bool { false }
    fn compare(&self, other: &Self, col: usize) -> Ordering; // только при пересборке индекса
    fn matches(&self, needle: &str) -> bool;                 // регистр — забота реализации
}
ColumnDef::new(name).fixed(px)|.stretch(w)|.align(Align::{Left,Right,Center})|.min(px)|.mono(bool)|.sortable(bool)|.hideable(bool)
TableConfig { row_h: 20.0, header: true, borders: Borders { outer: true, inner_h: true, inner_v: false }, row_bg: false,
              selection: Selection::{None,Single,Multi}, resizable: true, hover: true, keyboard_nav: true,
              copy_to_clipboard: true, text_editable: false }   // Default = эти значения
TableTheme { bg, fg, fg_dim, hair, selection, hover, header_bg, accent, font_mono: FontId, font_ui: FontId }
TableState::new(); .scroll_to_row(src); .set_filter(&str); .filter(); .select(src); .selected(); .is_selected(src);
              .clear_selection(); .replace_selection(iter); .sort() -> Option<(usize, bool)>; .set_sort(..);
              .is_column_hidden(c); .set_column_hidden(c, b); .column_width_override(c); .set_column_width(c, w)
pub fn virtual_table<R: TableRow>(ui, id: Id, rows: &[R], rows_version: u64, cols: &[ColumnDef], cfg: &TableConfig,
                                  theme: &TableTheme, state: &mut TableState) -> TableEvents
TableEvents { clicked, double_clicked, activated /*Enter*/, context: Option<(usize, Pos2)>, sort_changed, selection_changed,
              cell_clicked, checkbox_toggled, cell_edit_committed }   // индексы — в исходном порядке rows
```
Индекс (фильтр + сортировка) кэшируется в `state.index` по `(rows.len(), rows_version, filter, sort)` — наш
`FunctionsIndex` (A3) становится не нужен. Полоса прокрутки — своя колонка 10 px справа, поверх текста не рисует.

**Files:**
- Modify: `Cargo.toml` (workspace) — `egui-vtable = { path = "../egui-custom-mods/egui-vtable" }` (живой path-dep, как
  `remu64`, **не пинить**); `crates/vect-ui/Cargo.toml` — `egui-vtable.workspace = true`;
  `crates/vect-ui/src/theme.rs` — `pub fn table_theme() -> egui_vtable::TableTheme` из существующих `ground()/surface()/
  ink()/ink_dim()/hair()/selection()/accent()/chrome_bg()` и шрифтов, которыми сейчас рисуются таблицы (`FontId::monospace`
  того же размера, что в `listing_doc_view.rs`, и пропорциональный из стиля).
- Test: `crates/vect-ui/src/theme.rs` — `table_theme_uses_the_app_palette` (bg == `surface()`, hair == `hair()`,
  selection == `selection()`, font_mono — monospace).

- [ ] Failing test → path-dep → `table_theme()` → `cargo check -p vect-ui` → `cargo test -p vect-ui theme::` → commit
  (сообщение через файл, `git commit -F`):
  `chore(ui): egui-vtable from ../egui-custom-mods as a live path dependency; TableTheme from vect-theme`
  + trailer `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

#### egui-custom-mods — дорожная карта портирования (решение владельца 2026-09-18)

Источник идей — `D:/GitHub/Rust_Projects/Dear-imgui-custom-mod/crate/src` (Dear ImGui). Портируются
модель и дизайн, не код (DrawList ↔ `Painter`, ListClipper ↔ видимый диапазон по единому шагу):

| Порядок | Ваш модуль | Крейт `egui-custom-mods` | Потребитель VectRE | Заимствовать |
|---|---|---|---|---|
| 1 (A7) | `virtual_table` | `egui-vtable` | все таблицы | Row-trait, ColumnDef, TableConfig, кэш индекса, клиппер, TSV |
| 2 (часть B) | `disasm_view` | в наш листинг | листинг | 5 колонок, стрелки с вложенностью, подкраска блоков, классы цветов, операнды, клавиши, выделение/копия, история |
| 3 | `tab_control` | `egui-tabs` | вкладки образцов | drag-reorder, overflow, бейдж состояния, подтверждение закрытия |
| 4 | `hex_viewer` | `egui-hex` | панель Hex | offset/hex/ascii, регионы-оверлеи, data inspector, goto, поиск, правка с undo → `patch` |
| 5 | `virtual_tree` | `egui-vtree` | Импорты по DLL, Типы, Перекрёстки | арена, плоский кэш, общий ColumnDef |
| 6 | `code_editor` (read-only) | `egui-code` | панель C | токены, выделение, поиск, фолдинг, спаны→адреса |
| 7 | `node_graph`/`force_graph` (инфраструктура) | `egui-graph` | панель Graph | pan/zoom/select/миникарта/DOT; раскладка — слоистая (Sugiyama), не силовая |
| 8 | `property_inspector` | `egui-props` | свойства функции | позже |
| — | `notifications`, `status_bar`, `nav_panel`, `confirm_dialog`, `file_manager`, `timeline`, `diff_viewer` | — | свои есть / не нужно | только идеи |

Фундамент: `egui-mods-core` (в репозитории `egui-custom-mods`) — тема-токены, клиппер, кэш галлей, модель выделения, карта клавиш,
экспорт, `Id`-состояние (аналог ваших `utils`/`input`/`theme`).

### Task A8: «Сегменты» и «Функции» — на `egui_vtable::virtual_table`

**Files:**
- Modify: `crates/vect-ui/src/app.rs` — `sections_pane` (≈2066, `egui_extras::TableBuilder` ≈2087) и `functions`
  (≈2455, `TableBuilder` ≈2520); удалить `FunctionsIndex` / `functions_index_for` (≈73–130) и поля `ViewState`/`App`,
  которые жили только для него (`len_version` остаётся — см. ниже); `crates/vect-ui/src/vtable.rs` — `impl TableRow for
  FunctionRow` и для строки Сегментов; удалить `table_style`, `sort_header`, `plain_header`, `filter_sort_functions`,
  `SortSpec` для функций, если больше никем не используются (`grep`); `filter_bar` остаётся (поле над таблицей, лупа справа).
  Импорты/Экспорты/Типы (`TableBuilder` ≈3862 и в окнах) в этой задаче **не трогать** — это A8b.
- Test: `crates/vect-ui/src/app.rs`, `crates/vect-ui/src/vtable.rs`.

**Требования (по решениям A2/A3/A5 и спецификации):**
- Сегменты: колонки `Имя` (`stretch(1.0).min(80)`) | `Старт` (`Auto`, `mono(true)`, `Align::Right`, текст —
  `shell::format_va(addr, bits)`); `TableConfig { row_h: vtable::ROW_H (сейчас 22.0 — оставить или 20.0, но одинаково
  для обеих таблиц), header: true, borders: outer false (рамка уже у `pane_box`), inner_h true, inner_v false, row_bg false,
  selection: Single, resizable: true, hover: true, keyboard_nav: true, copy_to_clipboard: true, ..Default }`; клик —
  `section_clicked` (как в B1: переход в начало сегмента); выделенная строка = сегмент текущей позиции листинга
  (`state.replace_selection([idx])` при смене позиции, `scroll_to_row` не нужен — сегментов мало).
- Функции: колонки `Имя` (`stretch(1.0).min(140)`) | `Старт` (`Auto`, mono, Right, `format_va`) | `Длина` (`Auto`, mono,
  Right, hex без префикса как сейчас); сортировка по любой колонке заголовком (`compare`: имя — без регистра, старт —
  по `addr`, длина — по `len` с `None` последними); фильтр — `filter_bar` над таблицей → `state.set_filter(&normalize_filter(..))`,
  `matches` = `filter_matches(name) || filter_matches(hex addr) || filter_matches(hex rva)` — то, что делал
  `filter_sort_functions`; `shown / total` — подсказкой поля (как в A5), счётчик `[N/M]` в заголовке блока без изменений;
  `rows_version` = `functions_version`, а при сортировке по `Длина` — `functions_version ^ (len_version << 32)` (иначе
  заполнение длин не пересортирует; в других сортировках — не пересчитывать, это A3-инвариант, тест сохранить);
  клик — `select_function(rva)` + переход в листинге как сейчас; двойной клик — переименование как сейчас; Enter
  (`activated`) — как клик; `context` — пока ничего (B8 добавит меню); выделение таблицы синхронизировать с выбранной
  функцией (`replace_selection` + `scroll_to_row` при смене выбора из листинга/навигатора, **не** каждый кадр).
- Тема — `theme::table_theme()` (A7); `Id` таблиц — по `image_id` (`Id::new(("functions", image_id))`), `TableState` —
  по образу (в `ViewState`/`App` `HashMap<u64, TableState>` или в `ImageTab`), чтобы вкладки не делили сортировку/скролл.
- Состояния блока Функций (загрузка / ошибка / пусто после фильтра) — как в A5, без изменений.
- После задачи: `grep -n "TableBuilder" crates/vect-ui/src/app.rs` — только Импорты/Экспорты/Типы; `egui_extras` остаётся
  (syntect). Никаких `#[allow(dead_code)]`; i18n через `Key`; `Key::ALL.len()` актуален.

- [ ] **Step 1: Failing tests** — `vtable.rs`: `function_rows_sort_by_length_with_unknown_last`, `function_rows_match_name_or_hex`
  (через `TableRow::compare/matches`); `app.rs` (headless, `shapes_of`): при ширине панели 400 px имя первой функции
  видно как `Shape::Text` (перенос существующего A5-теста на новый виджет); клик по строке Сегментов через
  `TableEvents`-путь (вызвать обработчик с `clicked = Some(i)`) переводит листинг; смена сортировки не бумпает
  `functions_version`; выделение таблицы следует за `select_function`.
- [ ] **Step 2: Красно** — `cargo test -p vect-ui function_rows_ 2>&1 | grep -E "^error"`.
- [ ] **Step 3: Реализация** — сначала Сегменты (меньше), прогон, затем Функции.
- [ ] **Step 4: Визуально (обязательно)** — `cargo build --release -p vect-ui`; `target/release/vect-ui.exe
  corpus/build/lua-x64-O2.exe` в фоне; снимок **только своего окна** `shot_window.ps1 -ProcId <pid> -Out <png>`; смотреть:
  сетка строк, заголовок с сортировкой, полоса прокрутки в своей колонке, имена не схлопнуты, `Старт` выровнен вправо
  моноширинным; затем `corpus/build/lua-x86-O2.exe` (8 цифр). Синтетический ввод (SendInput) **не использовать** —
  клики проверяются headless-тестами. Убить только свой PID. Пути PNG — в отчёт.
- [ ] **Step 5: Зелёный + commit** — `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings &&
  cargo test -p vect-ui`; сообщение через файл:
  `feat(ui): Segments and Functions on egui-vtable — dense grid, sortable header, scrollbar strip, cached index`
  + trailer `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

### Task A8b: Импорты, Экспорты, Типы — на `egui_vtable::virtual_table`

**Files:** `crates/vect-ui/src/app.rs` (`TableBuilder` ≈3862), окна Импорты/Экспорты/Типы; `vtable.rs` — `flatten_imports`
остаётся как группировка (строки-группы: имя DLL с `CellStyle.fg = accent` и счётчик справа — жирности в теме нет),
`filter_sort_exports`/`filter_sort_types`/`cmp_import` → `TableRow`.

**Требования:** Импорты — группы по DLL (раскрытие по клику/Enter по строке-группе), колонки `IAT | Ординал | Имя`; Экспорты
`Имя | Адрес | Ординал` без иконок; Типы `Имя | Размер`; фильтр над таблицей; клик — переход/выбор как сейчас. После задачи
`grep -n "TableBuilder" crates/vect-ui/src` пуст. Тесты — по образцу A8. Commit:
`feat(ui): Imports, Exports, Types on egui-vtable — no TableBuilder left in vect-ui` + trailer.

---

### Task A9: Все инструментальные окна — на `egui_window::WindowPanel`

Добавлено 2026-09-19 00:50 (владелец: «в egui-custom-mods теперь есть `egui-window` — качественное окно для
встраивания: иконки, опционально изменяемое по размеру, сворачивание; изучи и интегрируй»).

**Крейт:** `D:/GitHub/Rust_Projects/egui-custom-mods/egui-window` (lib-тесты 6 зелёных, проверено контроллером 00:48;
README — `egui-window/README.md`, исходник — `src/lib.rs`, 779 строк; **не редактировать**). API:
```rust
WindowPanel::new(id_salt).title(&str).icon(&str).title_font(FontId).open(&mut bool).draggable(bool).resizable(bool)
    .collapsible(bool).closable(bool).default_size([w,h]).default_pos([x,y]).min_size([w,h]).max_size([w,h]).shadow(bool)
    .show(ctx, |ui| R) -> WindowResponse<R> { still_open, collapsed, rect, dragged, resized, inner: Option<R> }
```
Цвета берёт из `ui.visuals()` (`window_fill`, `bg_stroke`, `text_color`) — наш стиль из `vect-theme` уже стоит в
`Context`, проверить визуально, что заголовок/рамка совпадают с нашей палитрой; если нет — правка только на нашей стороне
(визуалы контекста), не в крейте. Позиция/размер/свёрнутость — в `ctx.data` по id (как наш `tool_pos`).

**Files:**
- Modify: `Cargo.toml` (workspace) — `egui-window = { path = "../egui-custom-mods/egui-window" }` (живой path-dep);
  `crates/vect-ui/Cargo.toml`; `crates/vect-ui/src/app.rs` — все вызовы `crate::modal::show_tool_window` (console `vect_console_v2`,
  graph `vect_graph_v1`, C `vect_c_v1`, hex `vect_hex_v1`, xrefs `vect_xrefs_v1`, imports `vect_imports_v1`, exports
  `vect_exports_v1`, types `vect_types_v1`, search `vect_search_v1`, rename `vect_rename_v1`) и `crates/vect-ui/src/diag.rs:327`;
  `crates/vect-ui/src/modal.rs` — удалить `show_tool_window`, `paint_tool_title`, `TitleOpts`, `TitleBarResult`, `snap_pos`,
  `lerp_close_color` и константы, которые жили только для них (`grep` по каждому имени); `modal::show` (модалки: настройки,
  project hub, sample offer, confirm) в этой задаче **не трогать** — они уйдут на `egui-modal` отдельной задачей A10.
- Test: `crates/vect-ui/src/app.rs` (headless: окно открыто → в фигурах есть `Shape::Text` заголовка; `still_open == false`
  после закрытия сбрасывает наш флаг `*_open`), `modal.rs` (удалённые тесты убрать).

**Соответствие параметров:** `default_pos/default_size/min_size/max_size/resizable` — как сейчас у каждого окна
(константы `DEFAULT_POS/DEFAULT_SIZE/MIN_SIZE/MAX_SIZE` модулей); `TitleOpts.show_minimize` → `.collapsible(true)`
(Импорты/Экспорты/Типы), остальные `.collapsible(false)`; наш флаг `minimized` и `CATALOG_WINDOW` — удалить (состояние
свёрнутости теперь в окне); `.closable(true)` везде, закрытие через `open(&mut self.<x>_open)` **или** `still_open` —
одинаково во всех вызовах (выбрать `open(&mut flag)`); `.draggable(true)` везде (сейчас `movable(false)` — окна двигались за
наш заголовок; теперь за заголовок крейта); иконки — Material glyph через `egui_material_icons::icons::*` (уже зависимость):
консоль `ICON_TERMINAL`, граф `ICON_ACCOUNT_TREE`, C `ICON_CODE`, hex `ICON_DATA_OBJECT`/`ICON_HEXAGON`, xrefs `ICON_ALT_ROUTE`,
импорты `ICON_DOWNLOAD`, экспорты `ICON_UPLOAD`, типы `ICON_CATEGORY`, поиск `ICON_SEARCH`, переименование `ICON_EDIT`, диагностика
`ICON_BUG_REPORT` — точные имена констант взять из `~/.cargo/registry/src/index.crates.io-*/egui_material_icons-0.8.0/src/icons.rs`
(`grep -n "pub const ICON_"`), а не по памяти; шрифт иконок уже зарегистрирован (проверить `egui_material_icons::initialize`
в `app.rs`/`main.rs`). Заголовки — `Key::*Title` как сейчас. Тело окна — как сейчас (`Frame::NONE.inner_margin(10)` +
`set_min_size(available)`), содержимое не меняется.
- Переименование (`vect_rename_v1`): `.resizable(false).collapsible(false)`, размер как сейчас.
- После задачи: `grep -n "show_tool_window\|paint_tool_title\|egui::Window::new" crates/vect-ui/src` — только `modal::show`
  (4 модалки). Никаких `#[allow(dead_code)]`; i18n через `Key`; `Key::ALL.len()` актуален.

- [ ] **Step 1: Failing tests** (см. Test выше) → **Step 2: Красно** (`E0433 egui_window`) → **Step 3:** path-dep, миграция
  по одному окну с прогоном → **Step 4: Визуально (обязательно)** — release-сборка, `lua-x64-O2.exe`, открыть консоль
  (`Ctrl+\``/кнопка), Импорты, Экспорты, Типы, Поиск; снимок только своего окна (`shot_window.ps1`), PNG в отчёт: заголовок с
  иконкой, крестик, стрелка сворачивания у каталогов, ресайз-угол; без синтетического ввода → **Step 5:** ворота
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-ui`; commit через файл:
  `feat(ui): tool windows on egui-window — icon title bar, collapse, resize handles; modal::show_tool_window removed`
  + trailer `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

### Task A11: Таблица «Функции» — без колонки «Длина»

Добавлено 2026-09-19 01:55 (владелец: «колонку Длина всё-таки нужно убрать — от неё особо толку нет»). Отменяет часть
решений A3/A8: колонки Функций — `Имя | Старт`.

**Files:**
- Modify: `crates/vect-ui/src/vtable.rs` — `function_columns` → `[ColumnDef; 2]`; удалить `FN_COL_LENGTH`, ветку
  `Длина` в `FunctionRow::cell/compare` и `functions_rows_version` (ключ = `functions_version`, аргумент `len_version`
  и `sort` больше не нужны — упростить сигнатуру и вызов в `app.rs`); тест `function_rows_sort_by_length_with_unknown_last`
  удалить, `virtual_tables_have_their_own_row_height` и остальные — оставить.
- Modify: `crates/vect-ui/src/i18n.rs` — `Key::ColLength` удалить (RU/EN, `ALL`; `Key::ALL.len()` −1), если её не
  использует ничто другое (`grep ColLength`).
- Modify: `crates/vect-ui/src/view.rs`, `worker.rs` — `FunctionRow.len` и `ViewState::len_version` жили только ради
  колонки (A3): удалить оба **если** `grep -n "\.len_version\|len: Some\|row.len\b"` не находит других потребителей
  (навигатор/статус-бар); если находит — оставить поле, убрать только колонку и версию.
- Test: `crates/vect-ui/src/vtable.rs`, `app.rs` — `function_columns(..).len() == 2`; заголовок таблицы не содержит
  текста `Длина`/`Length` (headless, `shapes_of`); сортировка по Старт/Имя работает как прежде.

- [ ] **Step 1: Failing test** (`function_columns_are_name_and_start`) → **Step 2: Красно** → **Step 3:** реализация и
  удаления → **Step 4:** ворота `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test
  -p vect-ui`; снимок release-сборки (`lua-x64-O2.exe`) — две колонки; commit через файл:
  `feat(ui): Functions table is Name | Start — the Length column and its version plumbing removed`
  + trailer `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

### Task A10: Модальные окна — на `egui_modal`; «Настройки» — на `egui_window` (уточнение владельца 2026-09-19 02:45)

Подтверждено владельцем 2026-09-19 01:55 (скриншот старого окна «Проект»): «в проекте везде, где использовались старые
модальные окна, нужно полностью всё заменить на новые возможности — `egui-window` или `egui-modal`, где что требуется».
Инструментальные окна уже на `egui-window` (A9). Здесь: **«Настройки»** (`vect_settings_modal_v2`, вкладки Программа /
Проекты / MCP) — на `egui_window::WindowPanel` (владелец: «в настройках заменить на egui-window»): `WindowSpec` как у A9,
`.resizable(true).collapsible(false)`, иконка `ICON_SETTINGS`, `open(&mut self.settings_open)`; вкладки внутри — как
сейчас (после A13 — на `egui-tabs`). **«Проект»** (`vect_project_hub_v1`, кнопки Отмена/Принять), **«Образ открыт»**
(`vect_sample_offer_v1`, кнопки Позже/Автоанализ) и **confirm** (`confirm.rs`) — на `egui_modal::Modal`: заголовок,
`ModalIcon` (Question для confirm, Info для offer), `close_on_backdrop(false)` у «Проект», кнопки через
`m.footer(ui, left, right)` / `m.button(..).primary()/.cancel()`; высота содержимого — `ui.set_min_height(h)` внутри
`show` (крейт задаёт только ширину). После задачи `modal.rs` удалён (включая `paint_modal_title`, `paint_backdrop`,
`snap_pos`, `lerp_close_color`), `egui::Window::new` в `vect-ui` не встречается. API `egui-modal` на 01:50: `Modal::new(id)
.open(&mut bool).title(..).icon(ModalIcon).width(..).max_width(..).close_on_backdrop(bool).show(ctx, |ui, m| ..)`;
кнопки `m.button(ui, label, ButtonKind).primary()/.cancel()/.plain()` и `m.footer(..)` с `FooterSide`; результат
`ModalOutcome { clicked_primary, clicked_cancel, .. }`; Enter — primary, Esc — cancel, focus trap, подложка. Перед кодом
перечитать `egui-modal/src/lib.rs` (554 строки) и `examples/demo.rs`.

`crates/vect-ui/src/modal.rs::show` + `paint_backdrop` + `paint_modal_title` → `egui_modal::Modal` из
`D:/GitHub/Rust_Projects/egui-custom-mods/egui-modal` (API: `Modal::new(id).open(&mut bool).title(..).icon(ModalIcon)
.width(..).max_width(..).close_on_backdrop(bool).show(ctx, |ui, mediator| ..)`; кнопки через `ModalMediator::button(..)
.primary()/.cancel()/.plain()`; `ModalOutcome`). Читать `egui-modal/src/lib.rs` перед кодом; крейт не редактировать.
После задачи `modal.rs` удалён целиком, `egui::Window::new` в `vect-ui` не встречается. Тесты и визуальная проверка — по
образцу A9. Commit: `feat(ui): modal dialogs on egui-modal — settings, project hub, sample offer, confirm; modal.rs removed`
+ trailer.

---

### Task A12: «Импорты» — дерево DLL → функции на `egui_vtree`

Владелец 2026-09-19 02:45: «для Импортов не логично ли использовать `egui-vtree`, чтобы группировать по родителям?» — да.
Экспорты остаются плоской таблицей на `egui-vtable` (иерархии нет); Типы — пока таблица (дерево «структура → поля» —
когда появится модель полей).

**Крейт:** `D:/GitHub/Rust_Projects/egui-custom-mods/egui-vtree` (≈1 700 строк; `arena.rs`: `TreeNode` trait, `TreeArena<T>`
с `add_root/add_child/remove/toggle_expand/set_expanded/version`, `NodeId`; `state.rs`: `TreeState` — `select/scroll_to/
toggle_selection/selected/is_selected/clear_selection`, колонки, инлайн-правка; `widget.rs`: `TreeEvents`). API перечитать из
исходников и `examples/`; крейт не редактировать.

**Files:** `crates/vect-ui/src/catalog_rows.rs` (`ImportsList` → `ImportsTree { arena: TreeArena<ImportNode>, .. }`,
`impl TreeNode for ImportNode` — узел-DLL (имя, счётчик) и узел-функция (`IAT | Ординал | Имя`)), `tools.rs::imports_pane`,
`vtable.rs` (общий конфиг/тема — `tree_theme()` из `table_theme()`), `Cargo.toml` (path-dep `egui-vtree`).
**Требования:** та же навигация (клик по функции → `jump_to_va(iat)`), раскрытие/сворачивание DLL кликом по узлу и
стрелкой, Enter = клик, фильтр над деревом (совпавшие функции показываются с раскрытым родителем), состояние дерева — на
образ, сбрасывается с вкладкой; удалить сплющивание `flatten_imports`/`ImportsList`. Тесты — headless по образцу A8b
(дерево рисует DLL-узлы, раскрытие по событию, клик по функции даёт IAT). Commit:
`feat(ui): Imports as a DLL → function tree on egui-vtree` + trailer.

### Task A13: Вкладки образцов — на `egui_tabs::TabControl`

Владелец 2026-09-19 02:45: «теперь можем заменить нашу реализацию таб-контрола на `egui-tabs`».

**Крейт:** `D:/GitHub/Rust_Projects/egui-custom-mods/egui-tabs` (≈1 150 строк; `types.rs`: `TabItem` trait, `TabStatus`, `Badge::
count/label`, `CloseGlyph`, `TabAction`, `TabControlConfig`; `widget.rs`: `TabControl<T: TabItem>::new/with_config/add/remove/
set_active/active/iter/get/get_mut/render(ui) -> Option<TabAction>`; `theme.rs`: `TabTheme`). Перечитать из исходников.

**Files:** `crates/vect-ui/src/app.rs` — полоса вкладок образцов (A4: `layout_bands`, «•» фонового автоанализа, крестик,
перетаскивание нет), `view.rs` (`ImageTab`), `Cargo.toml`.
**Требования:** вкладка = образ (`TabItem` над `ImageTab`: заголовок — имя файла, бейдж — `Badge::count(done, ..)` пока
идёт автоанализ фоновой вкладки вместо «•», статус — `TabStatus` для ошибки загрузки), закрытие — как сейчас
(`close_sample_tab`, с подтверждением, если есть несохранённое), активная — `current_tab()`, drag-reorder — если крейт даёт,
порядок хранить в `ViewState`; overflow — по крейту. Полоса остаётся в той же «ленте» (A4), навигатор под ней не
трогать. Тесты — headless (две вкладки, активная, бейдж фоновой, закрытие через `TabAction`). Commit:
`feat(ui): sample tabs on egui-tabs — badges for background autoanalysis, close glyph, overflow` + trailer.

### Task A14: Консоль — на `egui_vtable` со стримингом (`auto_scroll_on_append`)

Низкий приоритет (после C/D). `console.rs` рисует кольцо строк своим painter'ом; `virtual_table` с
`auto_scroll_on_append: true`, колонки `Время | Уровень | Сообщение`, `RowStyle.fg` по уровню, Ctrl+C — TSV. Commit:
`feat(ui): console on egui-vtable with follow-tail` + trailer.

# Часть D — пул и кадр

### Task D1: Воркеры считают параллельно — клон слота вместо удержания мьютекса

**Files:**
- Modify: `crates/vect-ui/src/worker.rs:232-237` (`Opened` → `#[derive(Clone)]`), все места `opened.lock()` (`:575`, `:604`, `:619` и остальные — `grep -n "opened.lock()"`)
- Test: `crates/vect-ui/src/worker.rs`

**Interfaces:** `fn slot_of(opened: &Arc<Mutex<BTreeMap<u64, Opened>>>, image_id: u64) -> Option<Opened>` — клон под кратким захватом.

- [ ] **Step 1: Failing test — мьютекс свободен во время долгого снимка**

```rust
    #[test]
    fn the_opened_map_is_not_held_while_a_snapshot_is_computed() {
        // Пул из одного воркера считает снимок большой функции; в это время
        // другой поток должен получить мьютекс `opened` сразу — иначе пул
        // сериализован и «2–8 воркеров» — фикция.
        let path = corpus("lua-x64-O2.exe");
        let opened: Arc<Mutex<BTreeMap<u64, Opened>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let slot = open_slot(&path, None).expect("corpus");
        let entry = slot.img.parsed(&slot.db).entry_point().expect("entry");
        opened.lock().unwrap().insert(1, slot);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker_map = opened.clone();
        let handle = std::thread::spawn(move || {
            let slot = slot_of(&worker_map, 1).expect("slot");
            tx.send(()).unwrap(); // «я начал считать»
            let names = BTreeMap::new();
            let mut report = |_p: AnalysisPhase, _f: Option<f32>, _d: String| {};
            snapshot_of(&slot, entry, None, None, false, &names, &mut report).expect("snapshot")
        });
        rx.recv().unwrap();
        // Пока снимок считается (десятки мс минимум), мьютекс должен быть свободен.
        let mut got = false;
        for _ in 0..50 {
            if opened.try_lock().is_ok() {
                got = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(got, "opened map is held for the whole snapshot — the pool is serialized");
        handle.join().unwrap();
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui the_opened_map_is_not_held 2>&1 | grep -E "^error"`. Expected: `E0425 slot_of` (после добавления `slot_of` без изменения мест использования тест всё равно проходит — поэтому Step 3 меняет **и** места использования; проверка сериализации — ручной замер в Step 4).

- [ ] **Step 3: Реализация**

```rust
#[derive(Clone)]
struct Opened { db: Database, img: ImageInput, path: String, bits: u32 }

/// Клон слота под кратким захватом: `Database` — salsa-хэндл (`Arc` внутри),
/// запросы на клонах идут параллельно, мьютекс держится микросекунды.
fn slot_of(opened: &Arc<Mutex<BTreeMap<u64, Opened>>>, image_id: u64) -> Option<Opened> {
    opened.lock().expect("opened").get(&image_id).cloned()
}
```
Каждое `let map = opened.lock()…; match map.get(&image_id) { Some(slot) => …, None => … }` →
`match slot_of(&opened, image_id) { Some(slot) => …(&slot…), None => … }`. `insert` при открытии —
как было.

- [ ] **Step 4: Замер**

`cargo build --release -p vect-ui`, открыть `corpus/build/lua-x64-O2.exe`, автоанализ до «Функции
[1233/1233]» — секундомер по консоли (первое и последнее `Snapshot`-сообщение) до и после;
диспетчер задач — нагрузка на 4 воркера. В журнал: `до: N с, после: M с`.

- [ ] **Step 5: Зелёный + commit**

Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`.
```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
perf(ui): worker pool really runs in parallel — jobs clone the salsa handle, the map mutex is not held

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task D2: Кадр — `line` без клонов, замер `frame_ms`

**Пересмотрено (2026-09-22): контракт `ListingDoc` уже поменялся после L1a.** Виджет запрашивает
строку через `ListingSource::build_line(index, out)`; сборка идёт из `ListingDoc::line(global) ->
Option<Cow<'_, Line>>` (`crates/vect-ui/src/listing_doc.rs:291`). Для готового чанка это уже
`Cow::Borrowed` — клонов нет. Клонится **только** для pending-заглушки (одна строка на несчитанный
чанк, дешёвая). `lines_from` из старого плана — не существует.

**Что реально нужно в D2:**
- **Замер `frame_ms`.** Скользящее среднее `ctx.input(|i| i.unstable_dt)` по последним 100 кадрам,
  дампится в console.rs / status_bar по хоткею отладки (`F12`) или в `diag`-панели. Цель — < 2 мс
  на активной прокрутке `r_clmods.dll` (28k функций). Числа до/после D1 — в журнал.
- **Аудит клонов на горячем пути.** `line_build.rs::tokens_for_insn` пересобирает `Vec<Token>` при
  каждом вызове; проверить, что `LineBuilder` не аллоцирует на каждой строке — если да, кэшировать
  токены рядом с байтами в `Line` (или через `SmallVec<[Token;12]>` — так уже сделано в
  `egui_listing::Line`).
- **`ListingSource::build_line` — заменить `line_mut().clone_from(...)` на move.** Сейчас, если
  билдер даёт `&mut Line`, а `doc.line()` возвращает `Cow`, есть шанс лишнего клона; `swap`/`take`
  сюда просится, но проверить контракт крейта.

**Files:**
- Modify: `crates/vect-ui/src/app.rs` — счётчик `frame_ms` и его отображение.
- Modify: `crates/vect-ui/src/listing_source.rs` — если найдены лишние клоны в `build_line`, поправить.
- Modify: `crates/vect-ui/src/line_build.rs` — SmallVec для токенов, если микротесты покажут
  выигрыш.

- [ ] **Step 1:** `frame_ms` в diag/status_bar; `tracing::info!(frame_ms=…)` в log-console.
- [ ] **Step 2:** ручной замер на `r_clmods.dll` (при движении мыши по листингу) и на `vectre.exe`;
  числа до/после — в журнал.
- [ ] **Step 3:** Если > 2 мс — профилирование окном «Профайлер» (F11, `docs/profiling.md`; до 2026-09-26 — `puffin`), затем прицельные правки.
- [ ] **Step 4:** Commit `perf(ui): frame_ms probe; listing line reads verified borrow, not clone`.

---

### Task D3: Листинг живёт во время discovery — линейная развёртка до финального списка функций

**Files:**
- Modify: `crates/vect-ui/src/worker.rs` (`Opened { functions_final: Arc<AtomicBool> }`; слот кладётся в `opened` **сразу после `open_slot`**, до `functions_of`; `build_chunk` при `!functions_final` не зовёт `functions_of`/`listing` — только секции, точка входа, линейная развёртка и данные; `Msg::Opened { image_id }` после вставки слота), `crates/vect-ui/src/app.rs` (`request_chunks` — снять ворота `functions_final`, оставить `analysis_unlocked` + «слот открыт»; на финальный `Functions` — `doc.clear_chunks()` + повторный запрос видимого), `crates/vect-ui/src/view.rs` (`slot_open: HashSet<u64>`)
- Test: `crates/vect-ui/src/worker.rs` — `build_chunk` на `calls-x64-Od.exe` с `functions_final=false` возвращает `Insn{owned:false}`/`Data` без единого `Function`-заголовка и не зовёт `functions_of` (счётчик `#[cfg(test)]`); с `true` — заголовки есть.

**Почему:** на `r_clmods.dll` (28k функций, VMProtect) discovery идёт минуты; чанки просились только после финального `Functions`, и всё это время документ показывал `computing` на каждом чанке (скриншот владельца 2026-09-18). Пока discovery считается в одном воркере, остальные (после D1) строят чанки линейной развёрткой; когда список приходит — чанки перестраиваются с заголовками функций. Внимание: `functions_of` на клоне хэндла **заблокируется** salsa до конца discovery в другом потоке — поэтому флаг обязателен, а не «попробовать».

- [ ] Failing test → реализация → `cargo test -p vect-ui` → ручной прогон на `r_clmods.dll`: листинг виден через ~1 с после открытия, заголовки функций появляются после «Функции [N/N]» → commit
```bash
git commit -q -F - <<'EOF'
feat(ui): listing shows code while discovery runs — linear sweep first, function headers when the list lands
EOF
```

---

# Часть C — семена функций

### Task C1: `pointer_table` пропускает целые слоты

**Files:**
- Modify: `crates/vect-analysis/src/discovery.rs:283-315`
- Test: `crates/vect-analysis/src/discovery.rs` (модуль `tests`, помощники `le32`, `DATA` уже есть — сверить с существующим тестом `a_function_repeated_in_every_slot_of_a_table_is_checked_once`)

**Interfaces:** сигнатура `pointer_table` не меняется.

- [ ] **Step 1: Failing test**

```rust
    #[test]
    fn a_rust_vtable_yields_the_methods_behind_size_and_align() {
        // [drop, size=0x78, align=8, m1, m2] — целые между указателями не
        // обрывают обход: IDA берёт все, у нас обрывался после drop.
        // Код: `mov eax, offset table; ret`, затем drop/m1/m2 = `mov eax,7; ret`.
        let mut code = vec![0xB8];
        code.extend_from_slice(&le32(DATA));
        code.push(0xC3);
        let f = |k: u32| CODE + 6 + k * 6; // каждая функция 6 байт: B8 07 00 00 00 C3
        for _ in 0..3 {
            code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
        }
        let mut data = Vec::new();
        for v in [f(0), 0x78, 8, f(1), f(2), 0] {
            data.extend_from_slice(&le32(v));
        }
        let src = TwoSections { code: (CODE, code), data: (DATA, data) };
        let found = discover_functions(&src, &Disassembler::new(32).unwrap(), &[CODE], &[]);
        assert!(found.contains(&(f(1) as u64)) && found.contains(&(f(2) as u64)), "{found:x?}");
    }
```
(`TwoSections`, `CODE`, `DATA`, `le32` — помощники существующего модуля тестов; если имена другие — использовать их.)

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-analysis a_rust_vtable 2>&1 | grep -E "^test |panicked"`. Expected: FAILED — `f(1)`, `f(2)` не найдены.

- [ ] **Step 3: Реализация**

```rust
/// Сколько подряд слотов «не адрес» (0 или целое вне образа) обход терпит,
/// прежде чем счесть таблицу законченной: Rust-vtable несёт два (`size`,
/// `align`), MSVC-структуры — по нескольку.
const MAX_NON_POINTER_RUN: usize = 8;

pub(crate) fn pointer_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    anchor: u64,
    walked: &mut FxHashSet<u64>,
    out: &mut Vec<u64>,
) {
    let mut slot = anchor;
    let mut non_pointers = 0usize;
    for _ in 0..MAX_TABLE_SLOTS {
        if !walked.insert(slot) {
            break;
        }
        let Some(value) = read_pointer(code, slot, ptr) else { break };
        if value != 0 && code.is_executable(value) {
            non_pointers = 0;
            if looks_like_code(code, dis, value) {
                out.push(value);
            }
        } else if value != 0 && code.bytes_at(value, 1).is_some() {
            // Указатель на данные — таблица продолжается (vtable RTTI и т.п.).
            non_pointers = 0;
        } else {
            non_pointers += 1;
            if non_pointers > MAX_NON_POINTER_RUN {
                break;
            }
        }
        let Some(next) = slot.checked_add(ptr as u64) else { break };
        slot = next;
    }
}
```

- [ ] **Step 4: Зелёный** — Run: `cargo fmt && cargo clippy -p vect-analysis --all-targets -- -D warnings && cargo test -p vect-analysis 2>&1 | grep -E "^test result|FAILED"`. Expected: 0 FAILED. Также `cargo test -p vect-db --test corpus_gate 2>&1 | grep -E "^test result|FAILED"` — ok (числа функций по бинарям — в журнал; падение полноты = стоп).

- [ ] **Step 5: Commit**

```bash
git add crates/vect-analysis
git commit -q -F - <<'EOF'
feat(analysis): pointer tables survive integer slots — Rust vtable methods behind size/align are seeds

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task C2: Проход по указателям в данных

**Files:**
- Modify: `crates/vect-analysis/src/discovery.rs` (`data_pointer_seeds`, вызов в `discover_functions`), `crates/vect-analysis/src/lib.rs` (`CodeSource::data_ranges` — см. ниже)
- Test: `crates/vect-analysis/src/discovery.rs`

**Interfaces:**
- `CodeSource` получает метод с реализацией по умолчанию `fn data_ranges(&self) -> Vec<(u64, u64)> { Vec::new() }` — неисполняемые диапазоны образа; `vect-image` реализует его секциями (`!executable`), `PageSource` в `vect-db` — делегирует образу.
- `pub(crate) fn data_pointer_seeds(code, dis, ptr, bounds) -> Vec<u64>`.

- [ ] **Step 1: Failing test**

```rust
    #[test]
    fn a_pointer_table_nobody_references_still_seeds_its_functions() {
        // В данных лежит [g, h], из кода на таблицу никто не ссылается
        // (Rust `&[fn]`, статические структуры). IDA сеет по data-xref; мы — нет.
        let g = CODE + 6;
        let h = CODE + 12;
        let mut code = vec![0xB8, 1, 0, 0, 0, 0xC3]; // entry
        code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]); // g
        code.extend_from_slice(&[0xB8, 8, 0, 0, 0, 0xC3]); // h
        let mut data = Vec::new();
        for v in [g, h] {
            data.extend_from_slice(&le32(v));
        }
        let src = TwoSections { code: (CODE, code), data: (DATA, data) };
        let found = discover_functions(&src, &Disassembler::new(32).unwrap(), &[CODE], &[]);
        assert_eq!(found, vec![CODE as u64, g as u64, h as u64]);
    }
```
`TwoSections` должен реализовать `data_ranges` (вернуть `[(DATA, DATA + data.len())]`).

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-analysis nobody_references 2>&1 | grep -E "^test |panicked"`. Expected: FAILED (найден только `CODE`).

- [ ] **Step 3: Реализация**

```rust
/// Семена по указателям в данных: каждый выровненный слот неисполняемого
/// диапазона, чьё значение — исполняемый адрес, похожий на начало функции.
/// «Начало» — байт перед ним `int3`/`ret`/`nop`, или начало диапазона, или
/// запись `.pdata`; сама функция — через `sane_function`. Так IDA создаёт
/// функции по data-xref; без этого 616 из 14 700 функций `vectre.exe` (методы
/// vtable, `&[fn]`) остаются невидимыми.
pub(crate) fn data_pointer_seeds(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    bounds: &[(u64, u64)],
) -> Vec<u64> {
    let mut out = Vec::new();
    let mut seen: FxHashSet<u64> = FxHashSet::default();
    for (start, end) in code.data_ranges() {
        let mut slot = start;
        while slot.saturating_add(ptr as u64) <= end {
            if let Some(value) = read_pointer(code, slot, ptr)
                && value != 0
                && code.is_executable(value)
                && seen.insert(value)
                && starts_like_a_function(code, value, bounds)
                && looks_like_code(code, dis, value)
                && sane_function(code, dis, value)
            {
                out.push(value);
            }
            slot += ptr as u64;
        }
    }
    out.sort_unstable();
    out
}

fn starts_like_a_function(code: &dyn CodeSource, addr: u64, bounds: &[(u64, u64)]) -> bool {
    if bounds.binary_search_by_key(&addr, |&(s, _)| s).is_ok() {
        return true;
    }
    let Some(prev) = addr.checked_sub(1) else { return true };
    match code.bytes_at(prev, 1) {
        None => true, // начало диапазона
        Some(b) => matches!(b[0], 0xCC | 0xC3 | 0x90 | 0x0B /* ud2 хвост */),
    }
}
```
(`bounds` отсортированы по началу — `functions` их так и передаёт; если нет — отсортировать на входе `discover_functions`.)
В `discover_functions` после основного цикла `while let Some(...)`: добавить семена
`data_pointer_seeds` в `found`/`queue` и прогнать цикл ещё раз (их `call`-цели). Проще всего —
вынести тело цикла в `fn drain(queue, …)` и вызвать дважды.

`CodeSource` (`vect-analysis/src/lib.rs`): `fn data_ranges(&self) -> Vec<(u64, u64)> { Vec::new() }`.
`vect-image/src/pe.rs`: `impl CodeSource for Image { fn data_ranges … self.sections.iter().filter(|s| !s.executable).map(|s| (s.start, s.end)).collect() }`.
`vect-db/src/pages.rs` `PageSource`: делегировать `parsed.data_ranges()` (или секциям образа).

- [ ] **Step 4: Ворота точности на корпусе**

Run: `cargo test -p vect-db --test corpus_gate 2>&1 | grep -E "^test result|FAILED|found|extra"`.
Если `corpus_gate` не проверяет «лишние» функции против PDB — добавить в `corpus_gate.rs` тест
`no_discovered_function_is_absent_from_pdb`, который для каждого `(exe, pdb)` считает
`found − pdb_starts` и допускает только адреса, у которых имя PDB отсутствует и которые — цель `jmp`
(thunk) или одиночный `ret`; всё остальное — падение с адресами. Числа `found` по бинарям до/после —
в журнал.

- [ ] **Step 5: Зелёный** — Run: `cargo fmt && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-analysis -p vect-image 2>&1 | grep -E "^test result|FAILED"` — 0 FAILED; `cargo test -p vect-db --test corpus_gate` — ok.
Run: `cargo run -p vect-cli --release -- functions target/release/vectre.exe | head -1` — ожидается `≥ 14600 functions` (перед этим `cargo build --release -p vect-cli`; сравнивать с копией `vectre_sample.exe` из scratchpad, не с самим собой — файл исполняемого процесса).

- [ ] **Step 6: Commit**

```bash
git add crates/vect-analysis crates/vect-image crates/vect-db
git commit -q -F - <<'EOF'
feat(analysis): seed functions from pointers in data sections, gated by sane_function

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task C3: Семена из таблиц загрузчика — TLS-callbacks, CFG, SEH

**Files:**
- Create: `crates/vect-image/src/seeds.rs`
- Modify: `crates/vect-image/src/lib.rs` (`mod seeds; pub use seeds::{SeedEntry, SeedKind};`), `crates/vect-image/src/pe.rs` (`Image::seed_entries`, хранимое поле `seeds`, заполняется в `open_pe`)
- Modify: `crates/vect-image/tests/pe_fixture/mod.rs` (секция `.rdata` 0x4000, `SIZE_OF_IMAGE = 0x5000`, `with_tls_callbacks`, `with_cfg_table`, `with_seh_table`)
- Modify: `crates/vect-db/src/queries.rs:73-79` (`functions`)
- Test: `crates/vect-image/tests/seeds_test.rs`

**Interfaces:**
- `pub struct SeedEntry { pub addr: u64, pub kind: SeedKind }`, `pub enum SeedKind { TlsCallback, GuardCf, SeHandler }`;
  `Image::seed_entries(&self) -> Vec<SeedEntry>` — по возрастанию `addr`, без дублей; дамп — пусто.

- [ ] **Step 1: Фикстура**

В `pe_fixture/mod.rs`: `pub const RDATA_RVA: u32 = 0x4000; pub const SIZE_OF_IMAGE: u32 = 0x5000;`
`section_count = 4`, `rdata_raw = edata_raw + FILE_ALIGNMENT`, `file_len = (rdata_raw + FILE_ALIGNMENT)`,
`put_section(.., b".rdata", RDATA_RVA, rdata_raw, INITIALIZED_DATA | READ)`.
Поля `Fixture`: `tls_callbacks: Vec<u32>` (RVA), `cfg_table: Vec<u32>` (RVA), `seh_table: Vec<u32>` (RVA; только x86).
Раскладка `.rdata` (смещения от `RDATA_RVA`): `0x000` — `IMAGE_LOAD_CONFIG_DIRECTORY` (64: `Size = 0x94`
в поле 0; `GuardCFFunctionTable` @0x80 = VA таблицы, `GuardCFFunctionCount` @0x88, `GuardFlags` @0x90 =
`0x0000_0500` (stride 0 → 4 байта на запись); 32: `Size = 0x5C`, `SEHandlerTable` @0x40 = VA,
`SEHandlerCount` @0x44, `GuardCFFunctionTable` @0x50, count @0x54, flags @0x58);
`0x100` — TLS directory (64: 4×u64 + 2×u32; `AddressOfCallBacks` @0x18 = VA массива; 32: 4×u32 + 2×u32,
callbacks @0x0C); `0x180` — массив callbacks (VA, ноль в конце); `0x200` — CFG-таблица (u32 RVA);
`0x300` — SEH-таблица (u32 RVA). Директории: `DIR_TLS = 9` → `(RDATA_RVA + 0x100, 0x28 | 0x18)`,
`DIR_LOAD_CONFIG = 10` → `(RDATA_RVA, Size)`. Записывать только если соответствующий `Vec` не пуст
(load config — если cfg или seh не пусты). VA = `base + rva` (`write64` для 64, `write32` для 32).

- [ ] **Step 2: Failing tests**

`crates/vect-image/tests/seeds_test.rs`:
```rust
mod pe_fixture;

use vect_image::{Image, SeedKind};

#[test]
fn tls_callbacks_cfg_table_and_seh_table_are_seeds() {
    let file = pe_fixture::x64()
        .with_tls_callbacks(vec![0x1010, 0x1020])
        .with_cfg_table(vec![0x1030, 0x1010])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let got: Vec<(u64, SeedKind)> = image.seed_entries().iter().map(|s| (s.addr, s.kind)).collect();
    assert_eq!(
        got,
        vec![
            (base + 0x1010, SeedKind::TlsCallback),
            (base + 0x1020, SeedKind::TlsCallback),
            (base + 0x1030, SeedKind::GuardCf),
        ],
        "sorted by address, duplicates folded (TLS wins over CFG for 0x1010)"
    );
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());

    let file = pe_fixture::x86().with_seh_table(vec![0x1040]).build();
    let image = Image::open(&file).expect("valid fixture");
    let got: Vec<(u64, SeedKind)> = image.seed_entries().iter().map(|s| (s.addr, s.kind)).collect();
    assert_eq!(got, vec![(image.base() + 0x1040, SeedKind::SeHandler)]);
}

#[test]
fn an_image_without_loader_tables_has_no_seeds() {
    let image = Image::open(&pe_fixture::x64().build()).expect("valid fixture");
    assert!(image.seed_entries().is_empty());
}

#[test]
fn a_cfg_entry_outside_the_image_is_dropped_not_fatal() {
    let file = pe_fixture::x64().with_cfg_table(vec![0x1030, 0x7FFF_FFF0]).build();
    let image = Image::open(&file).expect("valid fixture");
    let addrs: Vec<u64> = image.seed_entries().iter().map(|s| s.addr).collect();
    assert_eq!(addrs, vec![image.base() + 0x1030]);
}
```

- [ ] **Step 3: Красно** — Run: `cargo test -p vect-image --test seeds_test 2>&1 | grep -E "^error" | sort | uniq -c`. Expected: `E0432 SeedKind` / `E0599 seed_entries`.

- [ ] **Step 4: `seeds.rs`**

```rust
//! Семена функций из таблиц загрузчика: TLS-callbacks, CFG `GuardCFFunctionTable`
//! (все функции с взятым адресом), SEH-таблица x86. Директории читает rdex;
//! здесь — обход массивов по его структурам и отображение в адреса.

use rdex::pe_image::PeImage;
use rdex::pe_load_config::read_pe_load_config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedKind {
    TlsCallback,
    GuardCf,
    SeHandler,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedEntry {
    pub addr: u64,
    pub kind: SeedKind,
}

/// Потолок на число записей одной таблицы: число из файла — не размер аллокации.
const MAX_TABLE_ENTRIES: u64 = 1 << 20;

pub(crate) fn seeds_of_pe(pe: &PeImage) -> (Vec<SeedEntry>, Vec<String>) {
    let base = pe.base();
    let image = pe.image();
    let in_image = |rva: u64| usize::try_from(rva).ok().filter(|&r| r < image.len());
    let mut out: Vec<SeedEntry> = Vec::new();
    let mut diagnostics = Vec::new();

    match pe.tls_directory() {
        Ok(Some(tls)) => {
            for va in tls.callbacks {
                if va.checked_sub(base).and_then(in_image).is_some() {
                    out.push(SeedEntry { addr: va, kind: SeedKind::TlsCallback });
                }
            }
        }
        Ok(None) => {}
        Err(e) => diagnostics.push(format!("tls directory: {e:#}")),
    }

    match read_pe_load_config(pe) {
        Ok(Some(cfg)) => {
            let rva_table = |table_va: u64, count: u64, stride: u64, kind: SeedKind, out: &mut Vec<SeedEntry>| {
                let count = count.min(MAX_TABLE_ENTRIES);
                let Some(mut at) = table_va.checked_sub(base) else { return };
                for _ in 0..count {
                    let Some(off) = in_image(at).filter(|&o| o.checked_add(4).is_some_and(|e| e <= image.len())) else { break };
                    let rva = u64::from(u32::from_le_bytes([image[off], image[off + 1], image[off + 2], image[off + 3]]));
                    if in_image(rva).is_some()
                        && let Some(addr) = base.checked_add(rva)
                    {
                        out.push(SeedEntry { addr, kind });
                    }
                    let Some(next) = at.checked_add(stride) else { break };
                    at = next;
                }
            };
            if let Some((table, count)) = cfg.guard_cf_function_table {
                // Запись = u32 RVA + столько байт метаданных, сколько объявляет
                // `IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK` (биты 28..31 GuardFlags).
                let extra = u64::from((cfg.guard_flags.unwrap_or(0) >> 28) & 0xF);
                rva_table(table, count, 4 + extra, SeedKind::GuardCf, &mut out);
            }
            if let Some((table, count)) = cfg.se_handler_table
                && !pe.is_64_bit()
            {
                rva_table(table, count, 4, SeedKind::SeHandler, &mut out);
            }
        }
        Ok(None) => {}
        Err(e) => diagnostics.push(format!("load config directory: {e:#}")),
    }

    out.sort_by_key(|s| (s.addr, s.kind as u8));
    out.dedup_by_key(|s| s.addr);
    (out, diagnostics)
}
```
`pe.rs`: поле `seeds: Vec<SeedEntry>`, в `open_pe`: `let (seeds, seed_diag) = seeds::seeds_of_pe(&pe); diagnostics.extend(seed_diag);`;
в `open_minidump_path` — `Vec::new()`; метод:
```rust
    /// Семена функций из таблиц загрузчика (TLS-callbacks, CFG, SEH) по
    /// возрастанию адреса. У дампа пусто — до `entry_points()` в rdex.
    pub fn seed_entries(&self) -> &[SeedEntry] {
        &self.seeds
    }
```
`queries.rs::functions`: `seeds.extend(image.seed_entries().iter().map(|s| s.addr));`.

- [ ] **Step 5: Зелёный** — Run: `cargo fmt && cargo clippy -p vect-image -p vect-db --all-targets -- -D warnings && cargo test -p vect-image 2>&1 | grep -E "^test result|FAILED"` — 0 FAILED (все тесты фикстуры с новой секцией и `SIZE_OF_IMAGE`; `never_panics` покрывает новые директории мутациями). `cargo test -p vect-db --test corpus_gate` — ok, числа в журнал.

- [ ] **Step 6: Commit**

```bash
git add crates/vect-image crates/vect-db
git commit -q -F - <<'EOF'
feat(image,db): function seeds from TLS callbacks, CFG guard table and x86 SEH table

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task C4: Фрагменты `.pdata` — chunk родителя, не функция

**Files:**
- Modify: `crates/vect-image/src/directories.rs` (`FunctionBounds.parent`, `bounds_of_pe`/`bounds_of_dump_module` читают `read_unwind_info`), `crates/vect-db/src/queries.rs` (`function_bounds`/`functions`), `crates/vect-image/tests/pe_fixture/mod.rs` (`RuntimeFunction.unwind_rva`, `with_unwind_chain`)
- Test: `crates/vect-image/tests/pdata_test.rs`, `crates/vect-analysis/tests/discovery_test.rs`

**Interfaces:**
- `pub struct FunctionBounds { pub start: u64, pub end: u64, pub parent: Option<u64> }` — `parent` = начало родительской функции у записи с `UNW_FLAG_CHAININFO`.
- `vect_db::queries::function_bounds` отдаёт `&[(u64, u64)]` как раньше **только для записей без `parent`** плюс отдельный `chunk_parents(db, img) -> &BTreeMap<u64, u64>`.

- [ ] **Step 1: Фикстура**

`RuntimeFunction { begin_rva, end_rva, unwind_rva: u32 }` (0 — нет; существующие тесты — `unwind_rva: 0`;
обновить литералы в `pdata_test.rs`, `minidump_test.rs`, `never_panics.rs`, `pipeline_test.rs`, `link_test.rs`
по `grep -rn "RuntimeFunction {" crates/vect-image/tests`). `with_unwind_chain(at_rva, parent_index)`
кладёт в `.rdata` по `at_rva` `UNWIND_INFO`: `Version=1 | Flags=UNW_FLAG_CHAININFO(4)<<3` (байт `0x21`),
`SizeOfProlog=0`, `CountOfCodes=0`, `FrameRegister/Offset=0`, затем `RUNTIME_FUNCTION` родителя (12 байт:
begin/end/unwind родителя).

- [ ] **Step 2: Failing test**

```rust
#[test]
fn a_chained_entry_names_its_parent_and_is_not_a_function_of_its_own() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020, unwind_rva: 0 },
            RuntimeFunction { begin_rva: 0x1040, end_rva: 0x1060, unwind_rva: pe_fixture::RDATA_RVA + 0x400 },
        ])
        .with_unwind_chain(pe_fixture::RDATA_RVA + 0x400, 0)
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let b = image.function_bounds();
    assert_eq!(b.len(), 2);
    assert_eq!(b[0].parent, None);
    assert_eq!(b[1].parent, Some(base + 0x1000), "{b:?}");
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}
```
И в `crates/vect-analysis/tests/discovery_test.rs` (или `vect-db` `functions`-тест на фикстуре): функция
с фрагментом → в `functions()` один вход `base+0x1000`, не два.

- [ ] **Step 3: Красно** — Run: `cargo test -p vect-image --test pdata_test chained 2>&1 | grep -E "^error|^test "`. Expected: `E0063 missing field parent` / `E0560`.

- [ ] **Step 4: Реализация**

`directories.rs::bounds_from_table(base, table, unwind: impl Fn(u32) -> Option<UnwindInfo>)`: для записи с
`unwind_info & 1 == 0` читать `rdex::read_unwind_info(pe, rva)` (для дампа — `read_unwind_info_from_memory`, если
есть; иначе `parent: None`), `flags & UNW_FLAG_CHAININFO` → `parent = base + chained.begin` (rdex `UnwindInfo`
несёт `chained: Option<PeRuntimeFunction>` — сверить имя поля в `pe_exception.rs`; если chain читается
отдельно — прочитать 12 байт по `unwind_rva + 4 + 2*count` (+2 для выравнивания при нечётном `count`)
через `pe.image()` с `get`). `parent` ссылается на `begin` родителя; если тот сам chained — брать его
`parent` (до `MAX_CHAIN_DEPTH` rdex).
`queries.rs`: `function_bounds` фильтрует `parent.is_none()`; `chunk_parents` — карта `start → parent`;
`functions` не сеет фрагменты (они не в `bounds`), `discover_functions` получает `bounds` без фрагментов,
но `Owner`/`tail_jumps` — с полными диапазонами (передать `all_bounds` вторым параметром или оставить
фрагменты в `bounds` и исключить их только из семян — выбрать второе: **минимальная правка**:
`discover_functions(code, dis, seeds, bounds, seed_bounds: bool)` → проще: перед вызовом
`seeds.extend(bounds без parent)`, а в `discover_functions` цикл `for &addr in seeds.iter().chain(bounds…)`
заменить на `seeds` только; `bounds` остаются для `limit`/`Owner`).

- [ ] **Step 5: Зелёный** — Run: `cargo fmt && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-image -p vect-analysis -p vect-db 2>&1 | grep -E "^test result|FAILED"` — 0 FAILED; `corpus_gate` числа в журнал (полнота против PDB не должна упасть: фрагмент не начало функции в PDB).

- [ ] **Step 6: Commit**

```bash
git add crates/vect-image crates/vect-analysis crates/vect-db
git commit -q -F - <<'EOF'
feat(image,db): chained .pdata entries are chunks of their parent, not functions

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task C5: `xtask functions-audit` и ворота C

**Files:**
- Create: `xtask/src/functions_audit.rs`; Modify: `xtask/src/main.rs` (подкоманда)
- Modify: `docs/superpowers/journals/2026-09-18-ida-parity-journal.md` (раздел C — числа)

- [ ] **Step 1: `functions-audit <exe>`**

Порт `scratchpad/pdata_stats.py` + `rdata_ptrs.py` на Rust через `vect_db::open_path` + `vect_image`:
печатает `pdata=N ours=M missing_pdata=K data_pointer_targets_without_function=L (preceded by padding: P)`
и первые 10 адресов `L`. Использует `functions(&db, img)`, `image.function_bounds()`, скан
`image.sections()` неисполняемых по `ptr` слотам.

- [ ] **Step 2: Прогон**

Run: `cargo run -p xtask -- functions-audit scratchpad/vectre_sample.exe` (копия, см. C2) и на
`corpus/build/lua-x64-O2.exe`, `calls-x64-Od.exe`. Ожидание на `vectre_sample.exe`: `missing_pdata=0`,
`L < 20`, `ours ≥ 14600`. Числа — в журнал.

- [ ] **Step 3: Commit**

```bash
git add xtask docs/superpowers/journals
git commit -q -F - <<'EOF'
chore(xtask): functions-audit — .pdata coverage and data-pointer targets without a function

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

# Часть L — листинг на `egui-listing` (крейт владельца; «скоро будет доработан», 2026-09-19)

Крейт `D:/GitHub/Rust_Projects/egui-custom-mods/egui-listing` (≈5 600 строк: `source.rs`, `types.rs`, `builder.rs`,
`widget.rs`, `arrows.rs`, `xref.rs`, `history.rs`, `bookmarks.rs`, `keymap.rs`, `popups.rs`, `edit.rs`, `clipboard.rs`,
`theme.rs`) задаёт контракт, который наш листинг должен реализовать:
```rust
pub trait ListingSource {
    fn line_count(&self) -> usize;                                   // обязательно
    fn build_line(&self, index: usize, out: &mut LineBuilder<'_>);   // обязательно; ≈50–100 вызовов/кадр
    fn find_by_address(&self, addr: u64) -> Option<usize>;           // обязательно; O(log n)
    fn version(&self) -> u64;                                        // обязательно; меняется при любом сдвиге индексов
    fn resolve_symbol(&self, name: &str) -> Option<u64> { None }     // Ctrl+G по имени
    fn xrefs_to(&self, addr, out: &mut Vec<Xref>) {}  fn xrefs_from(..) {}
    fn line_arrows(&self, visible: Range<usize>, out: &mut Vec<JumpArrow>) {}
    fn function_header_line(&self, line: usize) -> Option<usize> { None }   // sticky header
    fn analysis_progress(&self) -> Option<(u64, u64)> { None }
    fn line_mark(&self, index: usize) -> Option<LineMark> { None }
}
Line { kind: LineKind::{Instruction,Data,FunctionHeader,BlockLabel,Comment,Separator,Blank}, address: Option<u64>,
       segment: SmolStr, bytes: SmallVec<[u8;16]>, mnemonic: Option<Token>, operands: SmallVec<[Token;12]>,
       comment: Option<Token>, block_start: bool }
Token { text, class: TokenClass::{Mnemonic,Register,Immediate,Address,Symbol,Label,String,Keyword,Punct,Comment,Plain},
        symbol: Option<SymbolId>, link: Option<LinkTarget>, editable: Option<EditableRole>, highlight_key }
```
**Решение контроллера (2026-09-19):** задачи B2 (шапка функции), B3 (токены), B4 (данные по типу), B5 (шапка документа),
B7 (стрелки), B8 (курсор/выделение/копирование/клавиши — всё это в виджете) и B9 (комментарии/«создать функцию» — через
`EditableRole`/события виджета) выполняются **как реализация `ListingSource`**, а не под временный `listing_doc_view.rs`:
воркер строит строки сразу в терминах `Token`/`LineKind` (токены — не подстановка строк, B3), документ хранит их по
чанкам и отдаёт по глобальному индексу (префиксные суммы длин чанков; несчитанный чанк = одна строка `Pending`,
`version` бампается при приходе чанка — виджет переносит курсор и прокрутку по адресу). `listing_doc_view.rs` удаляется
в L1. Крейт готов (владелец, 02:45). Порядок: A11 → A10 → S1 → L1a → L1b → A12 → A13 → C1–C5 → D1–D3 → B-контент (B2 шапка из снимка, B4 данные по типу, B6 «Строки», B9 сохранение комментариев) → A14.

### Task L1a: Токены из декодера; `ListingDoc` с глобальным индексом строк; `ListingSource` над ним

Владелец 2026-09-19 02:45: «`egui-listing` полностью готов и актуализирован — обязательно ознакомься и правильно
интегрируй». Крейт: `D:/GitHub/Rust_Projects/egui-custom-mods/egui-listing` (≈6 800 строк; `README.md` — обязательное чтение;
`src/source.rs` — `ListingSource`; `builder.rs` — `LineBuilder::{kind,address,segment,bytes,block_start,mnemonic,register,
immediate,address_ref,symbol_ref,label_ref,string_ref,punct,keyword,plain,label,block_label,comment,token,line_mut}`;
`types.rs` — `Line`, `LineKind`, `Token`, `TokenClass`, `SymbolId(u64)`, `LinkTarget`, `JumpArrow`, `ArrowKind`, `Xref`,
`XrefKind`, `LineMark`, `AddrFormat`; `state.rs` — `ListingState::{new,cursor_line,cursor_address,scroll_to_line,goto_address,
visible_range,visible_line,..}`; `widget.rs::listing(ui, id, &src, &cfg, &theme, &keymap, &mut state) -> ListingEvents`;
`events.rs`; `config.rs::ListingConfig`; `theme.rs::ListingTheme::{dark,light,ida}`; `examples/demo.rs`; `tests/basic.rs`).
Крейт **не редактировать**; нестыковки — в `../egui-custom-mods/docs/VECTRE-FEEDBACK.md`.

**Files:**
- Modify: `crates/vect-disasm/src/lib.rs` — `Decoded` получает `tokens: Vec<Tok>`; `pub struct Tok { pub kind: TokKind, pub text:
  String }`, `pub enum TokKind { Mnemonic, Prefix, Register, Number, LabelAddress, FunctionAddress, Keyword, Operator, Punct,
  Directive, Data, Text }` — проекция `iced_x86::FormatterTextKind` через свой `FormatterOutput` (`write(&mut self, text, kind)`),
  `text` остаётся конкатенацией (старые потребители не меняются). Тест: `mov rcx,[rsi+8]` → `[Mnemonic "mov", Text " ",
  Register "rcx", Punct ",", Punct "[", Register "rsi", Operator "+", Number "8", Punct "]"]` (точные kind'ы — по тому, что
  реально отдаёт iced 1.21; зафиксировать снимком).
- Modify: `crates/vect-ui/src/listing_doc.rs` — строки чанка хранятся как `egui_listing::Line` (не наш enum): `Section`-баннер
  → `LineKind::Comment` (`; ═══ .text 140001000–140458000 code ═══`) + `Separator`; `Entry`/`Function` → `LineKind::
  FunctionHeader` (`name proc near`: `label(name, SymbolId(addr))` + `keyword("proc near")`); `Insn` → `Instruction` с mnemonic/
  operands-токенами; `Data` → `LineKind::Data` (`db 48h, 83h, …`); `Gap` → `Comment` («; … bytes not mapped»); несчитанный чанк →
  одна строка `Comment` («; computing …», текст передаётся при создании документа — i18n через `Key`). Глобальный индекс:
  `chunk_index: Vec<ChunkSpan { key, first_line, lines }>` в порядке адресов по всем секциям (несчитанный = 1 строка);
  `pub fn line_count()`, `pub fn line(global) -> Option<&Line>`, `pub fn line_of_addr(addr) -> Option<usize>` (чанк по
  `chunk_key`, внутри — `partition_point` по адресам строк; адрес внутри инструкции → её строка), `pub fn version() -> u64`
  (инкремент на `insert_chunk`/вытеснение/`clear_chunks`), `pub fn function_header_before(global) -> Option<usize>`,
  `pub fn arrows_in(range) -> Vec<JumpArrow>` (из `ChunkArrows` — воркер отдаёт переходы как пары адресов, документ переводит
  в индексы строк на запрос). `CHUNK_CACHE` остаётся 64. Старые `Pos`/`lines_from`/`step_*`/`missing_around` — удалить в L1b,
  здесь — оставить компилирующимися (навигатор `navmap.rs` читает `fraction_of/addr_at_fraction` — они остаются).
- Modify: `crates/vect-ui/src/worker.rs::build_chunk` — строит `egui_listing::Line` через `LineBuilder`: `symbol_ref(name,
  SymbolId(target), Some(target))` для целей `call`/`jmp` с известным именем (карта `names` + `sub_XXXX` для найденных
  функций), `label_ref("loc_XXXX", ..)` для внутрифункциональных переходов, `address_ref` для прочих адресов, `immediate`/
  `register`/`punct`/`keyword` по `TokKind`; `block_start` на целях переходов внутри чанка; `Msg::ListingChunk` несёт
  `Vec<Line>` + `Vec<(u64 from, u64 to, ArrowKind)>`.
- Create: `crates/vect-ui/src/listing_source.rs` — `pub struct DocSource<'a> { doc: &'a ListingDoc, functions: &'a [FunctionRow],
  progress: Option<(u64,u64)> }` + `impl ListingSource for DocSource<'_>`: `line_count`, `build_line` (копия сохранённой
  строки в `out.line_mut()`), `find_by_address`, `version`, `resolve_symbol` (`name`, `name+0x30`, `0x…`/`…h` — по
  `functions`), `function_header_line`, `analysis_progress`, `line_arrows`; `xrefs_to/from` — L1b.
- Test: `crates/vect-disasm` (токены), `listing_doc.rs` (индекс с несчитанными чанками; `line_of_addr` внутри инструкции;
  `version` растёт на insert/evict; `function_header_before`), `listing_source.rs` (контракт: `line_count == Σ`, `build_line`
  воспроизводит сохранённую строку, `resolve_symbol("main+0x10")`), `worker.rs` (чанк lua-x64: первая строка функции —
  `FunctionHeader`, `call` → `symbol_ref` с `SymbolId`, `jmp short` внутрь функции → `label_ref` + `block_start` на цели).

- [ ] TDD по списку → `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-disasm
  -p vect-ui` → commit через файл: `feat(listing): decoder tokens, ListingDoc with a global line index, ListingSource over
  the document` + trailer. `listing_doc_view.rs` в этой задаче ещё рисует старый вид — адаптировать минимально (строки из
  `egui_listing::Line`: текст = mnemonic + operands), чтобы приложение работало между L1a и L1b.

### Task L1b: Виджет `egui_listing` в приложении; события; `listing_doc_view.rs` удалён

**Files:**
- Modify: `Cargo.toml` (path-dep `egui-listing`), `crates/vect-ui/Cargo.toml`, `crates/vect-ui/src/theme.rs` (`listing_theme()
  -> ListingTheme` из палитры: фон/текст/классы токенов/выделение/стрелки), `app.rs` (`workspace`/`PaneBehavior`: вместо
  `doc_pane` — `egui_listing::listing(ui, Id::new(("listing", image_id)), &DocSource{..}, &cfg, &theme, &keymap, &mut state)`;
  `ListingState` — на образ в `ImageTables`; `ListingConfig { addr_format: AddrFormat::Segment /* .text:0000000140001000 */,
  bytes_max: 8, mnemonic_width: 8, comment_column: 40, selection: Multi, editable: true, auto_scroll_on_append: false,
  sticky_header: true, block_striping: true, context_menu: true, keyboard_nav: true, ..Default }`, `KeyMap::default()`),
  `view.rs`, `navmap.rs` (навигатор → `state.goto_address`), `worker.rs` (запрос недостающих чанков по `state.visible_range()`
  ± запас вместо `missing_around`; `Job::Xrefs { addr }` → `Msg::Xrefs` → кэш `BTreeMap<u64, Vec<Xref>>` на образ для
  `xrefs_to`; `xrefs_from` — по ссылкам строки, дефолт крейта), `i18n.rs` (ключи старого вида убрать, новые — статусы).
- Delete: `crates/vect-ui/src/listing_doc_view.rs`, `doc_events`, `Pos`/`lines_from`/`step_*`/`missing_around` в `listing_doc.rs`.
- События (`ListingEvents`): `cursor_moved` → статус-бар `seg:addr` + функция; `navigated(addr)` → `select_function` функции,
  содержащей адрес, синхронизация Функций/Сегментов (A8-механизм `synced_rva`); `symbol_renamed` → `rename_function`
  (существующий путь → карта имён → перестроение чанков); `comment_edited` → комментарии на образ `BTreeMap<u64, String>` в
  `ViewState` + перестроение строки (сохранение в `.vectre` — B9); `follow_failed` → статус; `find_requested` → открыть окно
  «Поиск»; `xrefs_shown(addr)` → `Job::Xrefs`; `hovered_token` — ничего (B4 добавит строки); `context` — меню крейта.
  Внешние переходы (Функции/Сегменты/навигатор/goto из окон) → `state.goto_address(addr)`; `listing_scroll_to` удалить.
- Test: headless — рисует `.text:0000000140001000` и mnemonic-токен первой строки; `navigated` синхронизирует выделение
  Функций; приход чанка (`version` бамп) сохраняет адрес курсора; `symbol_renamed` переименовывает; `comment_edited`
  показывает `; текст` на следующем кадре; `Ctrl+G` (через `KeyMap`) — открывается popup крейта (проверка по фигурам).
- Визуально (обязательно): release, `lua-x64-O2.exe` и `lua-x86-O2.exe`, снимки только своего окна: адрес `сегмент:VA`, байты,
  мнемоника/операнды в цветах, sticky-шапка функции, стрелки переходов на функции с циклом, статус-бар.

- [ ] TDD → ворота → commit через файл: `feat(ui): listing on egui-listing — tokens, arrows, sticky header, IDA keys; listing_doc_view
  removed` + trailer.

# Часть B — детали листинга

### Task B1: `сегмент:адрес` по разрядности

**Files:**
- Modify: `crates/vect-ui/src/listing_doc_view.rs:68-70` (`format_addr` → `format_seg_addr(doc, addr, bits)`), `ADDR_W` — по ширине самого длинного имени секции + hex; вызовы `doc_pane(ui, doc, top, selected, scroll_to, bits)`
- Modify: `crates/vect-ui/src/app.rs` (`PaneBehavior` передаёт `bits`)
- Test: `crates/vect-ui/src/listing_doc_view.rs`

- [ ] **Step 1: Failing test**

```rust
    #[test]
    fn address_column_is_segment_colon_va_by_width() {
        let doc = ListingDoc::new(vec![DocSection { name: ".text".into(), start: 0x1_4000_1000, end: 0x1_4000_2000, executable: true }]);
        assert_eq!(format_seg_addr(&doc, 0x1_4000_1090, 64), ".text:0000000140001090");
        let doc32 = ListingDoc::new(vec![DocSection { name: ".aaz2".into(), start: 0x1000_1000, end: 0x1000_2000, executable: true }]);
        assert_eq!(format_seg_addr(&doc32, 0x1000_1058, 32), ".aaz2:10001058");
        assert_eq!(format_seg_addr(&doc32, 0x2000_0000, 32), "20000000", "outside every section: bare VA");
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui address_column_is 2>&1 | grep -E "^error"`. Expected: `E0425 format_seg_addr`.

- [ ] **Step 3: Реализация**

```rust
fn format_seg_addr(doc: &ListingDoc, addr: u64, bits: u32) -> String {
    let va = crate::shell::format_va(addr, bits);
    match doc.sections().iter().find(|s| (s.start..s.end).contains(&addr)) {
        Some(s) if !s.name.is_empty() => format!("{}:{va}", s.name),
        _ => va,
    }
}
```
`ADDR_W` → вычисляется в `doc_pane`: `(max_name_len + 1 + hex_digits) * char_w + 12`, где `char_w` —
ширина «0» моноширинным шрифтом (`ui.fonts(|f| f.glyph_width(&font, '0'))`). Все `format_addr(*addr)`
→ `format_seg_addr(doc, *addr, bits)`.

- [ ] **Step 3b: Клик по сегменту всегда переносит листинг в начало сегмента** (добавлено 2026-09-18 23:20 после
  жалобы владельца: клик по `.pdata`/`.rdata` ничего не делает и пишет «В секции нет функций»).

  Сейчас `App::section_clicked` (`app.rs`, ≈2150) ищет первую функцию внутри секции и, не найдя, ставит
  `ViewStatus::NoFunctionsInSection`. Документ листинга (`worker::doc_sections` + `build_chunk`) уже
  покрывает **все** секции — данные рендерятся как `Line::Data` по 16 байт — поэтому переход возможен всегда.

  Failing test (`app.rs`, рядом с существующим тестом на `NoFunctionsInSection`, ≈5268): секция без функций
  → после клика `view.selected_listing() == Some(start)` и `listing_scroll_to == Some(start)`, статус **не**
  `NoFunctionsInSection`. Реализация: если функция в секции есть — как сейчас (выделить её и перейти);
  если нет — `self.view.select_listing(start); self.listing_scroll_to = Some(start);` (выделение функции
  не трогать). `ViewStatus::NoFunctionsInSection` и `Key::StatusNoFunctionsInSection` удалить
  (`Key::ALL.len()` −1; RU/EN строки убрать), старый тест переписать на новое поведение.

  Проверка вручную (обязательно): `target/release/vect-ui.exe corpus/build/lua-x64-O2.exe`, клик по `.rdata`
  и `.pdata` в «Сегменты» — листинг показывает `.pdata:0000000140xxxxxx` и байты `db …`; скрин через
  `shot_window.ps1` в отчёт.

- [ ] **Step 4: Зелёный + commit**

Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`.
```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): listing address column is segment:VA, hex width by image bits

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task S1: Звуковой сигнал о завершении автоанализа

Добавлено 2026-09-18 23:20 по требованию владельца: «встроить звуковое оповещение о завершении
автоанализа: `app/en_rex_autoanalysis_complete.mp3` для английской версии, `app/vectre_autoanalysis_ru.mp3`
для русской».

**Files:**
- Create: `crates/vect-ui/src/sound.rs` — `Cue`, `Sound`
- Modify: `Cargo.toml` (`[workspace.dependencies] rodio = { version = "<актуальная>", default-features = false, features = ["symphonia-mp3"] }` — точное имя фичи проверить в `Cargo.toml` крейта rodio из реестра после `cargo add`; если у текущей версии mp3-декодер называется иначе (`mp3`, `symphonia`), взять то, что есть), `crates/vect-ui/Cargo.toml` (`rodio.workspace = true`), `crates/vect-ui/src/lib.rs` (`mod sound;`), `crates/vect-ui/src/app.rs` (поле `sound: Sound`; вызов в `autoanalyze_settle` рядом с `maybe_autosave_after_autoanalyze`)
- Test: `crates/vect-ui/src/sound.rs`, `crates/vect-ui/src/app.rs`

**Interfaces:**
```rust
/// Событие, у которого есть звук. Файлы вшиты в бинарник (`include_bytes!`) —
/// `vect-ui.exe` не зависит от папки `app/` рядом с собой.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cue { AutoanalysisComplete }

impl Cue {
    /// Байты mp3 для локали: RU — `app/vectre_autoanalysis_ru.mp3`, EN — `app/en_rex_autoanalysis_complete.mp3`.
    pub(crate) fn bytes(self, locale: Locale) -> &'static [u8];
}

/// Проигрыватель: устройство открывается лениво при первом сигнале и живёт до конца
/// сессии; воспроизведение не блокирует UI-поток; без устройства (нет звука, CI) —
/// молча ничего, один `tracing::warn!` на сессию.
pub(crate) struct Sound { /* Option<(OutputStream, OutputStreamHandle)> + флаг «уже предупреждали» */ }

impl Sound {
    pub(crate) fn new() -> Self;
    pub(crate) fn play(&mut self, cue: Cue, locale: Locale);
}
```

- [ ] **Step 1: Failing tests**

```rust
// sound.rs
#[test]
fn every_cue_has_a_decodable_mp3_for_both_locales() {
    for locale in [Locale::Ru, Locale::En] {
        let bytes = Cue::AutoanalysisComplete.bytes(locale);
        assert!(bytes.len() > 10_000, "{locale:?}: embedded file is empty");
        let dec = rodio::Decoder::new(std::io::Cursor::new(bytes)).expect("mp3 decodes");
        assert!(dec.total_duration().map_or(true, |d| d.as_millis() > 200));
    }
}

#[test]
fn ru_and_en_cues_are_different_files() {
    assert_ne!(Cue::AutoanalysisComplete.bytes(Locale::Ru), Cue::AutoanalysisComplete.bytes(Locale::En));
}

// app.rs — по образцу kick_autoanalyze_serves_the_current_tab_first_and_pauses_per_image
#[test]
fn autoanalysis_completion_plays_the_cue_once_per_image() {
    // очередь из 2 RVA → два Msg::Snapshot → settle → ровно один Cue::AutoanalysisComplete;
    // пауза/возобновление сигнал не даёт; второй образ — свой сигнал.
    // Для теста Sound хранит `played: Vec<(Cue, Locale)>` за cfg(test) или сигнал идёт через
    // метод `App::on_autoanalysis_complete(image_id)`, который тест проверяет по счётчику.
}
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui sound:: 2>&1 | grep -E "^error"`. Expected: `E0432 sound`.

- [ ] **Step 3: Реализация**

`Cue::bytes`: `include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../app/vectre_autoanalysis_ru.mp3"))` и
`…/app/en_rex_autoanalysis_complete.mp3`. `Sound::play`: при первом вызове `rodio::OutputStream::try_default()`
(точную сигнатуру — из исходников rodio в реестре, она менялась между версиями); `Decoder::new(Cursor::new(bytes))`
→ `handle.play_raw(dec.convert_samples())` или `Sink`; ошибки — `tracing::warn!` один раз. Вызов: в
`autoanalyze_settle` после `finish()` — `self.sound.play(Cue::AutoanalysisComplete, self.locale())`, но только если
у образа `total > 0` (пустая очередь — не «завершение»). Сигнал — один на образ на прогон; пауза не считается.

- [ ] **Step 4: Ручная проверка** — `cargo build --release -p vect-ui`, открыть `corpus/build/calls-x64-Od.exe`
  (74 функции, автоанализ секунды), дождаться `[74/74]` — звук должен прозвучать один раз; переключить язык
  в настройках на English, открыть другой образец — английский сигнал. В отчёт: что слышали.

- [ ] **Step 5: Зелёный + commit** — `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-ui`.
  Сообщение через файл (`git commit -F <file>`):
  ```
  feat(ui): sound cue when autoanalysis of an image completes — RU/EN mp3 embedded, device opened lazily

  Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
  ```

---

### Task B2: Шапка функции из снимка; чанк перестраивается по снимку

**Files:**
- Modify: `crates/vect-ui/src/view.rs` (`FunctionSnapshot { header: Vec<String>, stack_vars: Vec<(String, String)>, labels: Vec<u64> }`)
- Modify: `crates/vect-ui/src/worker.rs` (`function_header_lines`, `stack_var_lines`, в снимок; `build_chunk` эмитит `Comment`/`StackVar`/`Label`; `Job::ListingChunk` получает `headers: Arc<BTreeMap<u64, HeaderBlock>>`)
- Modify: `crates/vect-ui/src/listing_doc.rs` (`Line::{Comment, StackVar, Label}`, `clear_chunks_in`), `listing_doc_view.rs` (печать), `app.rs` (`on_snapshot` → инвалидация чанков функции + `request_chunks`)
- Test: `crates/vect-ui/src/worker.rs`, `crates/vect-ui/src/listing_doc.rs`

**Interfaces:**
- `Line::Comment { addr: u64, text: String }`, `Line::StackVar { addr: u64, name: String, decl: String }`, `Line::Label { addr: u64, name: String }`.
- `HeaderBlock { header: Vec<String>, stack_vars: Vec<(String, String)>, labels: Vec<u64>, end: u64 }` в `view.rs`; `ViewState::header_blocks(image_id) -> Arc<BTreeMap<u64, HeaderBlock>>` (пересобирается при `snapshots_version` изменении, кэш).
- `ListingDoc::clear_chunks_in(&mut self, start: u64, end: u64)`.

- [ ] **Step 1: Failing test — текст шапки из `signature`/`frame`/`xrefs`**

В `worker.rs` тесты (корпус `calls-x64-Od.exe` уже используется соседними тестами):
```rust
    #[test]
    fn function_header_names_convention_params_and_frame() {
        let path = corpus("calls-x64-Od.exe");
        let slot = open_slot(&path, None).expect("corpus");
        let funcs = functions_of(&slot.db, slot.img).clone();
        let addr = funcs[2];
        let names = BTreeMap::new();
        let h = function_header_lines(&slot, addr, &names);
        assert!(h.header[0].contains("__fastcall") || h.header[0].contains("win64"), "{:?}", h.header);
        assert!(h.header[0].contains("a5") || h.header[0].contains("int"), "{:?}", h.header);
        assert!(h.header.iter().any(|l| l.starts_with("preserved:")), "{:?}", h.header);
        assert!(h.header.iter().any(|l| l.contains("frame: balanced")), "{:?}", h.header);
        assert!(h.stack_vars.iter().any(|(n, _)| n.starts_with("arg_")), "{:?}", h.stack_vars);
        assert!(h.end > addr);
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui function_header_names 2>&1 | grep -E "^error"`. Expected: `E0425 function_header_lines`.

- [ ] **Step 3: Реализация в воркере**

```rust
/// Шапка функции для листинга — из `signature`, `frame`, `call_graph`. Зовётся
/// при построении снимка (воркер), не при прокрутке.
pub(crate) fn function_header_lines(slot: &Opened, addr: u64, names: &BTreeMap<u64, String>) -> HeaderBlock {
    use vect_decomp::frame::SlotKind;
    let f = Function::new(&slot.db, addr);
    let abi = vect_db::abi_of(&slot.db, slot.img); // сверить имя: используется в decomp_query::signature
    let sig = vect_db::signature(&slot.db, slot.img, f);
    let frame = vect_db::frame(&slot.db, slot.img, f);
    let name = names.get(&addr).cloned().unwrap_or_else(|| format!("sub_{addr:X}"));
    let ptr = slot.bits / 8;
    let mut header = Vec::new();

    let s = &sig.value;
    let params: Vec<String> = s
        .params
        .iter()
        .map(|p| format!("{} a{}", vect_print::param_c_type(p, ptr), p.index + 1))
        .collect();
    let ret = s.ret.as_ref().map(|r| vect_print::return_c_type(r, ptr)).unwrap_or_else(|| "void".into());
    let conv = vect_print::convention_keyword(s.convention);
    header.push(format!("{ret} {conv} {name}({})   ; {}", params.join(", "), vect_print::confidence_word(s.confidence)));
    let preserved: Vec<String> = s.preserved.iter().map(|v| vect_print::varnode_name(v, &abi)).collect();
    let fr = &frame.value;
    let frame_word = if frame.refused.is_empty() { "balanced".to_string() } else { frame.refused[0].to_string() };
    header.push(format!(
        "preserved: {} · frame: {frame_word} · returns: {} · tails: {}{}",
        preserved.join(" "),
        fr.returns.len(),
        fr.tails.len(),
        if s.noreturn { " · noreturn" } else { "" }
    ));
    let graph = call_graph(&slot.db, slot.img);
    if let Some(callers) = graph.callers.get(&addr) {
        for site in callers.iter().take(8) {
            let from = *site; // адрес инструкции call
            let (fname, off) = enclosing_function(&slot.db, slot.img, from, names);
            let dir = if from < addr { '↑' } else { '↓' };
            header.push(format!("CODE XREF: {fname}+{off:X} {dir}p"));
        }
    }
    let mut stack_vars = Vec::new();
    for slot_ in &fr.slots {
        let decl_w = match slot_.size { 1 => "byte", 2 => "word", 4 => "dword", 8 => "qword", _ => "byte" };
        let (nm, decl) = match slot_.kind {
            SlotKind::ReturnAddress => continue,
            SlotKind::Arg { index } => (format!("arg_{:X}", slot_.offset), format!("{decl_w} ptr {:X}h ; a{}", slot_.offset, index + 1)),
            SlotKind::Home { index } => (format!("home_{index}"), format!("{decl_w} ptr {:X}h", slot_.offset)),
            _ if slot_.offset < 0 => (format!("var_{:X}", -slot_.offset), format!("{decl_w} ptr -{:X}h", -slot_.offset)),
            _ => (format!("arg_{:X}", slot_.offset), format!("{decl_w} ptr {:X}h", slot_.offset)),
        };
        stack_vars.push((nm, decl));
    }
    let cfg = cfg_of(&slot.db, slot.img, f);
    let end = cfg.blocks().map(|(_, b)| b.end).max().unwrap_or(addr);
    let mut labels: Vec<u64> = cfg.blocks().filter(|(id, _)| Some(*id) != cfg.entry()).map(|(_, b)| b.start).collect();
    labels.sort_unstable();
    HeaderBlock { header, stack_vars, labels, end }
}
```
Помощники `vect_print::{param_c_type, return_c_type, convention_keyword, confidence_word, varnode_name}` —
если в `vect-print` их нет в таком виде, добавить туда как `pub fn` рядом с `param_location`/`signature`
(тексты — те же, что печатает CLI `signature`). `enclosing_function(db, img, addr, names)` — функция с
наибольшим началом `≤ addr` из `functions_of`; смещение `addr − start`.

Снимок: `let hb = function_header_lines(slot, addr, &names);` → `FunctionSnapshot { header: hb.header, stack_vars: hb.stack_vars, labels: hb.labels, end: hb.end, … }`.

- [ ] **Step 4: Документ и печать**

`listing_doc.rs`: три варианта `Line`, `addr()` для них; `clear_chunks_in(start, end)`: удалить ключи
`chunk_key(start)..=chunk_key(end - 1)` из `chunks` и `lru`. Тест:
```rust
    #[test]
    fn clearing_a_range_forgets_only_the_chunks_it_touches() {
        let mut doc = ListingDoc::new(vec![DocSection { name: ".text".into(), start: 0x1000, end: 0x5000, executable: true }]);
        for k in [0x1000u64, 0x2000, 0x3000, 0x4000] { doc.insert_chunk(k, vec![Line::Gap { start: k, end: k + 0x1000 }]); }
        doc.clear_chunks_in(0x2800, 0x3100);
        assert!(doc.has_chunk(0x1000) && !doc.has_chunk(0x2000) && !doc.has_chunk(0x3000) && doc.has_chunk(0x4000));
    }
```
`build_chunk(slot, key, names, headers)`: при `Line::Function { addr }` — после неё, если
`headers.get(&addr)` есть: `Comment` на каждую строку `header`, `StackVar` на каждую пару, затем
`Line::Function`; иначе — `Comment { text: "analysis pending" }` (i18n не нужен: листинг —
английский, как мнемоники). `Label { addr, name: format!("loc_{addr:X}") }` перед инструкцией с адресом
из `labels` любой функции чанка. `annotate` в B3 подставит `loc_X` в операнды.
`listing_doc_view.rs`: `Comment` — `; text` цветом `muted`, без байтов; `StackVar` — `name = decl`
столбцом от `x0 + ADDR_W`; `Label` — `name:` цветом `accent`.
`app.rs`: в обработчике `Msg::Snapshot`/`on_snapshot(image_id, rva, …)` после `set_snapshot`:
`if let Some(doc) = self.docs.get_mut(&image_id) { doc.clear_chunks_in(addr, end.max(addr + 1)); }` и
`self.request_chunks(image_id, &doc.missing_around(top, PREFETCH, PREFETCH))` — чанки видимой области
перестроятся с шапкой. `Job::ListingChunk` получает `headers: Arc<BTreeMap<u64, HeaderBlock>>` из
`ViewState::header_blocks(image_id)` (кэш по `snapshots_version`).

- [ ] **Step 5: Зелёный** — Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"` — 0 FAILED. Ручной прогон lua-x64-O2.exe: клик по функции → «analysis pending» → через секунду шапка с сигнатурой; PgDn по `.text` без роста CPU (диспетчер задач, 10 с в простое).

- [ ] **Step 6: Commit**

```bash
git add crates/vect-ui crates/vect-print
git commit -q -F - <<'EOF'
feat(ui): function header in the listing — signature, preserved/frame, CODE XREF, stack vars, loc_ labels

Computed in the worker when the snapshot is built; the chunk is rebuilt when the snapshot lands.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B3: Операнды — токены (`tokens.rs`), имена строк и меток

**Статус (2026-09-22): большая часть покрыта L1a/L1b.** Токены операндов пришли из
`egui_listing::TokenClass::{Mnemonic, Register, Immediate, Address, Symbol, Label, String, Keyword,
Punct, Comment, Plain}`; сборка — в `crates/vect-ui/src/line_build.rs::tokens_for_insn`
(`symbol_ref`/`label_ref`/`address_ref`/`register`/`immediate`/`punct`/`keyword`). Клик по токену
разрешает виджет; события `follow_failed`/`navigated`/`hovered_token` — в `listing_pane::on_listing_frame`.
**Осталось только одно — подстановка строковых литералов** (`lea rcx,[aHelloS] ; "Hello, %s"`):
операнд с указателем на строку сейчас идёт как `address_ref` без имени/комментария, потому что нет
индекса строк. Индекс приезжает в B6 (`Image::strings` + `StrEntry`), после B6 `line_build` должен
получить `strings: &BTreeMap<u64, StrEntry>` и подставлять `TokenClass::String` + хвостовой
`TokenClass::Comment` с текстом. Оригинальный план ниже — оставлен как техническая справка (файлы
`tokens.rs`/`listing_doc_view.rs` не создаются: заменены `line_build.rs` и внешним виджетом).

**Files (original — outdated):**
- ~~Create: `crates/vect-ui/src/tokens.rs`; Modify: `lib.rs` (`pub mod tokens;`)~~
- ~~Modify: `crates/vect-ui/src/listing_doc.rs`, `worker.rs`, `listing_doc_view.rs`~~
- **B3-remainder files:** `crates/vect-ui/src/line_build.rs` (принять `strings: &BTreeMap<u64, StrEntry>`, менять `Address`-токен на `String`-токен + `Comment` с `"text"`), `crates/vect-ui/src/worker.rs::build_chunk` (передавать `strings` в билдер), `Job::ListingChunk { strings }` (после B6 `Job::Strings`).

**Interfaces:**
- `pub enum TokenKind { Mnemonic, Register, Number, Address { target: u64 }, Name { target: u64 }, Str { target: u64 }, Label { target: u64 }, Punct, Comment }`
- `pub struct Token { pub kind: TokenKind, pub text: String }`; `Token::target(&self) -> Option<u64>`.
- `pub struct StrEntry { pub name: String, pub text: String, pub kind: StringKind, pub len: u64 }` (`view.rs`); `pub fn string_index(strings: &[FoundString]) -> BTreeMap<u64, StrEntry>`.
- `pub fn tokenize_insn(text: &str, names: &BTreeMap<u64, String>, strings: &BTreeMap<u64, StrEntry>, labels: &BTreeSet<u64>) -> Vec<Token>`; `pub fn plain_text(tokens: &[Token]) -> String`.

- [ ] **Step 1: Failing tests**

```rust
    #[test]
    fn a_call_to_a_named_function_is_a_name_token_with_target() {
        let names = BTreeMap::from([(0x1_4000_1090u64, "parse_header".to_string())]);
        let t = tokenize_insn("call 0x140001090", &names, &BTreeMap::new(), &BTreeSet::new());
        assert_eq!(t[0], Token { kind: TokenKind::Mnemonic, text: "call".into() });
        assert_eq!(t.last().unwrap(), &Token { kind: TokenKind::Name { target: 0x1_4000_1090 }, text: "parse_header".into() });
        assert_eq!(plain_text(&t), "call parse_header");
    }

    #[test]
    fn a_string_operand_is_named_and_commented() {
        let mut strings = BTreeMap::new();
        strings.insert(0x1_4000_A010u64, StrEntry { name: "aHelloS".into(), text: "Hello, %s".into(), kind: StringKind::Ascii, len: 10 });
        let t = tokenize_insn("lea rcx,[rip+0x14000A010]", &BTreeMap::new(), &strings, &BTreeSet::new());
        assert_eq!(plain_text(&t), "lea rcx,[rip+aHelloS]   ; \"Hello, %s\"");
        assert!(t.iter().any(|k| matches!(k.kind, TokenKind::Register) && k.text == "rcx"));
        assert!(t.iter().any(|k| matches!(k.kind, TokenKind::Str { target: 0x1_4000_A010 })));
        assert!(matches!(t.last().unwrap().kind, TokenKind::Comment));
    }

    #[test]
    fn a_jump_target_that_is_a_block_start_is_a_label() {
        let t = tokenize_insn("jz 0x14000A010", &BTreeMap::new(), &BTreeMap::new(), &BTreeSet::from([0x1_4000_A010u64]));
        assert_eq!(plain_text(&t), "jz loc_14000A010");
        assert!(matches!(t.last().unwrap().kind, TokenKind::Label { target: 0x1_4000_A010 }));
    }

    #[test]
    fn numbers_that_are_not_addresses_stay_numbers() {
        let t = tokenize_insn("add rsp,0x28", &BTreeMap::new(), &BTreeMap::new(), &BTreeSet::new());
        assert!(matches!(t.last().unwrap().kind, TokenKind::Number));
        assert_eq!(plain_text(&t), "add rsp,0x28");
    }

    #[test]
    fn string_names_follow_ida_rules_and_do_not_collide() {
        let found = vec![
            FoundString { addr: 0x10, kind: StringKind::Ascii, text: "hello world".into() },
            FoundString { addr: 0x20, kind: StringKind::Ascii, text: "hello-world!".into() },
            FoundString { addr: 0x30, kind: StringKind::Utf16, text: "Ünicode".into() },
        ];
        let idx = string_index(&found);
        assert_eq!(idx[&0x10].name, "aHelloWorld");
        assert_eq!(idx[&0x20].name, "aHelloWorld_2");
        assert_eq!(idx[&0x30].name, "aNicode");
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui tokens:: 2>&1 | grep -E "^error" | head -3`. Expected: `E0433 tokens`.

- [ ] **Step 3: Реализация**

`tokenize_insn`: мнемоника — до первого пробела (`Mnemonic`); остаток — сканер: `[A-Za-z_][A-Za-z0-9_]*` →
`Register` если в списке регистров x86/x64 (`REGISTERS: &[&str]` — общие, сегментные, `xmm0..31`,
`ymm`, `zmm`, `k0..7`, `st0..7`, `mm0..7`, `cr/dr`), иначе `Punct`-слово (`ptr`, `byte`, `qword`,
`short`, `near`, `far` — тоже `Punct`); `0x[0-9a-fA-F]+` → значение `v`: `labels.contains(v)` → `Label`
`loc_{v:X}`; `names.get(v)` → `Name`; `strings.get(v)` → `Str` с именем + запомнить хвостовой
комментарий; иначе `v` в диапазоне адресов (≥ 0x1000 и в 8+ hex-цифр или в `[rip+…]`) → `Address`,
иначе `Number`; всё остальное посимвольно — `Punct` (`,`, `[`, `]`, `+`, `-`, `*`, `:`, пробел —
внутри соседнего `Punct`). В конце — `Comment { "   ; \"text\"" }` если была строка (одна, первая).
`plain_text` — конкатенация. `Line::Insn.tokens: Arc<[Token]>`; `build_chunk` строит через
`tokenize_insn(&text, names, strings, &labels_of_chunk)`; `hex_bytes` как было.
Печать: цвета по `kind`; hit-test: `doc_pane` считает x-диапазоны токенов (ширина через
`galley`/`layout_no_wrap` один раз на строку) и на клик/hover отдаёт `DocEvents { click_token_target }`;
`App` по `click_token_target` делает `jump_to(addr)` (тот же путь, что клик по функции).
Индекс строк: воркер после `FunctionsPartial` → `Msg::Strings`; `App.strings: HashMap<u64, Arc<…>>`
→ `Job::ListingChunk.strings`; при приходе — `doc.clear_chunks()` + запрос видимого.

- [ ] **Step 4: Зелёный + commit**

Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`.
```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): listing instructions are tokens — colored by kind, clickable names/labels, string names + ; "text"

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B4: Данные по типу — строки, указатели, `.pdata`/`UNWIND_INFO`

**Files:**
- Modify: `crates/vect-ui/src/listing_doc.rs` (`Line::{Str, Pointer, Struct}`), `worker.rs` (`build_chunk` неисполняемая ветка), `listing_doc_view.rs` (печать)
- Test: `crates/vect-ui/src/worker.rs` (корпус `strings-x64-Od.exe` уже есть в тестах; `calls-x64-Od.exe` для `.pdata`)

**Interfaces:**
- `Line::Str { addr, name, kind, text, len }`, `Line::Pointer { addr, width, target, name }`,
  `Line::Struct { addr, len, name, fields: Vec<(String, String)> }`.

- [ ] **Step 1: Failing tests**

```rust
    #[test]
    fn rdata_chunk_prints_strings_whole_and_pointers_named() {
        let path = corpus("strings-x64-Od.exe");
        let slot = open_slot(&path, None).expect("corpus");
        let (names, strings) = indexes_for_test(&slot); // имена функций + string_index
        let parsed = slot.img.parsed(&slot.db);
        let rdata = parsed.sections().iter().find(|s| s.name == ".rdata").expect(".rdata");
        let lines = build_chunk(&slot, ListingDoc::chunk_key(rdata.start), &names, &empty_headers(), &strings);
        let strs = lines.iter().filter(|l| matches!(l, Line::Str { .. })).count();
        assert!(strs > 0, "no Str lines in .rdata: {lines:?}");
        // каждый байт ровно в одной строке
        let mut at = rdata.start;
        for l in &lines {
            assert_eq!(l.addr(), at, "{l:?}");
            at += line_len(l);
        }
        assert_eq!(at, rdata.start + 4096);
    }

    #[test]
    fn pdata_chunk_prints_runtime_functions_as_structs() {
        let path = corpus("calls-x64-Od.exe");
        let slot = open_slot(&path, None).expect("corpus");
        let parsed = slot.img.parsed(&slot.db);
        let pdata = parsed.sections().iter().find(|s| s.name == ".pdata").expect(".pdata");
        let lines = build_chunk(&slot, ListingDoc::chunk_key(pdata.start), &BTreeMap::new(), &empty_headers(), &BTreeMap::new());
        let first = lines.iter().find(|l| matches!(l, Line::Struct { .. })).expect("RUNTIME_FUNCTION");
        let Line::Struct { name, fields, len, .. } = first else { unreachable!() };
        assert_eq!(name, "RUNTIME_FUNCTION");
        assert_eq!(*len, 12);
        assert_eq!(fields.len(), 3);
    }
```
(`line_len(&Line) -> u64` — помощник тестов: `Insn` — байты, `Data` — `bytes.len()`, `Str` — `len`,
`Pointer` — `width`, `Struct` — `len`, `Gap`/`Pending` — `end - start`, метки — 0.)

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui rdata_chunk_prints 2>&1 | grep -E "^error"`. Expected: `E0599 Line::Str`.

- [ ] **Step 3: Реализация**

В неисполняемой ветке `build_chunk` (`else { let n = want.min(16); … }`):
1. если `strings.get(&at)` → `Str` длиной `entry.len` (обрезать по `stop`);
2. иначе если `at % ptr == 0` и значение слота (`parsed.bytes_at(at, ptr)`) — адрес: функция (`names`/
   `funcs`) → `Pointer { name }`; строка → `Pointer { name: aX }`; внутри секции → `Pointer { name: unk_X }`;
3. иначе если секция — `.pdata` и `at` выровнен на 12 от `section.start` и запись в `bounds`
   (`parsed.function_bounds()` содержит `start`) → `Struct RUNTIME_FUNCTION` с полями
   `[("BeginAddress", name), ("EndAddress", format!("{name}+{len:X}")), ("UnwindInfoAddress", format!("unwind_{rva:X}"))]`;
4. иначе если `at` — адрес `UNWIND_INFO` (множество `unwind_rvas` — собрать один раз из `.pdata` через
   `rdex::read_pe_exception_directory(pe)`; `vect-image` отдаёт `Image::unwind_infos() -> Vec<(u64, UnwindInfo)>`
   — новый метод, читает `read_unwind_info` для каждой записи при открытии; хранится) → `Struct UNWIND_INFO_HDR`
   (4 байта: `version`, `flags`, `prolog`, `count`, `frame_reg`, `frame_off`) + по `Struct UNWIND_CODE`
   (2 байта: `offset`, `op`, `info`) на каждый код; `chained` → `Struct RUNTIME_FUNCTION` родителя; handler
   RVA → `Pointer` (4 байта, `dd rva имя`);
5. иначе `Data` по 16 байт (как сейчас).
`listing_doc_view.rs`: `Str` — `aName  db 'text',0` (`unicode 0, <text>,0` для UTF-16), цвет строки
`ok`-оттенок; `Pointer` — `dq offset name` / `dd offset name`; `Struct` — `NAME <f1, f2, f3>` цветом
`ink_dim`, имя структуры — `accent`.

- [ ] **Step 4: Зелёный + commit**

Run: `cargo fmt && cargo clippy -p vect-ui -p vect-image --all-targets -- -D warnings && cargo test -p vect-ui -p vect-image 2>&1 | grep -E "^test result|FAILED"`.
```bash
git add crates/vect-ui crates/vect-image
git commit -q -F - <<'EOF'
feat(ui): data by type — strings whole, dq offset pointers, RUNTIME_FUNCTION and UNWIND_INFO as structs

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B5: Шапка документа

**Files:**
- Modify: `crates/vect-ui/src/listing_doc.rs` (`Line::Banner { addr, lines: Vec<String> }`, `ListingDoc::new` вставляет виртуальный чанк-баннер перед первой секцией: `chunk_key(first.start) − 0`? — проще: первый чанк первой секции получает `Banner` первой строкой в `build_chunk`), `worker.rs` (`banner_lines(slot)`), `listing_doc_view.rs`
- Test: `crates/vect-ui/src/worker.rs`

- [ ] **Step 1: Failing test**

```rust
    #[test]
    fn the_first_chunk_opens_with_the_image_banner() {
        let path = corpus("calls-x64-Od.exe");
        let slot = open_slot(&path, None).expect("corpus");
        let parsed = slot.img.parsed(&slot.db);
        let first = parsed.sections().iter().map(|s| s.start).min().unwrap();
        let lines = build_chunk(&slot, ListingDoc::chunk_key(first), &BTreeMap::new(), &empty_headers(), &BTreeMap::new());
        let Line::Banner { lines: b, .. } = &lines[0] else { panic!("{:?}", lines[0]) };
        assert!(b.iter().any(|l| l.starts_with("File Name")), "{b:?}");
        assert!(b.iter().any(|l| l.starts_with("SHA256")), "{b:?}");
        assert!(b.iter().any(|l| l.contains("Portable executable for AMD64")), "{b:?}");
        assert!(b.iter().any(|l| l.starts_with("Imagebase")), "{b:?}");
        assert!(b.iter().any(|l| l.contains(".text")), "{b:?}");
    }
```

- [ ] **Step 2: Красно** — `E0599 Line::Banner`.

- [ ] **Step 3: Реализация**

`banner_lines(slot) -> Vec<String>`: `File Name : {path}`, `SHA256 : {hex}` (Sha256 файла — есть в
`open_scratch`; вынести `sha256_of_path`), `Format : Portable executable for {AMD64|80386} (PE)` /
`Minidump ({bits}-bit)`, `Imagebase : {base:X}`, `Entry point : {name}`, `Sections : N`, по строке на секцию
`  {name:<8} {start:X}–{end:X} {code|data}`, `PDB : {sidecar path | not found}`, `Diagnostics : …`
(по строке на `Image::diagnostics()`), пустая строка. `Line::Banner` печатается как блок `; ` строк
(высота `lines.len() * ROW_H` — `lines_from`/`step_*` считают строку за одну позицию, а вьюпорт
рисует блок; проще — эмитить по одной `Comment` на строку с адресом первой секции).
**Решение: только `Comment`-строки, без нового варианта** — минимальная правка (`Banner` в тесте
заменить на первую `Comment`).

- [ ] **Step 4: Зелёный + commit**

```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): document banner — file, hash, format, base, entry, sections, PDB, diagnostics

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B6: Окно «Строки»

**Files:**
- Modify: `crates/vect-ui/src/app.rs` (`NavItem::Strings` → `strings_pane`), `i18n.rs` (`StringsHeader`, `ColKind`, `ColText`, `StringsFilterHint`), `vtable.rs` (`filter_sort_strings`)
- Test: `crates/vect-ui/src/vtable.rs`

- [ ] **Step 1: Failing test**

```rust
    #[test]
    fn strings_filter_by_text_and_sort_by_length() {
        let rows = vec![
            StrRow { addr: 0x10, segment: ".rdata".into(), len: 6, kind: StringKind::Ascii, text: "hello".into() },
            StrRow { addr: 0x20, segment: ".rdata".into(), len: 12, kind: StringKind::Utf16, text: "world".into() },
        ];
        assert_eq!(filter_sort_strings(&rows, "WOR", SortSpec::new(0, true)), vec![1]);
        assert_eq!(filter_sort_strings(&rows, "", SortSpec::new(2, false)), vec![1, 0]);
    }
```

- [ ] **Step 2–3: Реализация**

`StrRow` в `view.rs` (из индекса B3 + сегмент); `strings_pane`: `panel_header` «Строки», `filter_bar`,
`table_frame` + `TableBuilder` колонки `Старт | Сегмент | Длина | Тип | Текст` (сорт 0..4), клик →
`self.view.select_listing(addr)` + `focus` на `Str`-строку. `NavItem::Strings` — вместо
`nav_placeholder`.

- [ ] **Step 4: Зелёный + commit**

```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): Strings window — Start | Segment | Length | Kind | Text, click jumps to the string

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B8: Листинг как текст — курсор, выделение, копирование, контекстное меню, клавиши

**Статус (2026-09-22): покрыто L1b.** Виджет `egui_listing::listing` даёт всё это внутри —
`Selection::Multi`, `context_menu: true`, `keyboard_nav: true`, `copy_to_clipboard: true` (см.
`crates/vect-ui/src/listing_pane.rs::config`), `KeyMap::default()` (G/Ctrl+G, N, ;, X, Enter,
Space, Esc, Alt+←/→, Ctrl+C, Ctrl+Shift+C, Ctrl+F, F3, Ctrl+A, M, H, Shift+H). События
маршрутизирует `listing_pane::on_listing_frame`: `symbol_renamed → apply_rename`, `comment_edited
→ view.set_comment + patch_line_comment`, `xrefs_shown → request_xrefs`, `follow_failed →
status`, `find_requested → search_open`. Файлы `listing_select.rs`/`listing_actions.rs` не создавались.

**Единственная дыра — F5 (Pseudocode) в keymap виджета не значится.** Правится в один заход: свой
`KeyMap { pseudocode: ks(Modifiers::NONE, Key::F5), ..KeyMap::default() }` в `listing_pane::keymap()`
и в `on_listing_frame` обработать событие `ev.pseudocode_requested` (если крейт даёт это событие;
иначе — поймать `key_pressed(F5)` в `App::ui` и открыть C-панель самим). Плюс `Ctrl+X` для xrefs как
альтернатива `X` — если владельцу нужно точно по плану IDA.

**Files (original — outdated):** файлы ниже не понадобятся; оригинал плана оставлен как ссылка.
- ~~Create: `crates/vect-ui/src/listing_select.rs`, `crates/vect-ui/src/listing_actions.rs`~~
- **F5-remainder:** `crates/vect-ui/src/listing_pane.rs::keymap()` — свой хоткей + обработка события в `on_listing_frame`.

**Interfaces:**
- `pub struct Selection { pub caret: Pos, pub anchor: Option<Pos> }`; `Selection::range(&self) -> (Pos, Pos)`;
  `pub fn copy_text(doc: &ListingDoc, sel: &Selection, bits: u32) -> Result<String, SelectionTooLarge>` (строки между
  `range` включительно; `Pending` в диапазоне → `Err`).
- `pub enum ListingAction { Pseudocode, Graph, XrefsTo, XrefsFrom, Rename, Comment, Goto, CopyAddr, CopyLine, CopySelection, OpenHex, MakeFunction }`;
  `pub fn action_for_key(key: egui::Key, mods: egui::Modifiers) -> Option<ListingAction>`;
  `pub fn menu_items(line: &Line, in_function: bool) -> Vec<ListingAction>` (скрывает неприменимые).

- [ ] **Step 1: Failing tests**

```rust
    #[test]
    fn copy_text_joins_selected_lines_in_document_order() {
        let mut doc = ListingDoc::new(vec![DocSection { name: ".text".into(), start: 0x1000, end: 0x3000, executable: true }]);
        doc.insert_chunk(0x1000, vec![
            Line::Insn { addr: 0x1000, bytes: "48 83 EC 28".into(), tokens: toks("sub rsp,0x28"), owned: true },
            Line::Insn { addr: 0x1004, bytes: "C3".into(), tokens: toks("ret"), owned: true },
        ]);
        let sel = Selection { caret: Pos { chunk: 0x1000, line: 0 }, anchor: Some(Pos { chunk: 0x1000, line: 1 }) };
        assert_eq!(copy_text(&doc, &sel, 64).unwrap(), ".text:0000000000001000  48 83 EC 28  sub rsp,0x28\n.text:0000000000001004  C3  ret");
        let sel_pending = Selection { caret: Pos { chunk: 0x1000, line: 0 }, anchor: Some(Pos { chunk: 0x2000, line: 0 }) };
        assert!(copy_text(&doc, &sel_pending, 64).is_err(), "a Pending chunk inside the selection is refused, not copied as garbage");
    }

    #[test]
    fn ida_keys_map_to_actions_and_menu_hides_what_does_not_apply() {
        assert_eq!(action_for_key(egui::Key::N, egui::Modifiers::NONE), Some(ListingAction::Rename));
        assert_eq!(action_for_key(egui::Key::G, egui::Modifiers::NONE), Some(ListingAction::Goto));
        assert_eq!(action_for_key(egui::Key::F5, egui::Modifiers::NONE), Some(ListingAction::Pseudocode));
        assert_eq!(action_for_key(egui::Key::X, egui::Modifiers::CTRL), Some(ListingAction::XrefsTo));
        assert_eq!(action_for_key(egui::Key::C, egui::Modifiers::CTRL), Some(ListingAction::CopySelection));
        let data = Line::Data { addr: 0x2000, bytes: vec![0; 16] };
        let items = menu_items(&data, false);
        assert!(!items.contains(&ListingAction::Pseudocode) && !items.contains(&ListingAction::MakeFunction));
        let stray = Line::Insn { addr: 0x1000, bytes: String::new(), tokens: Arc::from([]), owned: false };
        assert!(menu_items(&stray, false).contains(&ListingAction::MakeFunction));
    }
```

- [ ] **Step 2: Красно** — Run: `cargo test -p vect-ui listing_select listing_actions 2>&1 | grep -E "^error" | head -3`.

- [ ] **Step 3: Реализация**

`listing_select.rs`: `Selection`, `range` (упорядочить по `Pos: Ord`), `copy_text` — обход
`doc.lines_from(lo, …)` до `hi`; `Line` → строка: `format_seg_addr`, байты, `plain_text(tokens)`;
`Comment` → `; text`; `StackVar` → `name = decl`; `Str` → `name db 'text',0`; `Pointer` → `dq offset name`;
`Struct` → `NAME <fields>`; `Section`/`Function`/`Entry`/`Label` — как печатаются; `Pending`/`Gap` → `Err`.
Потолок: 64 чанка в диапазоне → `Err(SelectionTooLarge)`.
`listing_actions.rs`: enum + таблица клавиш + `menu_items`.
`doc_pane`: клик — `caret`; Shift — `anchor` (если `None` — прежний `caret`); перетаскивание —
`anchor` на нажатии, `caret` на движении; заливка строк в `range`; правая кнопка на строке —
`resp.context_menu(|ui| for a in menu_items(line, in_function) { if ui.button(loc.t(a.key())).clicked() { ev.action = Some((a, line.addr())); ui.close(); } })`
(имя метода закрытия меню — сверить в egui 0.36 `containers/popup.rs`/`menu`: `ui.close()` или
`ui.close_menu()`); клавиши — `action_for_key` при `!ctx.text_edit_focused()` и `resp.has_focus()`
(доку даётся `Sense::click_and_drag` + фокус по клику).
`App::apply_listing_action(image_id, action, addr)`: `Pseudocode` → выбрать функцию по `addr` +
показать вкладку C (тот же путь, что чип «C»); `Graph`, `XrefsTo/From` (вкладка Перекрёстки с
фильтром направления — поле `xrefs_dir: Option<bool>` в состоянии панели); `Rename` → `begin_rename`;
`Comment` → B9; `Goto` → модальное поле (`modal.rs`, как rename): ввод `hex`/имя → `jump_to`;
`CopyAddr`/`CopyLine`/`CopySelection` → `ctx.copy_text` (`Err` → тост `ToastSelectionTooLarge`);
`OpenHex` → вкладка Hex + `select_listing(addr)`; `MakeFunction` → B9.
`Esc` — назад по истории (как `◀`).

- [ ] **Step 4: Зелёный + commit**

Run: `cargo fmt && cargo clippy -p vect-ui --all-targets -- -D warnings && cargo test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`. Ручной прогон: выделить 30 строк Shift+↓, Ctrl+C → вставить в блокнот; правая кнопка → меню; `N` → диалог; `G` → адрес → переход.
```bash
git add crates/vect-ui
git commit -q -F - <<'EOF'
feat(ui): listing is text — caret and selection, Ctrl+C, context menu and IDA keys (N G ; P Space F5 Ctrl+X)

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B9: Комментарии и «создать функцию здесь» — в проекте, с undo

**Статус (2026-09-22): комментарии частично, «создать функцию» — нет.**
- Пользователь редактирует комментарий (виджет через ; в keymap → `ev.comment_edited` →
  `listing_pane::on_listing_frame` → `view.set_comment` + `doc.patch_line_comment`) — **только
  in-memory**: `ViewState::comments: BTreeMap<(u64, u64), String>`. При закрытии образа/сессии
  теряются, в `.vectre` **не сохраняются** (в отличие от переименования, которое сохраняется
  `apply_rename` → `Project::rename_function`).
- «Создать функцию здесь» (`P` в IDA) не реализована ни в keymap, ни в `Project`, ни в
  `queries::functions`.

**Files:**
- Modify: `crates/vect-project/src/lib.rs` (таблицы `comments`, `user_functions`; `set_comment`, `comments_of`, `add_user_function`, `user_functions_of`; undo-записи), тесты `crates/vect-project/tests/*`
- Modify: `crates/vect-db/src/lib.rs` (`ImageInput.user_seeds: Arc<[u64]>` LOW; `set_user_seeds`), `queries.rs::functions` (семена += `user_seeds` — рядом с C3/C4-семенами), тест `crates/vect-db/tests/user_seeds_test.rs`
- Modify: `crates/vect-ui/src/worker.rs` (`Job::SetComment` → `Project::set_comment` → `Msg::CommentSet`; `Job::AddUserFunction` → `Project::add_user_function` + `set_user_seeds` перед следующим `functions_of`)
- Modify: `crates/vect-ui/src/listing_pane.rs::on_listing_frame` — на `ev.comment_edited` отправлять `Job::SetComment` (сейчас пишет только в `view`).
- Modify: `crates/vect-ui/src/app.rs` — `P` хоткей / пункт меню «Make function»; при открытии проекта — загрузить комментарии и user-functions из `.vectre` в `view.comments` и `db.set_user_seeds`.
- Test: `vect-project` (round-trip комментария и user-функции), `vect-db` (`user_seeds` попадают в `functions()`), `vect-ui` (`ev.comment_edited` → `Job::SetComment`).

**Interfaces:**
- `Project::set_comment(image_id, rva, text: Option<&str>) -> Result<()>` (`None` — удалить), `Project::comments(image_id) -> Result<BTreeMap<u64, String>>`; `Project::add_user_function(image_id, rva) -> Result<()>`, `Project::user_functions(image_id) -> Result<Vec<u64>>`; обе операции — в undo (`Project::undo` откатывает).
- `ImageInput::set_user_seeds(&mut db, Arc<[u64]>)`; `functions` включает их (в исполняемых секциях, дедуп).

- [ ] **Step 1: Failing tests**

`vect-project`:
```rust
#[test]
fn comments_and_user_functions_persist_and_undo() {
    let dir = tempdir();
    let mut p = Project::create(&dir.path().join("t.vectre")).unwrap();
    let id = p.add_image_for_test(); // как в соседних тестах rename
    p.set_comment(id, 0x1000, Some("entry check")).unwrap();
    p.add_user_function(id, 0x2000).unwrap();
    assert_eq!(p.comments(id).unwrap()[&0x1000], "entry check");
    assert_eq!(p.user_functions(id).unwrap(), vec![0x2000]);
    p.undo().unwrap();
    assert!(p.user_functions(id).unwrap().is_empty());
    p.undo().unwrap();
    assert!(p.comments(id).unwrap().is_empty());
}
```
`vect-db`:
```rust
#[test]
fn a_user_seed_becomes_a_function_and_only_functions_recomputes() {
    let file = pe_fixture::x64().with_text(vec![0xC3, 0xCC, 0xC3]).build(); // entry ret; int3; ret
    let (mut db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    assert_eq!(functions(&db, img), vec![base + 0x1000]);
    img.set_user_seeds(&mut db, Arc::from([base + 0x1002]));
    assert_eq!(functions(&db, img), vec![base + 0x1000, base + 0x1002]);
}
```

- [ ] **Step 2: Красно** — `E0599 set_comment` / `set_user_seeds`.

- [ ] **Step 3: Реализация** — redb-таблицы по образцу overlay имён (`crates/vect-project/src/lib.rs`, `rename_function`); undo-журнал: новая запись `Op::Comment { image, rva, before, after }`, `Op::UserFunction { image, rva }`. Salsa: поле input `user_seeds` с `Durability::LOW`; `functions` читает `img.user_seeds(db)`. Воркер: `Job::AddUserFunction { project, image_id, rva }` → проект → `slot.img.set_user_seeds(&mut slot.db, …)` (нужен `&mut Database` — у клона хэндла setter ждёт остальные хэндлы: делать в задаче с приоритетом High и держать **оригинальный** слот из карты под мьютексом на время setter'а; после — `functions_of` пересчитывается инкрементально) → `Msg::FunctionsPartial`/`Functions` как при загрузке. UI: `;` → диалог текста; `P` → job; `build_chunk` получает `comments: Arc<BTreeMap<u64, String>>` и добавляет `Comment`-токен.

- [ ] **Step 4: Зелёный + commit**

Run: `cargo fmt && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-project -p vect-db --test user_seeds_test -p vect-ui 2>&1 | grep -E "^test result|FAILED"`.
```bash
git add crates/vect-project crates/vect-db crates/vect-ui
git commit -q -F - <<'EOF'
feat(project,db,ui): analyst edits — comments (;) and make-function (P), persisted with undo, functions recompute incrementally

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task B7: Столбец стрелок переходов (последняя; переносится, если не успевает)

**Статус (2026-09-22): полностью покрыто L1b.** Данные — `ListingDoc::arrows_in(range) →
Vec<JumpArrow>` (`crates/vect-ui/src/listing_doc.rs:399`); отдаются виджету через
`ListingSource::line_arrows` (`crates/vect-ui/src/listing_source.rs:106`); виджет сам делает
`assign_lanes_into` (лимит полос через `cfg.arrow_lanes`) и `draw_arrows` (`egui-listing/src/widget.rs:303, 429`).

**Files (original — outdated):**
- ~~Modify: `crates/vect-ui/src/listing_doc_view.rs` (`ARROWS_W = 24.0`, `paint_arcs(painter, rows, arcs)`), `worker.rs` (`Line::Insn` получает `jump: Option<u64>`)~~ — заменено виджетным ренделером.
- Follow-up (не блокер): в `listing_pane::config` поднять `arrow_lanes` (умолчание крейта) если владельцу мало полос.

- [ ] Тест раскладки дуг → реализация → снимок на lua → commit
```bash
git commit -q -F - <<'EOF'
feat(ui): jump arcs in a left column of the listing, up to four lanes

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Optimization backlog (2026-09-22, вне обязательного ida-parity)

Найдено при аудите — не блокеры, но конкретные ручки, которые стоит покрутить, когда стадия
закроется. Каждый пункт — маленький, тестируемый, независимый.

- **C6 — 10 dangling на `vectre.exe`.** `xtask functions-audit target/release/vectre.exe`
  показывает 10 адресов в одном соседстве `.rdata` (все начинаются с `0x140164_6A0..F0`,
  паддинг всегда есть — реальные функции). Скорее всего — виртуальные методы за таблицей,
  которая не в `.rdata` секции, а в `.data.rel.ro`/`.rodata` (или таблица не выровнена так,
  как ждёт `data_pointer_seeds`). Проверить: (a) снять фильтр по имени секции, посмотреть,
  из какого диапазона указатели; (b) если из `.data` — расширить фильтр или добавить sweep
  «указатели в исполняемое в любой не-code секции, если предшествует паддинг». Ожидание:
  dangling → 0.
- **5 real PDB функций потеряны на lua-x64-O2** (после C4, recall 99.4%). `chain_parent`
  когда-то возвращает Some, а адрес всё-таки — начало функции. Найти какие 5 (сравнить
  `functions()` до и после C4 по diff адресов) и посмотреть их unwind chain руками; при
  необходимости — уточнить `is_chunk`: фрагмент = `chain_parent.is_some()` **и** адрес не
  внутри тела родителя (`[parent.begin, parent.end)`). Если внутри — считать родителем той
  же, а точку — не сеять; если ВНЕ (POGO-переезд) — тоже фрагмент, тоже не сеять. Это как
  сейчас, но добавить `is_code`-подтверждение через `sane_function` перед выкидыванием
  адреса из семян. Ожидание: recall lua-x64-O2 → 100 %.
- **`functions()` детект прогресса streaming'ом.** Сейчас `discover_functions` возвращает
  `Vec<u64>` целиком; heartbeat отдаёт только счётчик. Вариант: канал `Sender<u64>` в
  `DiscoveryProgress` — открывать перед `functions_of`, читать в UI-поток, наливать
  `view.set_functions_partial(image_id, addrs)` инкрементально до финального `Msg::Functions`.
  Плюс — pdata-seeded «первые 800» функций видны в vtable через ~10 мс после открытия, до
  завершения data-sweep. Пруф-of-concept: перед D3.
- **`Image::seed_entries()` кэшировать по `image_id`.** Сейчас `queries::functions` зовёт
  `image.seed_entries()` при каждом запросе (`&[SeedEntry]` — дешёвый borrow), но
  `chain_parent` внутри `bounds_of_pe` бегает по каждой директории заново на каждое открытие
  проекта. `Image::open` уже кладёт `seeds`/`bounds` в поле, так что здесь всё в порядке; но
  проверить, что `bounds_of_pe` действительно один раз на образ вызывается (grep дал 2
  вызова — `open_pe` и `open_minidump_path`; они на разных путях, по одному на образ).
- **`sample_tabs::sync` за кадр перебирает `images`.** `images` обычно 1–5 штук — O(n²)
  сравнение с `by_iid`-мапой нестрашно. Но при мультитабе × автосинке 60 FPS это лишняя
  работа. `rebuilt_gen` в `ViewState` (или `images.len()` + хэш последнего id) — sync
  выполнять только на изменении.
- **`heartbeat` частота.** 500 мс — компромисс, но на маленьких бинарях (< 1 сек discovery)
  heartbeat даёт лишний Progress и потом стирается финальным. Порог: не слать первое
  сообщение раньше 200 мс от старта.
- **`egui-tabs` трапеции + drag-reorder.** Обновление крейта b3e6e20 привезло трапеции, но
  `ViewState::reorder_images` мы получаем через ordering — проверить, что при drag-reorder
  вкладок ordering в `ViewState` действительно синхронизируется на следующий кадр (тест +
  визуал).
- **`.vectre` overlay: single-writer worker очередь.** B9 требует, чтобы user-comment и
  user-function записывались через воркер (не UI). Уже есть `Job::RenameFunction` — добавить
  `Job::SetComment` и `Job::AddUserFunction` в ту же очередь. Undo — `Project::begin_change` /
  `commit`, тест round-trip.
- **`egui-listing::TokenClass::String` подстановка.** После B6 передавать `strings:
  &BTreeMap<u64, StrEntry>` в `line_build::tokens_for_insn`; проверить, что виджет
  корректно рендерит `String`-токен с ссылкой на строку (не как plain address).

Приоритет для follow-up: C6 (простой win: 10 real functions) → D2 (frame_ms, узнаём где
болит) → streaming discovery (при желании) → остальное.

---

### Task F: Полные ворота, журнал, merge

- [ ] **Step 1:** `git -C /d/GitHub/Rust_Projects/remu64 pull --ff-only`; `cargo check --workspace --all-targets`.
- [ ] **Step 2:** `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --no-fail-fast > <scratchpad>/ida_parity_gate.log 2>&1; echo exit=$?` — `failed=0`; числа passed/ignored и бинарники — в журнал.
- [ ] **Step 3:** Снимки: lua-x64-O2.exe, clmods.dll, vectre.exe — панели, шапка функции, `.rdata` строки, `.pdata` структуры; сверка с макетом покомпонентно (список в спеке D.1).
- [ ] **Step 4:** Журнал `docs/superpowers/journals/2026-09-18-ida-parity-journal.md`: зачем, что сделано по A/D/C/B, ворота (числа, `functions-audit` до/после, `corpus_gate` дельты по бинарям, автоанализ lua до/после D1, `frame_ms` до/после A3+D2), не сделано (B7 если перенесён; всё из rdex-requests; MCP для комментариев/user functions), roadmap-абзац.
- [ ] **Step 5:**
```bash
git add docs/superpowers
git commit -q -F - <<'EOF'
docs(journal,roadmap): закрытие ida-parity — панели по макету, детали листинга, семена

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
git switch master && git merge --no-ff stage-ida-parity -m "Merge stage-ida-parity: panels per mockup, listing details, pointer seeds

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-ui -p vect-analysis -p vect-image 2>&1 | grep -E "^test result" | grep -v "ok\."; echo "(nothing above = green)"
git push origin master && git branch -d stage-ida-parity
```
