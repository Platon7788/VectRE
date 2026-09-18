# Stage cleanup — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** вернуть `master` к зелёным воротам (`cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`) после потока UI-коммитов 17–18 сентября, убрать мусор и починить застревание full-Snapshot из `b507de0`.

**Architecture:** ветка `stage-cleanup` от `master` (`b507de0`). Ни одной новой фичи. Каждая задача — отдельный коммит с одной причиной (мусор / EOL / fmt / clippy / баг), чтобы `git log -p` читался. Фикс застревания — не «сброс состояния в UI по таймеру», а честное сообщение `Msg::Superseded` от воркера за каждую выброшенную или обогнанную задачу, на которое UI отвечает сбросом `Loading`/`full_upgrade_pending`.

**Tech Stack:** Rust 1.98 (stable pin), cargo fmt/clippy, egui 0.36.2, `std::sync::mpsc`.

**Spec:** отдельного design-doc нет — изменение корректирующее. Источник требований — раздел «Findings» ниже (аудит `master` @ `b507de0`, 2026-09-18).

## Global Constraints

- Работать в `D:\GitHub\Rust_Projects\VectRE` на ветке `stage-cleanup`; sibling-worktree не создавать.
- Ворота перед каждым коммитом: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings` (кроме задач 1–3, где clippy ещё красный по определению — там гоняется только `cargo fmt --all --check` с задачи 3).
- `../remu64` не трогать. Ничего в `corpus/` не переписывать (в том числе переводы строк).
- Никаких `#[allow(...)]` без однострочной причины рядом. Разрешены ровно три `allow(clippy::too_many_arguments)` (задача 5, шаг 4) — это долг, не решение.
- Стиль: `rustfmt.toml` — `max_width = 100`, `use_small_heuristics = "Max"`; комментарии в коде — русские там, где файл уже русский, английские там, где английский.
- Коммиты завершать строкой `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

## Findings (что чиним и почему)

| # | Симптом | Где | Причина |
|---|---|---|---|
| F1 | 29 untracked-файлов `_t*.py`, `_t50_test.txt`, `_t55_*.rs` в корне | корень репо | Python-скрипты построчной замены, которыми другой агент патчил исходники |
| F2 | 52 tracked-файла в CRLF, `.gitattributes` нет; коммит `ee1810a` = 7 реальных строк + ~2100 строк EOL в `view.rs` | `crates/vect-ui/**`, `Cargo.toml`, `docs/**` | те же скрипты писали файлы в text-mode Windows |
| F3 | `cargo fmt --check` — 61 diff в 15 файлах | vect-ui, vect-theme | ворота не гонялись с `8a9bb21` |
| F4 | clippy `-D warnings`: `empty_line_after_doc_comments` ×2 | [vect-project/src/lib.rs:100](../../../crates/vect-project/src/lib.rs#L100), [:400](../../../crates/vect-project/src/lib.rs#L400) | вставка кода после строки `///` в `8a9bb21`; doc-комментарии осиротели |
| F5 | clippy vect-ui: 40 ошибок (см. задачу 5) | vect-ui | то же |
| F6 | `tiles::default_tree_json_roundtrips` без `#[test]` — не запускается | [tiles.rs:177](../../../crates/vect-ui/src/tiles.rs#L177) | атрибут снят в `7e1a46c` |
| F7 | Вечный `Loading` / вечный light-листинг: клик A → быстро клик B → клик A | [worker.rs:264-285](../../../crates/vect-ui/src/worker.rs#L264-L285), [worker.rs:529-541](../../../crates/vect-ui/src/worker.rs#L529-L541), [app.rs:2652-2660](../../../crates/vect-ui/src/app.rs#L2652-L2660), [app.rs:2695](../../../crates/vect-ui/src/app.rs#L2695) | `JobInbox::push` молча выбрасывает старые full-Snapshot; `handle_job` шлёт `Msg::Failed("__superseded__")`, который `app.rs` игнорирует; ни один путь не сбрасывает `LoadState::Loading` / `full_upgrade_pending` → `needs_snapshot()` навсегда `None` |
| F8 | Готовый full-Snapshot выбрасывается, если пользователь уже ушёл | [app.rs:2654](../../../crates/vect-ui/src/app.rs#L2654) | результат отбрасывается по `generation`, хотя `snapshots` — карта по `(image_id, rva)` и результат валиден |
| F9 | В одном батче `poll_worker` light-Snapshot может вытеснить full для того же `rva` → `full_upgrade_pending` навсегда | [app.rs:2504-2522](../../../crates/vect-ui/src/app.rs#L2504-L2522) | коалесценция по индексу, а не по «full важнее light» |

**Вне scope (зафиксировано, не делаем здесь):** сериализация «пула 2–8» на `opened.lock()` (нужен свой спек: per-image `Database` или snapshot-клоны salsa); `JobInbox.closed` никогда не выставляется; прогресс autoanalyze `1 − left/(left+1)` не зависит от total; `app.rs` 4077 строк; `DOREALIZATSIYA.md` P0–P4.

---

### Task 1: Ветка, мусор, untracked-документы

**Files:**
- Delete: `_t37a.py`, `_t37app.py`, `_t37b.py`, `_t37c.py`, `_t37tiles.py`, `_t50_fix.py`, `_t50_listing.py`, `_t50_patch1.py`, `_t50_patch2.py`, `_t50_patch2b.py`, `_t50_patch3.py`, `_t50_patch4.py`, `_t50_test.txt`, `_t50_tip.py`, `_t51_i18n.py`, `_t51_test.py`, `_t51_test2.py`, `_t51_test3.py`, `_t52_close.py`, `_t53_fix.py`, `_t53_listing.py`, `_t54_listing.py`, `_t55_new_arm.rs`, `_t55_old_arm.rs`, `_t55_priority_tests.rs`, `_t55_worker_block.rs`
- Modify: `.gitignore`
- Add to git: `AGENTS.md`, `DOREALIZATSIYA.md`, `.claude/skills/xflow-change/SKILL.md`

**Interfaces:** нет.

- [ ] **Step 1: Ветка от master**

Run:
```bash
cd /d/GitHub/Rust_Projects/VectRE
git switch master && git pull --ff-only
git switch -c stage-cleanup
```
Expected: `Switched to a new branch 'stage-cleanup'`; `git log -1 --oneline` = `b507de0 …`.

- [ ] **Step 2: Посмотреть, что удаляем**

Run: `ls _t*` — 26 файлов, все `_t37*`, `_t50*`, `_t51*`, `_t52*`, `_t53*`, `_t54*`, `_t55*`. Ни один не tracked: `git ls-files _t*` печатает пустоту.

- [ ] **Step 3: Удалить**

Run: `rm -f _t37*.py _t50*.py _t50_test.txt _t51*.py _t52*.py _t53*.py _t54*.py _t55_*.rs && ls _t* 2>/dev/null; echo "left: $?"`
Expected: `left: 2` (glob не совпал — файлов нет).

- [ ] **Step 4: .gitignore — локальный инструментальный мусор**

В конец `.gitignore` добавить:

```gitignore

# Локальное состояние редакторов и агентов — не часть проекта
/.grok/
/_grok/
/.zed/
# openspec — рабочие контракты xflow-change, той же природы, что /.superpowers/ и /.xflow/
/openspec/
```

- [ ] **Step 5: Добавить документы, которые проект должен помнить**

Run:
```bash
git add .gitignore AGENTS.md DOREALIZATSIYA.md .claude/skills/xflow-change/SKILL.md
git status --short
```
Expected: ровно четыре `A`/`M` строки; `??` больше нет (`.grok/`, `_grok/`, `.zed/`, `openspec/` скрыты ignore-правилами).

- [ ] **Step 6: Commit**

```bash
git commit -m "chore: drop _t* patch scripts; track AGENTS.md, DOREALIZATSIYA.md, xflow-change skill

The _t37..._t55 files were one-off Python string-patch scripts and their
scratch output; the source edits they produced are already in history.
.grok/, _grok/, .zed/, openspec/ are per-tool local state, same category as
.superpowers/ and .xflow/.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 2: Переводы строк — `.gitattributes` + нормализация

**Files:**
- Create: `.gitattributes`
- Modify: `rustfmt.toml`
- Renormalize: все tracked текстовые файлы вне `corpus/`

**Interfaces:** после этой задачи любой файл, записанный в CRLF, git приводит к LF при `add`; `cargo fmt` сам пишет `.rs` в LF.

- [ ] **Step 1: `.gitattributes`**

Создать `.gitattributes` в корне:

```gitattributes
# Репозиторий хранит LF. Рабочая копия на Windows тоже LF: rustfmt и скрипты
# агентов иначе перемешивают CRLF/LF, и diff превращается в «весь файл».
* text=auto eol=lf

*.rs    text eol=lf
*.toml  text eol=lf
*.md    text eol=lf
*.json  text eol=lf
*.c     text eol=lf
*.h     text eol=lf
*.ps1   text eol=crlf

# Корпус — фикстуры, не наш код: ни нормализации, ни правок.
corpus/** -text

# Двоичные фикстуры и ресурсы
*.exe binary
*.dll binary
*.pdb binary
*.obj binary
*.lib binary
*.dmp binary
*.ttf binary
*.ico binary
*.png binary
```

- [ ] **Step 2: rustfmt пишет LF**

В `rustfmt.toml` после `use_small_heuristics = "Max"` добавить:

```toml
# Скрипты агентов писали CRLF; `.gitattributes` держит LF в репозитории,
# а эта строка — в рабочей копии, чтобы `cargo fmt` не зависел от того,
# кто последним трогал файл.
newline_style = "Unix"
```

- [ ] **Step 3: Нормализовать индекс**

Run:
```bash
git add .gitattributes rustfmt.toml
git add --renormalize .
git diff --cached --stat | tail -3
```
Expected: в статистике ~50 файлов (`crates/vect-ui/src/*.rs`, `Cargo.toml`, `docs/superpowers/**/*.md`, `crates/vect-theme/**`), у каждого равное число `+`/`-` строк. Ни одного файла под `corpus/`.

Проверка, что реальных изменений нет:
```bash
git diff --cached --stat -w --ignore-cr-at-eol | tail -1
```
Expected: пустой вывод (или только `.gitattributes`/`rustfmt.toml`).

- [ ] **Step 4: Переписать рабочую копию в LF**

Только после того, как `git status --short` не показывает ни `M`, ни `??` (кроме staged):
```bash
git checkout-index -a -f
file crates/vect-ui/src/view.rs Cargo.toml docs/superpowers/plans/2026-09-15-roadmap.md
```
Expected: ни в одной строке нет `CRLF`.

- [ ] **Step 5: Commit**

```bash
git commit -m "chore: .gitattributes — LF in repo and worktree; rustfmt newline_style=Unix

52 tracked files had been rewritten to CRLF by patch scripts (ee1810a is
7 real lines plus ~2100 EOL-only lines in view.rs). This commit is EOL-only:
\`git diff -w --ignore-cr-at-eol\` against the parent is empty. corpus/ is
excluded from normalization.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 3: `cargo fmt`

**Files:**
- Modify: `crates/vect-theme/src/fonts.rs`, `crates/vect-theme/src/lib.rs`, `crates/vect-ui/src/{analysis,app,confirm,console,lib,listing_view,nav,project_modal,sample_probe,tiles,worker}.rs`, `crates/vect-ui/src/settings/{model,view}.rs`

**Interfaces:** нет.

- [ ] **Step 1: Убедиться, что красно**

Run: `cargo fmt --all --check >/dev/null; echo "exit=$?"`
Expected: `exit=1`.

- [ ] **Step 2: Форматировать**

Run: `cargo fmt --all && cargo fmt --all --check; echo "exit=$?"`
Expected: `exit=0`.

- [ ] **Step 3: Diff только форматный**

Run: `git diff --stat | tail -1` → ~15 файлов. `git diff -w | grep -c '^[+-][^+-]'` — число строк, изменившихся не только пробелами; ожидается 0 или единицы (переносы строк `{ … }` ↔ многострочные). Ничего семантического.

- [ ] **Step 4: Commit**

```bash
git add -A crates
git commit -m "style: cargo fmt after the 2026-09-17..18 UI stream

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 4: clippy — `vect-project` и всё, что за ним прячется

**Files:**
- Modify: `crates/vect-project/src/lib.rs:100-121`, `crates/vect-project/src/lib.rs:400-432`

**Interfaces:** нет (публичный API не меняется).

- [ ] **Step 1: Вернуть doc-комментарии владельцам**

В `crates/vect-project/src/lib.rs`:

Было (строки 100–121):
```rust
/// Открытый проект: exclusive lock на файл, пока значение живо.

/// Одна строка сохранённого индекса функций (не CFG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndexRow {
    …
}

/// Снимок индекса функций образа в `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndex {
    …
}

pub struct Project {
    db: Database,
}
```
Стало:
```rust
/// Одна строка сохранённого индекса функций (не CFG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndexRow {
    …
}

/// Снимок индекса функций образа в `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndex {
    …
}

/// Открытый проект: exclusive lock на файл, пока значение живо.
pub struct Project {
    db: Database,
}
```

Было (строки 400–403 и 432):
```rust
    /// Overlay имя функции. Одна write-транзакция: append op + overlay.

    /// Сохранить индекс функций образа (после discovery / автоанализа).
    pub fn set_function_index(…
    …
    pub fn rename_function(&self, image_id: u64, rva: u64, name: &str) -> Result<(), Error> {
```
Стало:
```rust
    /// Сохранить индекс функций образа (после discovery / автоанализа).
    pub fn set_function_index(…
    …
    /// Overlay имя функции. Одна write-транзакция: append op + overlay.
    pub fn rename_function(&self, image_id: u64, rva: u64, name: &str) -> Result<(), Error> {
```

- [ ] **Step 2: vect-project зелёный**

Run: `cargo clippy -p vect-project --all-targets -- -D warnings; echo "exit=$?"`
Expected: `exit=0`.

- [ ] **Step 3: Увидеть, что ещё было скрыто**

`vect-cli`, `vect-mcp`, `vect-ui` зависят от `vect-project` и до сих пор не проверялись.
Run: `cargo clippy --workspace --all-targets --keep-going -- -D warnings 2>&1 | grep -E '^\s+--> ' | sed -E 's/.*--> ([^:]+):.*/\1/' | sort | uniq -c`
Expected: только пути `crates\vect-ui\src\…` (это задача 5). Если появились `vect-cli`/`vect-mcp` — исправить их в этой задаче теми же правилами, что в задаче 5 шаг 1 (`clippy --fix`, затем ручные), и перечислить в теле коммита.

- [ ] **Step 4: Тесты vect-project**

Run: `cargo test -p vect-project`
Expected: `create_open 2, function_index 2, images 3, remove_image 2, rename 6, undo 3` — все `ok`.

- [ ] **Step 5: Commit**

```bash
git add crates/vect-project
git commit -m "fix(project): reattach doc comments orphaned by the function-index insertion

8a9bb21 inserted FunctionIndexRow/FunctionIndex and set_function_index
between a \`///\` line and the item it documented; clippy has refused the
workspace since.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 5: clippy — `vect-ui` (40 ошибок) + вернуть тест

**Files:**
- Modify: `crates/vect-ui/src/app.rs` (479, 1000, 1322, 1698, 1706, 2519, 2564, 2634, 3274, 3371, 3640), `analysis.rs:426`, `logs.rs:166`, `listing_view.rs:303`, `project_modal.rs` (188, 201, 243, 661-663), `sample_probe.rs:164-172`, `settings/view.rs` (235, 236, 319), `tools.rs` (33, 167), `view.rs` (425, 997), `worker.rs` (383, 394, 414, 426, 432, 548, 592, 723), `chrome/win32.rs:95`, `tiles.rs` (112, 177), `confirm.rs:221`

**Interfaces:** нет.

- [ ] **Step 1: Механические линты — `clippy --fix`**

Run:
```bash
cargo clippy --fix -p vect-ui --all-targets --allow-dirty -- -D warnings
git diff --stat
```
Ожидаемо чинит: `collapsible_if` ×15 (app ×8, listing_view, project_modal ×3, settings/view ×3), `collapsible_match` (app:2519), `needless_borrow` ×7 (worker), `unnecessary_cast` ×2 (analysis:426 `as f32`, logs:166 `d as u32`), `needless_lifetimes` (app:3371 `block_lines<'a>`), `unnecessary_min_or_max` ×3 (project_modal:661-663 — `.min(255)` после `saturating_add` на `u8`), `for_kv_map` (view:997 → `for ids in by_layer.values_mut()`), `field_reassign_with_default` (sample_probe:165 → литерал `VersionInfo { file_version: …, product_version: …, company: …, description: …, original_filename: … }`), `map_entry` (view:425 → `if let Entry::Vacant(e) = self.current_rva.entry(image_id) { … e.insert(rva); self.push_nav(image_id, rva); }` — `e` потребляется `insert` до `push_nav`, borrow не пересекается).

Прочитать весь `git diff` глазами: `--fix` не должен был тронуть ничего, кроме перечисленного. Если `map_entry` или `field_reassign_with_default` не починились автоматически — сделать руками по образцу выше.

- [ ] **Step 2: Осиротевший doc в worker.rs**

`crates/vect-ui/src/worker.rs:723` — строку `/// Только magic (до 4 байт). Не \`std::fs::read\` всего файла.` и пустую строку под ней удалить, а саму строку поставить прямо над `fn sniff_magic` (сейчас ~758, под `#[cfg(test)]`):

```rust
#[cfg(test)]
/// Только magic (до 4 байт). Не `std::fs::read` всего файла.
fn sniff_magic(file: &mut std::fs::File) -> Option<ImageKind> {
```

- [ ] **Step 3: Dead code**

`crates/vect-ui/src/chrome/win32.rs:95` — оба вызова (`event_loop.rs:67`, `panic_hook.rs:119`) стоят под `#[cfg(all(windows, not(debug_assertions)))]`; функция должна жить под тем же условием:
```rust
/// Last-resort error UI when the process has no console (release
/// `windows_subsystem = "windows"`). Debug builds keep a console and
/// skip this — `eprintln!` / tracing stay visible there.
#[cfg(not(debug_assertions))]
pub(crate) fn fatal_message_box(message: &str) {
```

`crates/vect-ui/src/tiles.rs:112-126` — `fn linear_panes` использовал только тест, удалённый в `7e1a46c` (dock стал Listing-only). Удалить функцию целиком и `LinearDir` из `use egui_tiles::{Container, LinearDir, Tile};` → `use egui_tiles::{Tile};` (оставить `Container`, только если он ещё используется — проверить `grep -n Container crates/vect-ui/src/tiles.rs`).

`crates/vect-ui/src/tiles.rs:177` — вернуть атрибут:
```rust
    #[test]
    fn default_tree_json_roundtrips() {
```

- [ ] **Step 4: `too_many_arguments` ×3 — долг, не решение**

`app.rs:3640 fn tool_strip_btn` (8/7), `tools.rs:33 fn imports_pane` (9/7), `tools.rs:167 fn exports_pane` (8/7). Над каждой:
```rust
// Долг cleanup 2026-09-18: параметры панели надо свернуть в структуру
// (locale/bits/selected повторяются во всех трёх), это отдельная правка.
#[allow(clippy::too_many_arguments)]
```

- [ ] **Step 5: `assertions_on_constants`**

`crates/vect-ui/src/confirm.rs:219-222` — тест проверяет константу; сделать его константной проверкой и убрать из тестов:
```rust
    const _: () = assert!(SIZE[0] > 0.0 && SIZE[1] > 0.0, "confirm window has positive size");
```
(на уровне модуля `tests`, вместо `#[test] fn confirm_constants`).

- [ ] **Step 6: Зелёный clippy и тесты**

Run:
```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings; echo "exit=$?"
cargo test -p vect-ui
```
Expected: `exit=0`; тестов в `vect_ui` (lib) стало **160** (было 159: −`confirm_constants` +`default_tree_json_roundtrips` +… — точное число не важно, важно `0 failed` и что `default_tree_json_roundtrips` есть в выводе: `cargo test -p vect-ui default_tree_json_roundtrips` → `1 passed`).

- [ ] **Step 7: Commit**

```bash
git add crates/vect-ui
git commit -m "fix(ui): clippy -D warnings clean; restore tiles roundtrip test

40 lints accumulated after 8a9bb21 while the gate was red. Mechanical ones
via clippy --fix; fatal_message_box is gated like its callers; linear_panes
was dead since 7e1a46c; default_tree_json_roundtrips had lost #[test] in
the same commit. Three too_many_arguments are allowed with a debt note.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 6: Застревание full-Snapshot — `Msg::Superseded` вместо тишины

**Files:**
- Modify: `crates/vect-ui/src/worker.rs` (enum `Msg` ~105-187; `JobInbox` ~244-301; `Worker::spawn` ~303-334; `handle_job` ветка `Job::Snapshot` ~518-575)
- Modify: `crates/vect-ui/src/app.rs` (`poll_worker` 2486-2532; `handle_msg` ветки `Msg::Snapshot` 2652-2677 и `Msg::Failed` 2694-2711)
- Test: `crates/vect-ui/src/worker.rs` (`mod tests`), `crates/vect-ui/src/app.rs` (`mod tests`)

**Interfaces:**
- Produces: `Msg::Superseded { image_id: u64, rva: u64 }` — воркер шлёт его за каждую full-`Job::Snapshot`, которую (а) выбросил из очереди при приходе более новой `generation` или (б) взял в работу, но обнаружил устаревшей. `Msg::Snapshot` теряет поле `generation` (результат всегда применяется). `JobInbox::new(msgs: Sender<Msg>) -> Arc<Self>`.
- Consumes: `ViewState::clear_snapshot_if_loading`, `ViewState::clear_full_upgrade_pending`, `ViewState::needs_snapshot` — уже есть в `view.rs:652-697`.

- [ ] **Step 1: Failing test — воркер сообщает о выброшенной задаче**

В `crates/vect-ui/src/worker.rs`, `mod tests`, добавить:

```rust
    fn full_snapshot(rva: u64, generation: u64) -> Job {
        Job::Snapshot {
            image_id: 1,
            addr: 0x1400_0000 + rva,
            rva,
            names: BTreeMap::new(),
            prev_addr: None,
            next_addr: None,
            light: false,
            generation,
        }
    }

    #[test]
    fn a_newer_full_snapshot_reports_the_older_queued_one_as_superseded() {
        let (tx, rx) = mpsc::channel();
        let inbox = JobInbox::new(tx);
        inbox.push(full_snapshot(0x10, 1));
        inbox.push(full_snapshot(0x20, 2));
        assert!(
            matches!(rx.try_recv(), Ok(Msg::Superseded { image_id: 1, rva: 0x10 })),
            "the purged gen-1 job must be reported, not dropped silently"
        );
        assert!(rx.try_recv().is_err(), "exactly one Superseded");
        let mut q = inbox.q.lock().expect("inbox");
        assert!(matches!(q.pop(), Some(Job::Snapshot { generation: 2, rva: 0x20, .. })));
        assert!(q.pop().is_none(), "gen 1 is gone from the queue");
    }

    #[test]
    fn a_light_snapshot_never_purges_or_gets_purged() {
        let (tx, rx) = mpsc::channel();
        let inbox = JobInbox::new(tx);
        let mut light = full_snapshot(0x30, 0);
        if let Job::Snapshot { light: l, .. } = &mut light {
            *l = true;
        }
        inbox.push(light);
        inbox.push(full_snapshot(0x40, 5));
        assert!(rx.try_recv().is_err(), "light jobs are not part of the generation race");
        let mut q = inbox.q.lock().expect("inbox");
        assert!(matches!(q.pop(), Some(Job::Snapshot { generation: 5, .. })), "High first");
        assert!(matches!(q.pop(), Some(Job::Snapshot { light: true, .. })), "then Low");
    }
```

- [ ] **Step 2: Убедиться, что не компилируется**

Run: `cargo test -p vect-ui superseded 2>&1 | grep -E 'error\[E' | head -3`
Expected: `E0061` (`JobInbox::new` не принимает аргумент) и `no variant named Superseded`.

- [ ] **Step 3: Воркер — вариант, отправитель в inbox, сообщение при purge и при обгоне**

`worker.rs`, enum `Msg` — после `Failed { … }` добавить:
```rust
    /// Full `Job::Snapshot` for this function was dropped before or during
    /// work because a newer interactive generation arrived. The UI must
    /// clear `Loading` / `full_upgrade_pending` for `(image_id, rva)`, or
    /// `needs_snapshot()` never asks again when the user comes back.
    Superseded {
        image_id: u64,
        rva: u64,
    },
```
и в `Msg::Snapshot` удалить поле `generation` (и его doc).

`worker.rs`, `Job::Snapshot` — заменить doc у `generation`:
```rust
        /// Interactive generation; light/autoanalyze uses 0. An older full job
        /// still queued when a newer one arrives is purged and reported as
        /// `Msg::Superseded`; a completed result is always applied.
        generation: u64,
```

`JobInbox`:
```rust
struct JobInbox {
    q: Mutex<PriQueues>,
    cv: Condvar,
    closed: Mutex<bool>,
    /// Highest interactive (full) Snapshot generation enqueued; older ones skip.
    latest_interactive_gen: AtomicU64,
    /// Purged jobs are reported here so the UI can drop their `Loading` slot.
    msgs: Sender<Msg>,
}

impl JobInbox {
    fn new(msgs: Sender<Msg>) -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(PriQueues::new()),
            cv: Condvar::new(),
            closed: Mutex::new(false),
            latest_interactive_gen: AtomicU64::new(0),
            msgs,
        })
    }

    fn push(&self, job: Job) {
        {
            let mut q = self.q.lock().expect("job inbox");
            if let Job::Snapshot { light: false, generation, .. } = &job {
                self.latest_interactive_gen.store(*generation, Ordering::Relaxed);
                // Older full Snapshot jobs still waiting in High would only burn
                // CPU; drop them, but tell the UI which slots just lost their job.
                let mut purged = Vec::new();
                q.high.retain(|j| match j {
                    Job::Snapshot { light: false, generation: g, image_id, rva, .. }
                        if *g < *generation =>
                    {
                        purged.push((*image_id, *rva));
                        false
                    }
                    _ => true,
                });
                for (image_id, rva) in purged {
                    let _ = self.msgs.send(Msg::Superseded { image_id, rva });
                }
            }
            q.push(job);
        }
        self.cv.notify_all();
    }
    // pop_wait без изменений
}
```

`Worker::spawn` — канал создаётся до inbox:
```rust
    pub fn spawn(wake: impl Fn() + Send + 'static) -> Self {
        let (msg_tx, msg_rx) = mpsc::channel();
        let inbox = JobInbox::new(msg_tx.clone());
        …
```

`handle_job`, ветка `Job::Snapshot`: заменить
```rust
                if !light {
                    let latest = jobs.latest_interactive_gen.load(Ordering::Relaxed);
                    if generation < latest {
                        return Msg::Failed { image_id, rva: Some(rva), err: "__superseded__".into() };
                    }
                }
```
на
```rust
                if !light && generation < jobs.latest_interactive_gen.load(Ordering::Relaxed) {
                    return Msg::Superseded { image_id, rva };
                }
```
и в `Ok(snap) => Msg::Snapshot { image_id, rva, snap, generation }` убрать `generation`.

`panic_fallback` / `PanicFallback::into_msg` — проверить, что там нет упоминания `generation` у `Msg::Snapshot` (`grep -n 'Msg::Snapshot' crates/vect-ui/src/worker.rs`).

- [ ] **Step 4: Тесты воркера зелёные**

Run: `cargo test -p vect-ui superseded -- --nocapture && cargo test -p vect-ui light_snapshot_never`
Expected: `2 passed` суммарно; `app.rs` пока не компилируется — это следующий шаг (если `cargo test -p vect-ui` собирает весь крейт, сначала выполнить шаг 5, затем вернуться).

- [ ] **Step 5: Failing test — UI снова просит snapshot после Superseded**

В `crates/vect-ui/src/app.rs`, `mod tests`, добавить (рядом с `catalog_tool_windows_paint_without_a_window`):

```rust
    #[test]
    fn a_superseded_snapshot_is_requested_again_when_the_user_returns() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.set_scratch(scratch_tab("foo.exe"));
        let a = main_row();
        let b = crate::view::FunctionRow::folded(0x1400_2000, 0x1400_0000, Some("second"), None, None);
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone(), b.clone()], None);

        assert!(app.view.select_function(a.rva));
        app.request_missing();
        assert!(matches!(
            app.view.snapshot_of(crate::SCRATCH_IMAGE_ID, a.rva),
            Some(LoadState::Loading)
        ));

        assert!(app.view.select_function(b.rva));
        app.request_missing();
        // The worker reports A's job as superseded by B's newer generation.
        app.handle_msg(Msg::Superseded { image_id: crate::SCRATCH_IMAGE_ID, rva: a.rva });

        assert!(app.view.select_function(a.rva));
        assert_eq!(
            app.view.needs_snapshot().map(|(_, _, rva)| rva),
            Some(a.rva),
            "A must be asked for again, not stuck in Loading"
        );
    }

    #[test]
    fn a_superseded_light_upgrade_is_requested_again() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.set_scratch(scratch_tab("foo.exe"));
        let a = main_row();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone()], None);
        app.view.set_snapshot(crate::SCRATCH_IMAGE_ID, a.rva, light_snapshot());

        assert!(app.view.select_function(a.rva));
        app.request_missing(); // marks full_upgrade_pending, sends gen 1
        assert_eq!(app.view.needs_snapshot(), None, "pending upgrade is not re-asked");

        app.handle_msg(Msg::Superseded { image_id: crate::SCRATCH_IMAGE_ID, rva: a.rva });
        assert_eq!(
            app.view.needs_snapshot().map(|(_, _, rva)| rva),
            Some(a.rva),
            "after Superseded the light slot must ask for its upgrade again"
        );
    }
```

`light_snapshot()` — хелпер рядом с `main_row()` в `app::tests` (`FunctionSnapshot: Default`, см. `crates/vect-ui/tests/view_state_test.rs:132`):

```rust
    fn light_snapshot() -> crate::view::FunctionSnapshot {
        crate::view::FunctionSnapshot {
            light: true,
            listing: "light list".into(),
            ..Default::default()
        }
    }
```

- [ ] **Step 6: Убедиться, что тесты падают**

Run: `cargo test -p vect-ui superseded 2>&1 | grep -E 'error\[|panicked' | head`
Expected: `no variant named Superseded` / поле `generation` в `Msg::Snapshot` — компиляция `app.rs` ещё не согласована.

- [ ] **Step 7: `app.rs` — обработка**

`handle_msg`, ветка `Msg::Snapshot` — заменить целиком на:
```rust
            Msg::Snapshot { image_id, rva, snap } => {
                // A finished snapshot is valid for its (image_id, rva) whoever asked
                // for it; dropping it by generation only threw away work (b507de0).
                let light = snap.light;
                self.view.set_snapshot(image_id, rva, snap);
                if light {
                    // Autoanalyze map fill: keep the strip alive until the queue drains.
                    self.kick_autoanalyze();
                    if self.autoanalyze_queue.is_empty() {
                        self.analysis.finish();
                        self.maybe_autosave_after_autoanalyze(image_id);
                    }
                } else {
                    // Interactive full snapshot: do not restart the global analysis strip.
                    if self.autoanalyze_queue.is_empty() {
                        self.analysis.finish();
                    }
                    self.kick_autoanalyze();
                    self.maybe_autosave_after_autoanalyze(image_id);
                }
            }
```
Ветка `Msg::Failed` — удалить блок `if err == "__superseded__" { … return; }`. Добавить ветку:
```rust
            Msg::Superseded { image_id, rva } => {
                // The job behind this slot is gone; forget the slot so the next
                // visit asks again (F7 in docs/superpowers/plans/2026-09-18-stage-cleanup.md).
                self.view.clear_snapshot_if_loading(image_id, rva);
                self.view.clear_full_upgrade_pending(image_id, rva);
                self.kick_autoanalyze();
            }
```

`poll_worker` — убрать коалесценцию `Msg::Snapshot` (F9): оставить только `progress`, удалить `snaps` и его ветки в обоих циклах; комментарий сверху заменить на:
```rust
        // Drain once per frame and coalesce Progress (keep the latest per task).
        // Snapshots are not coalesced: a light and a full result for the same
        // rva may share a batch, and the full one must never lose to the light.
```

`snapshot_gen` в `App` остаётся — он нумерует `Job::Snapshot.generation`.

- [ ] **Step 8: Всё зелёное**

Run:
```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-ui
```
Expected: `exit=0`; в выводе `a_superseded_snapshot_is_requested_again_when_the_user_returns … ok`, `a_superseded_light_upgrade_is_requested_again … ok`, `a_newer_full_snapshot_reports_the_older_queued_one_as_superseded … ok`, `a_light_snapshot_never_purges_or_gets_purged … ok`; `grep -rn __superseded__ crates/` пусто.

- [ ] **Step 9: Ручная проверка в окне**

Run: `cargo run -p vect-ui -- corpus/build/lua-x64-O2.exe` — открыть, дождаться списка функций, быстро кликнуть три разные функции подряд, вернуться к первой. Листинг первой должен догрузиться до полного (C-панель заполняется), без вечного «Loading». Закрыть.

- [ ] **Step 10: Commit**

```bash
git add crates/vect-ui
git commit -m "fix(ui): report purged/superseded full snapshots so the slot is re-asked

b507de0 purged older full Snapshot jobs from the High queue silently and
had the in-flight case answer Failed(\"__superseded__\"), which app.rs
ignored. Neither path cleared Loading / full_upgrade_pending, so
needs_snapshot() returned None forever once the user came back — an
endless Loading or a listing stuck at light. The worker now sends
Msg::Superseded for every such job; the UI clears the slot. Finished
snapshots are always applied (they are keyed by rva), and poll_worker no
longer lets a light result in the same batch shadow a full one.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 7: Полные ворота и закрытие

**Files:**
- Modify: `docs/superpowers/plans/2026-09-15-roadmap.md` (раздел «Где мы сейчас»)
- Create: `docs/superpowers/journals/2026-09-18-stage-cleanup-journal.md`

**Interfaces:** нет.

- [ ] **Step 1: Полный прогон**

Run:
```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --no-fail-fast 2>&1 | tee cleanup_gate.log | grep -E '^test result|FAILED|exit'
```
Expected: ни одной строки `FAILED`; каждый `test result: ok`. `cleanup_gate.log` не коммитить (`*.log` в ignore).

Если `oracle3_gate` печатает «skip … cl» — это не зелёный результат, а известная дыра (DOREALIZATSIYA.md P0); зафиксировать в журнале, не чинить здесь.

- [ ] **Step 2: Журнал**

Создать `docs/superpowers/journals/2026-09-18-stage-cleanup-journal.md`:

```markdown
# Журнал: stage-cleanup (2026-09-18)

## Зачем
После закрытия E2+E3 (`e54e0f8`) в `master` вошло ~60 UI-коммитов без spec/plan/journal
(автор «Oleksandr» + PR #1–#5 «Cursor Agent»). С `8a9bb21` ворота были красные:
никто не гонял `fmt --check` и `clippy -D warnings`. Правки делались Python-скриптами
построчной замены (`_t*.py` в корне), которые осиротили doc-комментарии, сняли `#[test]`
с `tiles::default_tree_json_roundtrips` и переписали 52 файла в CRLF.

## Что сделано
- мусор `_t*` удалён; `AGENTS.md`, `DOREALIZATSIYA.md`, `.claude/skills/` в репо; `.grok/ _grok/ .zed/ openspec/` в ignore
- `.gitattributes` (LF, corpus исключён), `rustfmt newline_style = "Unix"`, дерево нормализовано одним EOL-only коммитом
- `cargo fmt`; clippy: vect-project ×2, vect-ui ×40 (три `too_many_arguments` — allow с пометкой долга)
- застревание full-Snapshot (`b507de0`): `Msg::Superseded` + сброс слота в UI; результаты больше не выбрасываются по generation; `poll_worker` не коалесцирует Snapshot

## Ворота
<вставить итог шага 1: сколько тестов, какие оракулы реально сравнивали, что скипнулось>

## Не сделано (сознательно)
- «пул 2–8» сериализован на `opened.lock()` — нужен спек (per-image `Database` или snapshot-клоны salsa)
- `JobInbox.closed` не выставляется; `Worker` без `Drop`
- прогресс autoanalyze `1 − left/(left+1)` не зависит от total
- `app.rs` 4077 строк
- DOREALIZATSIYA.md P0–P4 — отдельная стадия
- handoff `../remu64/docs/VECTRE-HANDOFF.md` — следующая стадия после merge (vect-image → rdex-парсеры, Arc-память minidump)
```

- [ ] **Step 3: Roadmap — одна строка**

В `docs/superpowers/plans/2026-09-15-roadmap.md`, раздел «Где мы сейчас», после первого абзаца добавить:

```markdown
**2026-09-18 — cleanup.** UI-поток 17–18.09 (без spec/plan) приведён к зелёным воротам
(`stage-cleanup`, журнал `2026-09-18-stage-cleanup-journal.md`). Следующая стадия —
интеграция handoff remu64/rdex (`../remu64/docs/VECTRE-HANDOFF.md`), потом H.
```

- [ ] **Step 4: Commit и merge**

```bash
git add docs/superpowers
git commit -m "docs(journal,roadmap): закрытие stage-cleanup — ворота зелёные, дальше handoff remu64

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
git switch master && git merge --no-ff stage-cleanup -m "merge: stage-cleanup — green gate after the 2026-09-17..18 UI stream"
git push origin master
```
Expected: fast-forward невозможен (`--no-ff` создаёт merge-коммит); `git log --oneline -1 master` показывает merge.
