# E3 — оболочка как E-NxT: borderless, nav, статус, конфиг, консоль, профайлер

Дата: 2026-09-17. Источник: `D:\GitHub\Rust_Projects\E-NxT\crates\shell` + `crates\theme`.
Не копировать bot / clients / proxy / wizard / account / requireAdministrator.

Цель: то же **ощущение окна**, что у E-NxT, внутри VectRE-анализа. Анализ по-прежнему
salsa на worker, UI-поток не блокировать.

## 1. Каркас окна (один HWND)

```
┌─────────────────────────────────────────────────────────┐
│  titlebar  (wordmark VectRE · drag · min/max/close)     │  28pt
├────┬────────────────────────────────────────────────────┤
│nav │  egui_tiles: Workspace (listing|graph|C|hex)       │
│rail│  вкладки образов, Functions, xrefs, search         │
│    │                                                    │
├────┴────────────────────────────────────────────────────┤
│  status: vX.Y.Z+build · status text · Console · Diag    │  22pt
└─────────────────────────────────────────────────────────┘
```

Не два окна Ghidra. Не eframe. Не сабкласс HWND / не `WM_NCHITTEST` — drag/resize
через `winit::Window::drag_window` / `drag_resize_window` (E-NxT chrome).

## 2. Что копируем почти дословно

| E-NxT | VectRE | Заметка |
|---|---|---|
| `chrome/{titlebar,resize,win32}` | `vect-ui/chrome/` | DWM shadow + immersive dark. Углы: `DWMWA_WINDOW_CORNER_PREFERENCE` ROUND (архитектура §8.3) |
| `nav.rs` | `vect-ui/nav.rs` | Иконки без текста, tooltip, collapse 14px, zoom selected. **Пункты другие** |
| `status_bar.rs` | `vect-ui/status_bar.rs` | Painter text + TEXT_Y_NUDGE. Версия слева. Кнопка Console |
| `modal.rs` | `vect-ui/modal.rs` | Один хром для всех модалок + `show_tool_window` |
| `console.rs` + `logs.rs` | то же | Кольцо логов, виртуализация, `` ` ``. Не скриптовая консоль |
| `diag.rs` | то же | F12 HUD: FPS / frame / CPU / RSS. Пороги зелёный/янтарь/красный |
| `confirm.rs` | то же | Выход |
| `settings/{format,store}` | `vect-ui/settings/` | Формат `.app` как есть. Файл **`VectRE.app`** рядом с exe |
| `theme/` | **`vect-theme`** крейт | Токены + style. Главное окно **плотный** фон, Mica только сплэш |
| `event_loop` chrome apply | уже есть цикл | Добавить decorations=false, `chrome::win32::apply`, ChromeAction |
| `app/build.rs` версия | `crates/vect-ui/build.rs` или `app/` | §8.8: bump только release, `VECTRE_NO_BUMP`, VERSIONINFO, **asInvoker** |

## 3. Навигация VectRE (не E-NxT Home/Bots)

```
NavItem::Workspace   // текущий анализ (плитки)
NavItem::Project     // библиотека образов .vectre
NavItem::Strings     // strings query
NavItem::Types       // types query
NavItem::Settings    // модалка настроек
```

Workspace — то, что уже есть (Functions + вкладки + listing/graph/C/hex/xrefs/search).
Nav **не** дублирует вкладки сэмплов.

`NavVisibility`: auto-hide / manual / always-visible — как E-NxT, в конфиге.

## 4. Конфиг `VectRE.app`

Формат E-NxT: `[section]`, `key = value`, `#` комментарии, атомарный save.
Схема 1:

```
[meta]
schema = 1

[application]
nav_visibility = "manual"
# language later

[window]
# last outer size / maximized — optional

[tiles]
# serialized egui_tiles layout JSON or omit = default workspace split
```

**Нет** `[proxy]`. Нет секретов. Load never fails → defaults.

## 5. Модалки

Один `modal::frame` / title strip / close-X (как E-NxT). Семья:

| Модалка | Горячая клавиша | Содержание |
|---|---|---|
| Console | `` ` `` | логи workspace crates, фильтр уровней |
| Diagnostics | F12 | HUD поверх; или tool window |
| Settings | из nav | nav visibility, позже язык |
| Confirm exit | Alt+F4 / close | да/нет |
| About | — | версия + build number |

Не плавающие окна на второй монитор (архитектура v1). Tool windows — `egui::Window` **внутри** HWND, `show_tool_window`.

## 6. Докинг

`egui_tiles` (уже в архитектуре, не `egui_dock`): дерево tabs/split/grid для
listing | graph | C | hex. Сохранять дерево в `[tiles]` при закрытии, грузить при
старте. Сломанный JSON → default split. Functions/xrefs/search — боковые панели
workspace, не обязательно tiles (иначе слишком мелко).

## 7. Профайлер

- F12: `diag` HUD (копия E-NxT, пороги RAM можно снизить для RE: warn 500 / bad 1500 MB).
- F11: `puffin` + `puffin_http` + внешний viewer (не `puffin_egui` — чужой egui).
  **Заменено 2026-09-26:** F11 — встроенное окно `egui-prof` поверх
  `prof-core` (тот же egui 0.36), внешний вьюер — `prof-viewer` через
  `prof-shm`; см. `docs/profiling.md`.
  Не встраивать второй egui.

## 8. Версия в статусбаре

`v{CARGO_PKG_VERSION}+{VECTRE_BUILD_NUMBER}` как E-NxT `v{version}`. Debug без bump.

## 9. Ворота

- Borderless: нет системного titlebar; min/max/close/drag работают (ручной/тест ChromeAction).
- `VectRE.app` load/save roundtrip unit tests (как E-NxT store).
- Console: 10k строк не кладёт UI (virtualised) — unit на snapshot/filter.
- Nav collapse persist.
- `cargo test -p vect-ui` без GPU. salsa не на UI-потоке.
- leftover High 11 / remu64 не трогать.

## Не копировать

Bot, clients, wizard, account, proxy, `requireAdministrator`, Mica на главном окне,
скриптовую консоль, i18n целиком в первой нарезке (строки EN/RU можно позже).
