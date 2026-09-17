# E2 — граф CFG, xrefs, поиск, overlay VA→RVA, прыжок по импорту

Дата: 2026-09-17. E в master. Макет `ui-shell-preview.html`. Не H.

Цель: окно — рабочий RE, не блокнот. Все запросы — worker, не UI-поток. Новое
становится CLI/MCP зеркалом.

## 1. Overlay: VA на входе, RVA в ключе

`rename_function` хранит RVA. CLI/MCP `project rename` принимают адрес как
сейчас (часто PDB VA): если `addr >= image.base()`, ключ = `addr - base`,
иначе ключ = `addr` (уже RVA). `functions`/`decompile --project` ищут overlay
по RVA. UI не меняет соглашение. Pin: rename VA `sign`, UI/`name_of(id, rva)`
видит имя.

## 2. Граф текущей функции

Снимок `cfg`: блоки `[start, end)` + succs. Раскладка слоёная, не force-directed:
Y = reverse-postorder, X = 0/1 для двух преемников. Узел — прямоугольник с
адресом входа. Клик по блоку = `select_listing(start)` (тот же синхрон, что
listing/C). Обратные рёбра (succ.index <= from) другим цветом. Не `egui_graphs`.
Нет CFG — «считается» / Partial, не фейковый граф.

## 3. Xrefs

Кодовые: `call_graph.callers[entry]` и `callees[entry]` (уже salsa). Панель
Xrefs текущей функции: to / from, имя+RVA. Клик — `select_function` того же
образа. Данных (dw в .rdata) в v1 нет — честный заголовок «code xrefs».
CLI `vectre xrefs <image> <addr>` + MCP `xrefs` (зеркало).

## 4. Поиск

Одно поле, режим:

| Режим | Источник |
|---|---|
| name | список функций + overlay |
| string | `strings` query |
| insn | listing текущей функции (мнемоника/операнды) |
| hex | байты образа, точная последовательность |
| pattern | hex с `??` (байт-wildcard) |
| comment | overlay-имена; **комментариев D нет** — не притворяться |

Поиск на worker. Результаты: addr + preview. Клик — функция, содержащая addr,
или listing. Не сканировать listing всех функций образа на каждый символ.

CLI `vectre search` + MCP `search`.

## 5. Импорт → вкладка

Клик по `module!name` / `module!OrdN` в C или listing: если в проекте есть
образ с этим файлом/экспортом — вкладка + `select_function`. Нет в проекте —
текст «не в проекте», не System32.

## 6. Hex таблица

`TableBuilder` как listing: addr │ hex │ ascii текущей функции (байты блока
или страницы функции). Поиск hex прыгает сюда.

## Не входит

H, VMP, comments/redo в redb, полный Sugiyama, поиск по всем listing образа
без бюджета, eframe.
