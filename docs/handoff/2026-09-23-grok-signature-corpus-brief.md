# ТЗ: корпус сигнатур функций для VectRE (для Grok-агента)

Дата: 2026-09-23. Заказчик: VectRE (статический анализатор PE x86/x64 на Rust).
Смежный документ (формат хранения и сопоставление — делает агент remu64/rdex):
`docs/handoff/2026-09-23-remu64-sigdb-format.md`.

## 1. Цель

Собрать и постоянно пополнять **корпус функций известных библиотек**, чтобы
VectRE (как FLIRT/Lumina в IDA и FunctionID/BSim в Ghidra) давал имена
функциям в бинарях без символов: CRT, STL, стандартная библиотека Rust,
популярные open-source библиотеки.

**Твоя работа — данные, не код VectRE.** Ты выдаёшь пакеты в обменном формате
(§4). Бинарные сегменты `.vsig`, хэширование и сопоставление делаются на нашей
стороне из твоих пакетов. Код сопоставления не пиши.

## 2. Источники (по приоритету)

### Tier 1 — сборка из исходников (лучшее качество, чистая лицензия)

Собирай сам, с точной фиксацией компилятора и флагов:

- **Библиотеки (первая волна, 20):** zlib, zstd, lz4, bzip2, xz/liblzma,
  openssl (libcrypto+libssl), libsodium, mbedtls, sqlite3, libpng, libjpeg-turbo,
  giflib, libcurl, nghttp2, pcre2, expat, libxml2, protobuf, fmt, spdlog.
  Вторая волна — по `vcpkg` top-100 (скачивания), boost (header-heavy части —
  по инстанцированиям в тестовых программах), Qt Core (позже).
- **Компиляторы / конфигурации** (каждая комбинация — отдельный пакет):
  - MSVC toolsets v141 (VS2017), v142 (VS2019), v143 (VS2022), v144/v145
    (VS2026, какие доступны); clang-cl (последние 2 мажорные версии);
    MinGW-w64 GCC (последние 2 мажорные версии).
  - Арх: `x64`, `x86`. (arm64 — не сейчас.)
  - Оптимизация: `/O2`, `/O1`, `/Od` (MSVC); `-O2`, `-Os`, `-O0` (GCC/clang).
  - Рантайм: `/MT` и `/MD`.
  - **Обязательно `/Gy` (function-level linking, по COMDAT на функцию) и
    БЕЗ `/GL` / `-flto`** — LTCG-объекты содержат IL, а не машинный код, и
    для корпуса бесполезны.
- Сборку делай через vcpkg (triplets `x64-windows-static`, `x86-windows-static`
  + кастомные triplets под toolset/флаги) или CMake напрямую. Скрипты сборки —
  в репозиторий корпуса (§6), чтобы любой пакет пересобирался одной командой.

### Tier 2 — статические библиотеки установленных тулчейнов (только для приватного использования)

- MSVC: `libcmt.lib`, `libcmtd.lib`, `libvcruntime.lib`, `libucrt.lib`,
  `libcpmt.lib` (STL), `libconcrt.lib`, `msvcrt.lib`/`vcruntime.lib`
  (статические части: `_DllMainCRTStartup`, `__security_check_cookie` и т.п.),
  ATL/MFC static (`atls.lib`, `nafxcw.lib`, `uafxcw.lib`) — по всем
  установленным версиям VS.
- Windows SDK: статические `.lib` с кодом (`uuid.lib`, `libcmt`-соседи и т.п.;
  import-библиотеки, где только thunk'и, — пропускать или помечать `kind: thunk`).
- Rust: `rustup target add x86_64-pc-windows-msvc i686-pc-windows-msvc
  x86_64-pc-windows-gnu`, rlib'ы std/core/alloc (`lib/rustlib/<target>/lib/*.rlib`)
  для последних 6 стабильных версий; release-профиль std (как поставляется).
- **Все пакеты Tier 2 помечай `redistributable: false`** (проприетарные
  рантаймы Microsoft). Они собираются у владельца локально и не публикуются.

### Tier 3 — импорт готовых баз

- **Ghidra FunctionID** (`NationalSecurityAgency/ghidra-data`, каталог
  `FunctionID`, файлы `.fidbf`; лицензия Apache-2.0). Экспортируй через Ghidra
  headless (`analyzeHeadless` + Java/Python-скрипт по API `FidDB`) в §4 с
  `hash_family: "ghidra-fid"`: `full_hash`, `specific_hash`, `code_unit_size`,
  `specific_hash_additional_size`, имя, библиотека/версия/вариант, связи
  parent/child. **Байтов там нет** — поле `bytes` пустое, это нормально.
- **FLIRT `.pat`/`.sig` с публичного GitHub** — только репозитории с явной
  лицензией. Парсинг — например, Rust-крейт `lancelot-flirt` (Apache-2.0) или
  собственный парсер `.pat`. `hash_family: "flirt"`: шаблон (hex с `..`),
  длина, CRC16 хвоста, публичные/референсные имена. В `license` — SPDX репо;
  если лицензия неясна — **не брать**.

### Запрещено

- Сигнатуры, `.til`, `.sig` и любые данные из поставки IDA (лицензия
  Hex-Rays), утёкшие/взломанные базы, Lumina-дампы.
- Всё без определимого происхождения и лицензии.

## 3. Что извлекать (Tier 1/2)

Из каждого `.obj` / члена `.lib` / `.rlib` (COFF; для GNU — COFF из MinGW):

- Каждую **функцию** = COMDAT-секцию кода (или диапазон символа в `.text`
  без COMDAT, по размеру из символов/`.pdata`).
- Для функции:
  - `bytes` — сырые байты тела;
  - `relocs` — все COFF-релокации внутри тела: смещение, тип
    (`IMAGE_REL_AMD64_REL32`, `ADDR64`, `IMAGE_REL_I386_DIR32`, `REL32`, …),
    целевой символ (имя) и признак «цель — функция / данные / импорт»;
  - `callees` — имена функций, на которые есть релокации call/jmp;
  - имя mangled + demangled (MSVC — `undname` в стиле dbghelp, как `rdex-undname`;
    ключ — mangled: демангленный текст менялся со сменой демангера, UND-1;
    Itanium — `cpp_demangle`, Rust — `rustc-demangle`);
  - происхождение: библиотека, версия, объектный файл, секция.
- Инструменты на выбор (главное — воспроизводимость): Rust-крейт `object`,
  `llvm-readobj`/`llvm-objdump`, Python `lief`/`pefile`. Для `.rlib` — это ar-архив
  с COFF-объектами + метаданными (метаданные игнорировать).
- **Дедупликация** внутри пакета: одинаковые (`bytes`, `relocs`-маска, `name`)
  — одна запись; одинаковые байты с разными именами — все имена в
  `aliases` одной записи.
- Функции длиной < 6 байт или состоящие только из `jmp`/`ret` — сохранить,
  но пометить `flags: ["tiny"]` (на нашей стороне будут требовать доп. контекст).

## 4. Обменный формат

Один пакет = один набор (библиотека × версия × компилятор/toolset × арх ×
конфигурация). Файлы пакета:

```
<pack-id>/
  manifest.json
  functions.jsonl.zst     (zstd, уровень 19; одна функция — одна строка)
```

`pack-id`: `<lib>-<ver>-<compiler><toolset>-<arch>-<opt>-<crt>`, напр.
`zlib-1.3.1-msvc143-x64-O2-MT`, `rust-std-1.98.0-x64-msvc`,
`ghidra-fid-vs2019-x64`.

### manifest.json

```json
{
  "schema": "vectre-sigpack/1",
  "pack_id": "zlib-1.3.1-msvc143-x64-O2-MT",
  "library": "zlib", "version": "1.3.1",
  "source": { "url": "https://github.com/madler/zlib", "commit": "…", "tarball_sha256": "…" },
  "license": "Zlib",
  "redistributable": true,
  "compiler": { "family": "msvc", "version": "19.44.35207", "toolset": "v143",
                "flags": "/O2 /Gy /MT /GS", "linker_not_used": true },
  "arch": "x64",
  "hash_family": "raw",
  "producer": { "tool": "sigcorpus", "version": "0.1.0", "built_at": "2026-09-23T12:00:00Z" },
  "counts": { "functions": 842, "tiny": 37, "with_aliases": 5 },
  "functions_sha256": "…"
}
```

`hash_family`: `raw` (есть байты + релокации — Tier 1/2), `ghidra-fid`, `flirt`.

### Строка functions.jsonl (hash_family = raw)

```json
{
  "name": "?inflate@@YAHPEAUz_stream_s@@H@Z",
  "demangled": "int inflate(struct z_stream_s *, int)",
  "aliases": [],
  "object": "inflate.obj",
  "section": ".text$mn",
  "size": 1532,
  "align": 16,
  "bytes": "<base64>",
  "relocs": [
    { "off": 23, "size": 4, "type": "REL32", "target": "?inflate_fast@@YAXPEAUz_stream_s@@I@Z", "target_kind": "function" },
    { "off": 88, "size": 4, "type": "REL32", "target": "__security_cookie", "target_kind": "data" },
    { "off": 140, "size": 4, "type": "REL32", "target": "__imp_memcpy", "target_kind": "import" }
  ],
  "callees": ["?inflate_fast@@YAXPEAUz_stream_s@@I@Z", "__imp_memcpy"],
  "flags": []
}
```

### Строка (hash_family = ghidra-fid)

```json
{ "name": "…", "demangled": "…", "code_unit_size": 42,
  "full_hash": "0x1c2d…", "specific_hash": "0x9a8b…", "specific_hash_additional_size": 3,
  "parents": ["…"], "children": ["…"], "flags": [] }
```

### Строка (hash_family = flirt)

```json
{ "name": "…", "pattern": "4883EC28488B05........4833C4", "pattern_len": 32,
  "crc_len": 12, "crc16": "0x5A3C", "total_len": 96,
  "publics": [{ "off": 0, "name": "…" }], "refs": [{ "off": 40, "name": "…" }] }
```

Правила: UTF-8, числа — десятичные, хэши — строки `0x…`, `bytes` — base64
стандартный. Никаких полей вне схемы без согласования (добавляй в `ext: {}`).

## 5. Этапы и приоритеты

1. **Фаза 1 (главный выигрыш):** MSVC CRT/STL (Tier 2) для v143/v144/v145,
   x64+x86, `/MT` и `/MD`-статические части; Rust std (последние 6 версий, msvc
   x64/x86). Плюс 3 пилотные open-source библиотеки Tier 1 (zlib, sqlite3,
   openssl) — на них отлаживаем весь конвейер.
2. **Фаза 2:** остальные 17 библиотек первой волны × MSVC v143/v144 × x64/x86 ×
   `/O2`/`/O1`/`/Od` × `/MT`/`/MD`.
3. **Фаза 3:** импорт Ghidra FunctionID.
4. **Фаза 4:** clang-cl и MinGW-w64 для первой волны; FLIRT из публичных репо.
5. **Фаза 5 (постоянно):** vcpkg top-100, новые версии компиляторов и
   библиотек по мере выхода (раз в месяц — проверка новых релизов).

## 6. Поставка

- Отдельный git-репозиторий корпуса (например `vectre-sigcorpus`):
  скрипты сборки/извлечения, `packs.lock` (список пакетов с sha256),
  README с инструкцией «пересобрать пакет X».
- Сами пакеты — вне git (git-lfs или релизы), кроме маленьких пилотных.
- Пакеты `redistributable: false` не выкладываются публично никогда — только
  скрипт, который собирает их у владельца из его установленной VS/SDK.
- Каждая поставка: список новых/изменённых пакетов + статистика (§7).

## 7. Критерии приёмки

Для каждого пакета:

- `manifest.json` валиден по схеме; `functions_sha256` совпадает.
- Воспроизводимость: повторная сборка тем же скриптом даёт тот же
  `functions_sha256` (допускается расхождение только в `built_at`).
- Статистика: число функций, доля `tiny`, доля уникальных байтов
  (после маскирования релокаций) — > 90% для Tier 1 `/O2`.
- Контрольная проверка (Фаза 1+): для 3 библиотек собрать тестовую программу
  со статической линковкой, снять символы (`/DEBUG:NONE`), приложить к пакету
  (`validation/<pack-id>/test.exe` + её `.pdb` отдельно) — на нашей стороне
  по ней меряем recall/precision сопоставления.
- Никаких пакетов без `license`; Tier 2 — строго `redistributable: false`.

## 8. Вопросы — к владельцу VectRE

Любое отклонение от схемы §4, выбор инструментов, спорные лицензии —
согласовывать до массовой выгрузки. Пилот (Фаза 1, 3 библиотеки + CRT x64 v143)
— прислать до масштабирования.
