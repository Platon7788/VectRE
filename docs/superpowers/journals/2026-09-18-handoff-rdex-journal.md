# Журнал: handoff rdex → vect-image (2026-09-18)

## Зачем
`../remu64/docs/VECTRE-HANDOFF.md` (2026-09-18): rdex отдаёт `VmMemory` над mmap, экспорты и
`.pdata` с host-оракулом; VectRE держал свои копии парсеров и копировал дамп через temp-файл.
Spec: `docs/superpowers/specs/2026-09-18-handoff-rdex-design.md`, план
`docs/superpowers/plans/2026-09-18-handoff-rdex.md`.

remu64 на воротах: `f3a6765` (`main`, ahead 4 — локальные коммиты владельца; на старте задачи 1
был `cc17316`, за время стадии добавилась волна 5 unwinder — `RtlVirtualUnwind`, `RtlUnwindEx`,
`winapi/context.rs`; ничего из потребляемого `vect-image` не изменилось, `Cargo.lock` не тронут).
`cargo test -p remu64 --lib` — 79 ok; `RDEX_REQUIRE_MINIDUMP_ORACLE=1 … minidump_host_oracle` — 40 ok.

## Что сделано
- `vect-image/src/directories.rs` — единственное отображение rdex → VectRE (`ExportedSymbol`,
  `FunctionBounds`, `Read<T>`, `exports_of_pe`, `bounds_of_pe`, `bounds_of_dump_module`);
  `pdata.rs` удалён; `exports.rs` — только reader модулей дампа (временный, до
  `read_pe_exports_from_memory`).
- `Image::open_path` — основной вход; `open(bytes)` с `MDMP` отказывает по имени;
  `DumpImage { memory: VmMemory }` — без temp-файла, `to_vec()` и своего overlap-check
  (пересечение отвергает загрузчик, текст его). `PeView` потерял `bits`, `mapped_pe_bits` удалён.
- `Image::diagnostics()` — отказы rdex названы (`export directory: …`, `exception directory: …`,
  `exception directory of {name} at {base:#x}: …`) рядом с `relocation table ignored: …`;
  `.pdata` модулей дампа — `read_pe_exception_directory_from_memory` для модулей с захваченной
  заголовочной страницей.
- `vect_db::open_path[_with_pdb]` + общий `build_database`; CLI (`open()` → `(Database, ImageInput)`,
  15 мест), MCP (`ImageSlot::open`, переоткрытие по `rec.path`), UI (`load_functions`, `open_slot`,
  `load_catalog`) открывают по пути; `incremental` отказывает дампу по имени.
- `pdata_test` — новый контракт: отказ на load назван (`data directory 3 … past SizeOfImage`),
  unsorted / не кратно 12 → diagnostics, `end <= begin` — наш фильтр. `exports_test` — 6 тестов
  (форвардер, дыра RVA 0, `ord_N`, порядок по ординалу, отказ директории). `minidump_test` — по пути,
  без копии в `temp_dir()`, overlap от загрузчика, `.pdata` модуля из памяти. `never_panics` —
  +proptest `MDMP`+мусор через `open_path`. `open_path_test` (vect-db) — `open_path ≡ open(bytes)`.

## Отклонения от плана (ошибки плана, не кода)
- Задача 2: план велел опустошить `pe_views()` для PE сразу, но старый `.pdata`-reader (жил до
  задачи 3) читал через `pe_views()` — PE-арм оставлен до задачи 3.
- Задача 5: `common::corpus::corpus_dir()` — это `corpus/`, бинари в `corpus/build/`.
- Задача 3: после удаления `pdata.rs` clippy назвал мёртвыми `PeView.bits` и `MappedHeaders.bits` —
  удалены (план их не предусматривал).

## Ворота
- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` — зелёные.
- `cargo test --workspace --no-fail-fast` на `stage-handoff-rdex` `8a7e7f9` (после merge master
  `da7f8c3`): **146 бинарников, 1194 passed / 0 failed / 7 ignored**, `exit=0`. Baseline cleanup:
  144 бинарника, 1145 / 1 / 7 — единственный красный (`pdata_test`) закрыт, +49 тестов
  (ui-polish + handoff).
- Оракульные ворота, те же числа, что в cleanup: `corpus_gate` 11 ok (7,7 с), `high_gate` 1 ok
  (651 с), `oracle3_gate` 29 ok / 1 ignored (714 с, `cl` компилировал), `structure_gate` 9 ok (647 с),
  `signature_gate` 1 ok, `frame_gate` 1 ok (71 с), `incremental_gate` 1 ok (358 с). Число функций
  на корпусе не изменилось: rdex отдал те же `.pdata`/экспорты, что старые reader'ы.

## Просьбы к remu64
`docs/rdex-requests-2026-09-18.md` — 29 пунктов: A (упёрлись сразу: `read_pe_exports_from_memory`,
`mapped_data_directory`, мягкая загрузка, типизированные ошибки, `find_module_for_address`), B
(директории PE: debug/Rich/CLR/семена/EH-данные/цепочки/RTTI/IAT-реконструкция/API-set/ресурсы/
overlay/аномалии), C (minidump), D (контракты качества). Агент remu64 принял: блок A — волна 5
задача 7, остальное — волна 6 по нашему приоритету. Когда выйдет A — стадия **handoff-2**: снять
`exports.rs`-reader дампа, `mapped_headers`, `relocs.rs`-хирургию, матчинг по тексту ошибки в `pe.rs`.

## Изменения поведения (названные)
- Образ с data-directory за `SizeOfImage` больше не открывается (rdex); раньше читался «сколько есть».
- `.pdata` не кратная 12 / не отсортированная → пусто + diagnostics (раньше — частичное чтение).
- `vectre incremental` на дампе — отказ (раньше работал через копию во temp).
- Порядок `exports()` — по ординалу (раньше: именованные, затем безымянные).
- `Image::open(bytes)` с `MDMP` — отказ; дамп только через `open_path`.

## Не сделано (сознательно)
- Форвардеры как символы; delay-imports; `thread_names`/`exception` в UI; `FunctionExecutor` (H);
  unwinder (волна 5 rdex уже есть — потребитель появится в H).
- Следующая стадия — **ida-parity** (спек `2026-09-18-ida-parity-design.md`, план
  `2026-09-18-ida-parity.md`), исполнение через субагентов на задачу.
