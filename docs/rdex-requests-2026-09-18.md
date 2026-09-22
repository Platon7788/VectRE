# rdex: что нужно VectRE дальше (2026-09-18)

Ответ на `../remu64/docs/VECTRE-HANDOFF.md` после стадии `stage-handoff-rdex`: `vect-image` теперь
читает экспорты, `.pdata` и minidump через rdex (`main` `f3a6765`). Ниже — что упёрлось сразу,
что нужно для полноты извлечения, и какие ловушки надо закрыть на стороне загрузчика. Каждый
пункт — с тем, как VectRE будет им пользоваться: это не пожелания, а потребители.

Что уже есть и чем VectRE пользуется (не повторять): `PeImage::{load, load_at}`, секции/директории,
`read_pe_exports`, `read_pe_imports` / delay / bound, `read_pe_exception_directory[_from_memory]`,
`read_unwind_info`, `virtual_unwind`, `read_pe_load_config` (cookie, SEH-таблица, CFG-таблица),
`TlsDirectory`, `read_pe_resources` (VS_VERSIONINFO, manifest), `read_pe_certificates`,
`MinidumpLoader` (модули, unloaded, потоки + имена, exception, token, handles, MemoryInfoList,
Memory64List, wow64, function tables), `PeSymbolizer` (RSDS + PDB за feature).

## A. Упёрлись сразу (блокируют удаление копий парсеров в VectRE)

1. **`pe_exports::read_pe_exports_from_memory(&dyn MemoryTrait, base) -> Result<Vec<PeExport>>`** —
   то, что `PeSymbolizer` делает приватно. Потребитель: экспорты модулей дампа. Пока это —
   единственный собственный парсер директории, оставшийся в `vect-image/src/exports.rs`.
2. **`pe_image::mapped_data_directory(memory, base, index) -> Option<(rva, size)>`** и
   `mapped_headers(memory, base) -> Option<MappedHeaders { bits, entry_rva, n_dirs, dir_at, size_of_image }>`
   рядом с `mapped_exception_directory`. Потребитель: `vect-image/src/minidump.rs::mapped_headers`
   (удалится) и точка входа модуля дампа.
3. **Мягкая загрузка для анализа.** Сегодня `PeImage::load` отказывает всему образу, если
   (a) цепочка релокаций битая — даже по предпочитаемой базе, где релокации не нужны;
   (b) любая data-directory выходит за `SizeOfImage`. Для дампов-как-PE (VMProtect, `r_clmods.dll`)
   это норма, а не ошибка. VectRE обходит (a) хирургией заголовка (`vect-image/src/relocs.rs`
   обнуляет директорию и грузит копию) — это костыль. Нужно:
   `PeImage::load_lenient(file) -> (PeImage, Vec<Refusal>)` (или `LoadOptions { relocate: bool,
   directories: Strict | Lenient }`): образ отображается по предпочитаемой базе, каждая
   отвергнутая директория — именованная запись, а не отказ образа. Потребитель:
   `Image::diagnostics()`.
4. **Типизированные отказы вместо текста.** VectRE сейчас узнаёт причину по подстроке
   `"base relocation table is malformed"` — это хрупко. Нужен `enum PeLoadError { MalformedRelocations,
   DirectoryPastImage { index, rva, size }, SectionPastImage { name }, NotPe, … }` с `Display`, и
   такие же enum'ы у `read_pe_exports` / `read_pe_exception_directory` (`NotSorted`, `NotWholeEntries`,
   `TooSmall`) — тексты диагностик VectRE опираются на них.
5. **`find_module_for_address` → `(name, base, offset)`**: третий элемент — смещение, не размер
   (handoff §1.1). Переименовать поле/док или вернуть `ModuleInfo` целиком, чтобы никто больше не
   принял offset за size.

5a. **`read_pe_exports`: таблицы экспорта вне диапазона data-directory** (найдено 2026-09-18 вечером на
   `F:\Games\AdenLand\system-aden.land\Engine.dll`, x86, base `0x10000000`, `SizeOfImage 0x2f63000`).
   Сегодня директория передаётся в `object::ExportTable::parse(&image[start..end], directory_rva)`, и
   `AddressOfFunctions`/`AddressOfNames`/`AddressOfNameOrdinals`/строки имён резолвятся относительно
   **начала директории**: если таблица лежит раньше директории или вне её размера, `wrapping_sub`
   переполняется, `object` отвечает «Invalid PE export address table», rdex отказывает всей директории.
   В `Engine.dll`: dir 0 = RVA `0x2ea830f`, size `0xb4344`; `IMAGE_EXPORT_DIRECTORY { Name = 0, Base = 1,
   NumberOfFunctions = 13780, NumberOfNames = 13780, AddressOfFunctions = 0x2dfaba8, AddressOfNames =
   0x2e9abbf, AddressOfNameOrdinals = 0x2df4000 }` — все 13 780 RVA внутри образа, нулей нет; Windows и
   IDA читают их. Нужно: разобрать 40-байтную `IMAGE_EXPORT_DIRECTORY` самим и читать три таблицы и
   строки из **отображённого образа по RVA** с проверкой против `SizeOfImage` (потолки на
   `NumberOfFunctions/Names` — сколько помещается в образ, как `MAX_EXCEPTION_DIRECTORY_SIZE`);
   `Name == 0` допустимо; признак форвардера — RVA внутри `[directory_rva, directory_rva + size)` (как
   сейчас); запись с RVA вне образа — пропуск с диагностикой по записи, не отказ директории. Тест —
   фикстура с `AddressOfFunctions < directory_rva`; host-оракул — `LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES)`
   + `GetProcAddress` по ординалам на этом файле. **Потребитель: без этого discovery на защищённых DLL
   слеп (Engine.dll — 7 функций вместо тысяч).** Приоритет — выше всего блока A.

## B. Директории и структуры PE, которых нет (для полноты извлечения)

6. **Debug directory публично**: `read_pe_debug_directory(pe) -> Vec<DebugEntry>` — `RSDS` (GUID, age,
   путь PDB), `POGO`, `REPRO`, `VC_FEATURE`, `EX_DLLCHARACTERISTICS`. Сейчас RSDS есть только внутри
   `PeSymbolizer`. Потребитель: сверка `.pdb` с образом (VectRE подбирает sidecar-PDB по имени —
   надо по GUID/age), шапка листинга («PDB File Name», как в IDA).
7. **Rich header**: `read_rich_header(file) -> Option<RichHeader { entries: [(tool_id, build, count)],
   xor_key, checksum_ok }>`. Потребитель: провенанс (MSVC какой версии, линкер, наличие MASM/Rust
   объектов), детект пакеров (Rich стёрт/подделан), шапка листинга.
8. **CLR header** (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`): хотя бы `is_dotnet()` + метаданные
   (`MetaData` RVA/размер, флаги `ILONLY`). Ловушка: .NET-сборка сегодня разбирается как x86-код —
   `entry_point` ведёт в `_CorExeMain`-заглушку, а всё тело — IL. VectRE должен отказать по имени.
9. **Точки входа как список семян**: `entry_points(pe) -> Vec<(u64, EntryKind)>`: `AddressOfEntryPoint`,
   TLS-callbacks (`TlsDirectory.callbacks_address` — прочитать сам массив до нуля), CFG
   `GuardCFFunctionTable` (**все функции с взятым адресом** — на x64 это сотни-тысячи семян,
   которые не найти по `call`; IDA берёт их), `GuardEHContinuationTable`, SEH-таблица x86
   (`SEHandlerTable`), экспорты, DllMain. Потребитель: `discover_functions` — сейчас семена только
   экспорты + entry + `.pdata`; замер на `vectre.exe`: 616 функций из 14 700 достижимы только через
   таблицы указателей.
10. **Данные обработчиков исключений**: по `UnwindInfo` с `UNW_FLAG_EHANDLER/UHANDLER` —
    `ExceptionHandlerData`: (a) `__C_specific_handler` → `SCOPE_TABLE` (`__try/__except/__finally`:
    begin/end/filter/handler RVA); (b) `__CxxFrameHandler3/4` → `FuncInfo` (unwind map, try-blocks,
    catch-handlers/funclets, IP-to-state; v4 — сжатый формат). Потребитель: funclets как семена
    функций и границы (`catch_handler` в IDA — отдельная функция), `noreturn`-семантика `throw`,
    C++ EH в декомпиляторе. Сейчас `UnwindInfo` отдаёт RVA обработчика и сырые данные — этого мало.
11. **Цепочки `.pdata`**: `chain_parent(table, entry) -> Option<usize>` для `UNW_FLAG_CHAININFO` —
    родительская функция фрагмента. Потребитель: фрагмент = chunk своей функции, не отдельная
    (IDA считает так; у нас пока каждая запись — функция).
12. **RTTI MSVC**: `??_R4` `CompleteObjectLocator` → `TypeDescriptor` (имя класса), `ClassHierarchyDescriptor`,
    `BaseClassDescriptor` → `read_rtti(pe) -> Vec<VTable { va, class_name, bases }>`. Потребитель:
    имена vtable/классов в листинге и декомпиляторе (как «modern» IDA/Ghidra), семена методов.
13. **Таблицы указателей как объект**: `pointer_tables(memory, section) -> Vec<PtrTable { va, slots,
    shape }>` с распознаванием формы Rust-vtable `[drop, size, align, методы…]`, MSVC vtable (через
    RTTI), `&[fn]`-срезов. Потребитель: discovery (сейчас обход обрывается на `size`/`align` — см.
    `vect-analysis/src/discovery.rs::pointer_table`). Если это «не rdex» — скажите, сделаем у себя.
14. **`IMAGE_DIRECTORY_ENTRY_IAT`** (границы IAT) и **реконструкция импортов из дампа**: когда
    дескрипторы импорта уничтожены (VMProtect/Themida-дампы), IAT-слоты ещё указывают в экспорты
    загруженных модулей — `rebuild_imports_from_memory(memory, base, modules) -> Vec<PeImport>`
    (как Scylla). Потребитель: имена `call [rip+x]` в дампах; сейчас там голые адреса.
15. **Форвардеры до конца**: `PeExportTarget::Forward*` + разрешение через **API-set schema**
    (`api-ms-win-*` → реальный модуль; в дампе схема есть в PEB `ApiSetMap`, на диске —
    `apisetschema.dll`). Потребитель: `kernel32!HeapAlloc → ntdll!RtlAllocateHeap` в xrefs и именах.
16. **Ресурсы**: `RT_STRING` (таблицы строк — IDA показывает их как строки), `RT_RCDATA`/`RT_BITMAP`
    перечисление с размерами, детект вложенных PE/архивов в ресурсах (дропперы). VS_VERSIONINFO
    и manifest уже есть.
17. **Overlay**: `overlay(file) -> Option<(offset, len)>` — данные после последней секции
    (инсталляторы, пакеры, подписи вне `SizeOfImage`). И `checksum_ok()` по `CheckSum`.
18. **Аномалии секций одним вызовом**: `PeInspect::anomalies() -> Vec<Anomaly>`: `VirtualSize ≫ SizeOfRawData`
    (упаковано), W+X секции, имена `.vmp*/.themida/.aaz*/UPX*`, энтропия > 7.2, нулевая точка входа
    вне `.text`, пересечения секций, `SizeOfHeaders` меньше таблицы секций. Потребитель: тост при
    открытии и режим «дамп/пакер» в discovery.

## C. Minidump

19. **Модули без страниц заголовков**: `MiniDumpNormal` не пишет страницы модулей — экспортов и
    `.pdata` у них нет. Нужен `module_image_from_disk(module) -> Option<PeImage>`: найти файл по пути
    из ModuleList (или по RSDS GUID в symbol store), отобразить по базе модуля, пометить
    `source: Disk`. Потребитель: `.pdata`/экспорты system-DLL в дампах, границы функций для стека.
20. **Скрытые модули**: сверка ModuleListStream ↔ PEB `Ldr` (`InLoadOrderModuleList`) ↔ скан
    `MZ`/`PE` по захваченным регионам → `hidden_modules()` (manual-map, инъекции, анти-дамп).
    Ловушка: ModuleList в дампе можно подделать.
21. **Стеки потоков**: `virtual_unwind` уже есть — `call_stack(thread) -> Vec<Frame { rip, rsp, module,
    function }>` для каждого потока и для exception-контекста. Потребитель: «где упало» в UI,
    семена функций из адресов возврата.
22. **API-set из дампа** (см. 15) и **`Memory64List`** для полных дампов — проверить, что путь
    `create_memory()` его отдаёт без копии (mmap-срезы), как `MemoryList`.
23. **Comment streams** (`CommentStreamA/W`) и `MiscInfo` (PID, времена процесса) — в шапку.

## D. Контракты качества (чтобы не впадать в ловушки)

24. **Никакого «читать сколько есть»**: любой reader либо отдаёт полный результат, либо
    именованный отказ. Усечение молча — ловушка (VectRE это уже прошёл с `.pdata`).
25. **Потолки на всё объявленное**: как `MAX_EXCEPTION_DIRECTORY_SIZE` — для экспортов
    (`NumberOfFunctions/Names`), импортов (длина thunk-цепочки), ресурсов (глубина дерева, число
    узлов), релокаций (число блоков), TLS-callbacks, строк (длина). Число из файла — не размер
    аллокации.
26. **Проверенная арифметика адресов** во всех reader'ах (`checked_*`; индексация через `get`),
    и **never-panic proptest** на каждый публичный вход (мутации заголовков/директорий, как
    `vect-image/tests/never_panics.rs`) — в rdex, не только у потребителя.
27. **Host-оракул на каждую директорию**, не только exports/exception/minidump: imports
    (`LoadLibraryEx` + `GetProcAddress`), load config (`RtlQueryImageFileKeyOption`/чтение из
    загруженного модуля), ресурсы (`FindResource/LoadResource`), TLS (`__tls_used`), debug directory
    (`ImageDirectoryEntryToData`). Правило handoff §5 распространить на всё.
28. **Одна модель отказа**: `Diagnostics`/`Refusal` типы с уровнями (`Refused`, `Degraded`, `Note`)
    вместо `anyhow` со строками; VectRE печатает их как есть в `Image::diagnostics()` и тостах.
29. **Загрузка больших образов**: `clmods.dll` — 300 МБ адресного пространства; `PeImage::load`
    материализует всё. Ленивое отображение секций (`bytes_at` по требованию, `SizeOfImage`-cap) или
    хотя бы `load` без копии для секций с `SizeOfRawData == 0`.

## E. Приоритет со стороны VectRE

1–5 (снимают код из `vect-image`), затем 9 + 10 + 11 (семена и границы — прямой рост числа и
точности функций), 3/4/18 (дампы-как-PE без костылей), 6/7 (шапка листинга и PDB по GUID),
14/15/19–21 (дампы), остальное — по мере.
