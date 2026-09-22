# Grok report 2026-09-22

HEAD includes `ba04147` and `0a3ae75`.

### Pass 2 — isolated target

Сборка шла в `C:\Users\Platon\AppData\Local\Temp\vectre-target-measure`, не в `target/`. Каталог после замеров удалён: он занял 6.5 GB и заполнил `C:` (os error 112 на линковке mcp-тестов). Свободно на `C:` после удаления: 5.52 GB.

#### B. Тёплый минимум отдельно от первого прогона

`Image::open_path`, 4 запуска. `run0` — первый (холодный для серии «с»; серия «без» читала уже прогретый файл). Тёплая цифра — минимум `run1..run3`. Дельта — тёплая.

| Binary | cold с | warm с | warm без | warm delta |
|---|---:|---:|---:|---:|
| kernel32.dll | 67 ms | 50 ms | 5 ms | +45 ms |
| ntdll.dll | 123 ms | 115 ms | 10 ms | +105 ms |
| Genymotion 337 418 024 B | 1322 ms | 331 ms | 224 ms | +107 ms |
| r_clmods.dll | 195 ms | 22 ms | 18 ms | +4 ms |

«С» kernel32 `[67, 58, 68, 50]`, ntdll `[123, 128, 132, 115]`, Genymotion `[1322, 445, 331, 345]`, r_clmods `[195, 30, 25, 22]`. «Без» `[5, 5, 5, 5]`, `[11, 10, 10, 11]`, `[216, 259, 224, 234]`, `[18, 18, 19, 18]`.

Все тёплые дельты < 500 ms. Оставить. Настоящая цена `pointer_tables` — у файлов с `.pdata`: ntdll +105 ms, kernel32 +45 ms. У `r_clmods` `.pdata` нет, функция выходит до скана (+4 ms — шум).

#### D. Дамп строкой, не кадром

`open_path` на `sleeper3.dmp` (тот же файл, что WinDbg ниже):

```
comment_w=Some("vectre-measure comment")
process_id=Some(51888)
create_time=Some(1790096083)
user_time=Some(0) kernel_time=Some(0)
processor 2496/2496 MHz
integrity=Some(12288)  // 0x3000 high
protected_process=Some(false)
flags=1015             // 0x3F7
modules=7
```

Семь модулей совпали с `!peb` / `lm`: sleeper, ntdll, kernel32, KERNELBASE, apphelp, ucrtbase, VCRUNTIME140. Стеков, handles и exception в этом выводе нет — их `Image` не хранит.

#### F. Размеры чистой release-сборки и старт окна под нагрузкой

| binary | bytes | к 7 848 960 / 18 373 120 / 31 560 704 |
|---|---:|---:|
| vectre.exe | 7 885 824 | +0.47% |
| vectre-mcp.exe | 18 400 768 | +0.15% |
| vect-ui.exe | 31 588 352 | +0.09% |

Дельта размера < 5%. Прежние 7 848 960 и 18 373 120 остаются.

Старт `vect-ui.exe` из этого каталога при 25 живых `rustc`: 39989, 3400, 2183 ms, затем 1337 и 2059 ms. Это не cold-start программы. Тихая пара с прошлого прогона (380 / 330 ms) ближе к 467 / 381 и её не заменяю.

#### E. Повтор только бывших падений

В изолированном каталоге, до того как кончилось место: `exports_test` 6/0, `pdata_test` 7/0, `relocs_test` 2/0.

`vect-mcp` там не собрался (`os error 112`). Повтор в обычном `target/` после освобождения диска: `docs_test` 2/0, `stdio_test` 2/0, `tasks_test` 5/0 (TTL внутри), `tools_test` 9/0. Падений нет.

Полную матрицу oracle/frame/structure/high в этом проходе не перезапускал: она уже 0 failed, а `oracle3_gate` под чужим `rustc` занимал 1353 s.

### Pass 1

Numbers below are from the first pass.

### B. pointer_tables cost

`Image::open_path`, 3 runs, minimum. «Без» — `let ptr_seeds = seeds::pointer_table_seeds_of_pe(&pe);` в `crates/vect-image/src/pe.rs` заменён пустым `Read`, release-сборка, строка возвращена.

| Binary | без ptr_tables | с ptr_tables | delta |
|---|---:|---:|---:|
| kernel32.dll (836 152 B) | 2 ms | 20 ms | +18 ms |
| ntdll.dll (2 522 008 B) | 4 ms | 55 ms | +51 ms |
| Genymotion installer (337 418 024 B) | 119 ms | 141 ms | +22 ms |
| r_clmods.dll (21 661 696 B) | 11 ms | 11 ms | 0 ms |

Прогоны «с»: kernel32 `[20, 20, 20]`, ntdll `[55, 58, 64]`, Genymotion `[1055, 146, 141]`, r_clmods `[152, 11, 11]`. «Без»: `[2, 2, 2]`, `[5, 4, 4]`, `[120, 119, 119]`, `[13, 11, 11]`.

Все дельты < 500 ms. Оставить как есть. У `r_clmods` нет `.pdata`, и `pointer_table_seeds_of_pe` возвращается до скана — поэтому 0 ms.

### D. Minidump gap-list

Дамп: `sleeper.exe`, `cdb` 10.0.28000.2526, `.dump /ma /c "vectre-measure comment"`, 11 621 484 байта. VectRE — `vect-ui.exe` после `ba04147`. Тост «not a usable minidump» не появился. Баннер: `Comment (W)`, `Process ID 51888`, `Process created`. Кадр: `corpus/packed/nav-dump-after-fix.png`.

| Поле | WinDbg | VectRE |
|---|---|---|
| Comment stream | `Comment: 'vectre-measure comment'`, CommentStreamW | баннер `Comment (W)` |
| MiscInfo (PID / create / user+kernel) | PID 51888, create `1790096083`, user 0, kernel 0, 2496 MHz, flags `0x3F7` | баннер: PID 51888 и `Process created`. Строка CPU time в видимый кадр не попала |
| Hidden modules | `lm`: 7 модулей, все в обычном списке. UnloadedModuleList нет | нет |
| Call stack per thread | `~*k`: 4 нити. 0 `main` ждёт `NtWaitForSingleObject`; 1–2 `TppWorkerThread`; 3 `ntdll!DbgBreakPoint` | нет |
| PEB.Ldr chain | `!peb` PEB `000000cfbbeb0000`, ImageBase `7ff785e20000`, 7 модулей (sleeper, ntdll, KERNEL32, KERNELBASE, apphelp, ucrtbase, VCRUNTIME140) | 70 безымянных диапазонов, имена Ldr не показаны |
| TEB / threads | 4 TEB: `bbeb1000` (main), `bbeb3000`, `bbeb5000`, `bbeb7000`. `!teb` LastError 0 | нет |
| Handles | HandleDataStream: 64 дескриптора. `!process 0 7`: `Could not get address of nt!KdVersionBlock` | нет |
| Exception context | `.ecxr` / `!analyze -v`: код `80000003`, `ntdll!DbgBreakPoint` `7ffaa8ce0c80`, bucket `BREAKPOINT_80000003_ntdll.dll!DbgBreakPoint` | нет |

x64dbg 2026.05.27 этот формат не открывает (`Invalid PE file!`). В релиз minidump viewer не входит.

Топ-3, которых в VectRE ещё нет: exception (нить, код, адрес), стек по нитям, handles.

### E. Full test matrix

`cargo test --release --no-fail-fast` после `0a3ae75`.

| Crate | test target | passed | failed | ignored |
|---|---|---:|---:|---:|
| vect-lift | oracle_mode64 | 84 | 0 | 0 |
| vect-lift | oracle_mode32 | 34 | 0 | 0 |
| vect-analysis | oracle2_test | 41 | 0 | 0 |
| vect-db | oracle3_gate | 29 | 0 | 1 |
| vect-db | frame_gate | 1 | 0 | 0 |
| vect-db | structure_gate | 9 | 0 | 2 |
| vect-db | high_gate | 1 | 0 | 2 |
| vect-mcp | (all tests) | 59 | 0 | 1 |
| vect-image | (all tests) | 41 | 0 | 0 |
| vect-project | (all tests) | 23 | 0 | 0 |
| vect-decomp | (all tests) | 158 | 0 | 0 |
| vect-deobf | (all tests) | 15 | 0 | 0 |

Единственный ignore в mcp — `mirror_test` (`a_lifter_refusal_in_ssa_…`). Остальные ignore — журнальные замеры lua/kernel32 в oracle3, structure, high.

Кросс-проверка `ba04147` / `0a3ae75`: `exports_test`, `pdata_test`, `relocs_test` — 0 failed. `tasks_test` (включая TTL) — 5 passed, 0 failed. `docs_test` 2/0, `stdio_test` 2/0, `tools_test` 9/0. Открытие `sleeper3.dmp` в `vect-ui` — без тоста.

### F. Bin size / latency

Повторный `Get-Item` после пересборки release: `vectre.exe` 7 881 216 (+0.41%), `vectre-mcp.exe` 18 395 648 (+0.12%), `vect-ui.exe` 31 565 312 (+0.01%). Дельта размера < 5%, оставляю прежние: **7 848 960** и **18 373 120**.

Cold-start окна `vect-ui.exe` в тихих повторах: **380 ms** / warm **330 ms** (−19% и −13% к 467 / 381). Один запуск, пока окно было под другими, отдал 3345 ms до заголовка — не беру его.

### By the way

`oracle3_gate` на загруженной машине шёл 1353 s (в прошлый тихий прогон 502 s), результат тот же: 29/0/1.
