# Полный live GUI/MCP pipeline: reborn x86 и lu4 x64

## Текущий статус после реализации VP-065

Это историческая запись live-аудита VP-064 и его исходных RED controls.
Актуальные замечания — [feeback_data.md](../../feeback_data.md), исправления
и точные новые квитанции — [c-quality-closure](2026-10-08-c-quality-closure.md).
C-02/C-03/C-04/C-05 закрыты в проверенных slices новой сборки. C-01 остаётся,
C-06 требует fresh repro, C-07 ограничен explicit ABI refusal, новый C-08
фиксирует отсутствующие callee declarations. Ниже сохранены старые результаты,
адреса и counts; они не объявляются текущими дефектами или новым census.
Пользовательский GUI реализацией не перезапускался; свежие GUI-host mirrors
проверяли backend/bridge, не native renderer.

## Вывод и границы записи

2026-10-08, VP-064. Проверенный тогда GUI/MCP устойчиво отвечает в сценарии;
индекс, байты, прямые CFG/XREFS, каталоги и поиск выдержали независимые проверки.
Главный риск — **достоверность завершённого псевдокода**. Есть подтверждённое
отличие полезного поведения C, потеря FS/GS-входа, неверная печать типов и
недиагностированные чтения неинициализированных C-переменных. `done=true`
сейчас нельзя использовать как гарантию корректного C.

Это аудит, а не исправление перечисленных дефектов. Runtime/test sources,
пользовательские patches, имена, комментарии, проект и вкладки не изменялись.
DLL не загружались нативно: оригинал и собственные компиляции C проверялись
в Unicorn. Проверки описывают конкретные входы и области, без оценки 99.99%.
Scope-результаты включают ILT/общие тела и не являются независимыми случаями.

Предыдущие изменения и квитанции: [NxT quality](2026-10-08-nxt-quality.md).
Приоритеты P1/P2 ниже — порядок устранения дефектов и пробелов, не CVSS.

## Идентичность проверенной системы

GUI пользователя: PID 35028, `vectre-gui`, release `89c313c`, localhost:7392,
protocol 2025-06-18. Обе вкладки ready: 828 функций x86 и 800 x64. Источник
измерений — текущий процесс и прямой HTTP MCP; старые квитанции не подменялись.

| Вход | Путь / SHA-256 |
|---|---|
| x86 DLL | `D:\GitHub\VsProjects\NxT-Bundle\x32\bootstrap\build_reborn\Debug\reborn_base.dll` / `732cd16d9197746dc0a7f37e4bb79bbd33a60a522d675be8898e260893590fbe` |
| x64 DLL | `D:\GitHub\VsProjects\NxT-Bundle\x64\bootstrap\build\Debug\lu4.dll` / `cd64bac4949303f4289bc58086ef9bb2588156e0e0bac5dca0b65b507efdd0d8` |
| vect-ui.exe | `9e233d8780aee05253e978c2c15b59e5c078a2f9a6994f9bcce8e5ea170693ba` |
| vectre.exe | `b66bc902a0dcffe12945293ae3a2365401f3ac1598ea8a90c5355ba9300de17e` |
| vectre-mcp.exe | `94b8b7da549f8ef8bab67d89f4a7d892e8a65ab3b681054c9b2ecd612f28d8a7` |

x86 RSDS/PDB GUID `5d8f0a9f-ea98-4d78-ba07-526209ecf32f`, age 145;
x64 GUID `4e93e773-7d1c-4ac6-9e2b-fef898028d53`, age 1. Обе пары совпадают.
Источник x86: 218 уникальных checksum-записей совпали, одна нет; x64 — 215
совпали. Расхождение x86 относится к generated `payload_embed.h`: expected
`062ca98986cf2816f3e46c270642d2dd4c16e05ebb14d794942bd95d60759eca`, actual
`db0fbdac25e9849a47488cdd6fd7959ecf69a94e997eb04b3bd05c71633e495d`.
Зависимые от него выводы по исходнику исключены; это drift входа, не баг VectRE.
Исходники проверенных helper-функций и hde64.h совпадают с PDB checksums.

Fresh `baseline.json` фиксирует HEAD, runtime/config source hashes, DLL/PDB и
три release-файла. Последующая проверка `additional-review.json` не обнаружила
изменений этих источников, бинарников или входов в ходе аудита. Изменения
документов и добавление Python probe не являются изменением Rust runtime.

## Что проверено

Эталон был зафиксирован до результатов: raw PE + pefile; LLVM PDB; source с
совпавшим checksum; Capstone x86/x64; Clang; оригинальные инструкции против
compiled emitted C в Unicorn. SameError, partial, отказ и ошибка harness
считались отдельно. Два HTTP reader workers; тяжёлые censuses последовательно.

| Проверка | x86 | x64 | Результат / ограничение |
|---|---:|---:|---|
| Все indexed scopes × 14 стадий | 828 | 800 | 22 792 запросов; 0 request errors, 0 расхождений двух текстовых каналов |
| Scoped CFG blocks / decoded insns | 5 896 / 40 350 | 4 020 / 29 240 | Байты, длины, геометрия, pred↔succ, reachability, прямые терминаторы, REP/stop проверены |
| Indexed direct-call edges | 1 590 | 1 536 | 0 отсутствующих/лишних inverse refs; дополнительно 3 256 callers/callees adapters совпали с xrefs |
| PDB executable procedure starts | 731 | 201 | Ни одного отсутствующего начала |
| PDB function-public starts | 619 | 612 | Ни одного отсутствующего начала; не складывать с procedures без дедупликации |
| Whole/case-sensitive PDB name queries | 1 340 | 732 | Все ожидаемые адреса найдены; public и procedure aliases |
| .pdata starts | 0 | 170 | Все x64 начала представлены |
| Imports / ordinary exports | 20 / 0 | 15 / 1 | Точное совпадение с raw PE; поиск full import names / export name также проходит |
| Strings min_len=5 | 4 194 | 1 645 | Все возвращённые байты и printable-ASCII completeness совпали |
| Strings min_len=4 | 5 084 | 11 937 | То же; поиск использует min4, смешивать с min5 нельзя |
| Search modes/options | 29 cases + 15 negatives | 29 + 15 | name/string/insn/hex/pattern/comment, case/whole/scope, pages, foreign/invalid cursors; 0 итоговых issues |
| Lift census seen / lifted / intrinsic / refused | 34 511 / 34 510 / 1 / 0 | 24 946 / 24 945 / 1 / 0 | Intrinsic int3 не считается обычной восстановленной семантикой |
| SSA census 32 states: Same / SameError | 795 / 33 | 767 / 33 | 0 divergence, 0 liveness violations; Low↔SSA, не CPU↔C |
| C done / partial | 231 / 597 | 151 / 649 | Завершённость выдачи, не доказанная семантическая эквивалентность |
| C done с Clang uninitialized warning | 134 | 85 | Подтверждённый дефект выдачи; часть чтений мёртвые, не каждый scope — новый counterexample полезного поведения |
| C compiler errors, done / partial | 0 / 14 | 2 / 2 | Внутренний C flow screen; внешние прототипы допущены отдельно |
| Source↔original helper inputs | 133 286 | 133 286 | 0 несовпадений; emitted O0/O2 содержит ошибки, перечисленные ниже |
| CLI mirrors | 40 | 50 | 90 точных text comparisons, 0 differences |

14 стадий: function, cfg, disasm, xrefs, vir, raw SSA, processed SSA, frame,
signature, high, types, structure, decompile, deobf. Результаты compressed в
`stages/chunk-*.jsonl.gz`; ответы MCP содержат timing и diagnostics.
Все 22 792 structured stage outputs дополнительно прошли jsonschema validation
по фактическому direct tools/list. Это проверка формы ответа, не его семантики.

У lift census единица дедупликации — первое появление начала блока. x86 имеет
34 505 уникальных физических instruction tuples, но 34 511 инструкций в
первом наборе каждого block start из-за пересечений; x64 — 24 946 в обоих.
Эта разница не является потерянными инструкциями и не скрывалась.

SSA SameError на каждой архитектуре: 32 scope с fuel 5 000 control transfers
и один с немоделируемым int3. Их 66 суммарно нельзя прибавлять к 1 562 Same
как 1 628 независимых успешных семантических сравнений. Бюджеты не увеличивались.

## Подтверждённые дефекты и слабые места на сборке VP-064

### C-01 — done=true при неинициализированных C-чтениях, P1

**Наблюдение:** Clang обнаружил такие чтения в 219 из 382 done scope-результатов.
Примеры: x86 `0x10001055` печатает `v211=v56` до определения v56 и возвращает
v211 на NULL-пути; x64 wchar_len `0x180003D50` печатает zero idiom через
неинициализированный v7; множество x64 функций вычисляет `v3+24` для мёртвого
восстановления SP. Dead copy также присутствует в x86 AppendStr, но его полезный
выход прошёл новые проверки. Не все 219 предупреждений означают 219 различий
полезного поведения: scope-алиасы и мёртвые выражения учитываются отдельно.

**Владелец:** vect-decomp High/out_of_ssa/c_print. Проверять полную определённость
того C, который действительно напечатан, включая обычные machine inputs,
копии, frame/home aliases и dead expressions. Текущий out_of_ssa отдельно
пропускает часть fixed machine-input классов, а printer не материализует их
как C-вход или явную unknown boundary.

**Код:** [out_of_ssa.rs](../../crates/vect-decomp/src/out_of_ssa.rs),
[c_print.rs](../../crates/vect-decomp/src/c_print.rs),
[high.rs](../../crates/vect-decomp/src/high.rs).
**Квитанции:** compiler-review.json, compiler/*.raw.c, chain/*-high.txt и
*-decompile.txt. **Закрытие:** все done результаты проходят meaningful
defined-use checks; неизвестное чтение имеет boundary + partial; meaningful
original↔C controls проходят. Массовая инициализация локальных переменных нулём
не является исправлением: она меняет наблюдаемую семантику.

### C-02 — FS/GS-вход потерян на границе C, P1

**Repro:** x86 X_GetPeb `0x1000A890`, x64 `0x18000A670`, оба done без C diagnostics.
В исходной инструкции `mov eax,[fs:30h]` / соответствующее GS-чтение;
lift и High сохраняют segment-base register, но C превращает его в
неинициализированный v12/v1 и разыменовывает `48+v12` / `96+v1`.

Unicorn с controlled FS/GS base=0 и значениями 0x55667788 / 0x99AABBCC
показывает правильное чтение оригинала. Emitted O0 делает unmapped read в
обоих случаях на обеих архитектурах; O2 возвращает другое значение без fault.
Это подтверждённый C defect, не свидетельство дефекта remu64/lifter.

**Владелец:** vect-decomp ABI/High/C machine-input boundary. Нужен явный
environment intrinsic/вход, либо честный partial. **Квитанции:**
x86/semantic-review.json, x64/semantic-review.json, chain/*-vir.txt,
*-high.txt. **Закрытие:** оба environment values проходят original↔C или
выдача честно названа unsupported; отсутствие падения само по себе не PASS.

### C-03 — typed memory использует старое значение продвигаемого указателя, P1

**Repro:** x64 AppendStr `0x180009FC0`, done=true. High правильно хранит
`[v11+56] = [v11+56]+1`; C обновляет s32, но очередное чтение опять заменяет
на `a3->opcode`. Current param_alias/home-slot mapping сохраняет привязку
к исходному аргументу после изменения значения слота.

Минимальный заданный вход: dst=`hello\0`, cap=8, pos=0, src=`A\0`.
Source и оригинальная DLL дают dst=`A\0llo\0`, return=1; emitted C даёт
`AAAAAAA\0`, return=7. На 14 из 60 входов O0 и O2 расходятся с оригиналом;
source↔original — 0 расхождений. То же семейство x86 на 60 входах совпало
при корректном binding по advertised ParamLoc.

**Владелец:** [infer.rs](../../crates/vect-decomp/src/infer.rs) param_aliases,
[c_print.rs](../../crates/vect-decomp/src/c_print.rs) try_emit_typed_mem.
**Квитанции:** x64/semantic-review.json, chain/x64-180009FC0-high.txt,
compiler/x64-180009FC0.raw.c. **Закрытие:** mutation-aware, path-sensitive
alias proof или консервативный numeric-address fallback; loop/branch/reassignment
controls, raw и typed C оба сохраняют память и результат.

### C-04 — безымянные типы печатаются как невалидные и конфликтующие имена, P1

**Repro:** x64 hde64_disasm `0x180022BF0` и ILT scope `0x1800018A2` done=true.
Печатаются `struct <unnamed-tag> imm/disp` и два определения того же тега.
Clang отказывает независимо от внешних прототипов. Ещё два partial scope
ссылаются на те же сломанные типы. Одного sanitizing строки недостаточно:
различные anonymous TypeId требуют различных стабильных имён и порядка deps.

**Владелец:** vect-symbols/type-store identity и C type printer.
**Код:** [tpi.rs](../../crates/vect-symbols/src/tpi.rs),
[vect-types](../../crates/vect-types/src/lib.rs), c_print emit_struct_defs.
**Квитанции:** quality-metrics.json, compiler-review.json.
**Закрытие:** C identifiers/dependency ordering по идентичности типа,
forward/cyclic/anonymous controls и Clang проверка всего объявления.

### C-05 — union/packing/layout не переживают type roundtrip, P1

**Наблюдение:** LLVM PDB содержит LF_UNION и исходный checksum-matching hde64.h
использует packed hde64s. VectRE-owned TpiRec сворачивает Struct и Union в один
вариант; TypeStore сохраняет его как Struct; C printer объявляет обычный struct,
не обеспечивая исходный layout. Ownership установлен в VectRE, не remu64.

Независимый Clang layout control: source size=37, offsets imm=21, disp=29,
flags=33. После **только** разделения anonymous имён и перестановки объявлений
печатная модель имеет size=56, offsets=24/40/48. Все четыре static assertions
не проходят. Это диагностический вариант для локализации, не исправленный C.

**Владелец:** vect-symbols → vect-types → vect-decomp c_print.
**Квитанция:** layout-review.json, layout/reference.c и
layout/printed_names_order_only.c. **Закрытие:** preserve aggregate kind,
overlap/packing/bitfield/array/alignment semantics или raw-offset accesses;
sizeof/offsetof и original↔C memory controls. Нельзя считать names-only fix
доказательством корректного layout.

### C-06 — напечатанные frame slots не объявлены, P2

14 x86 partial scope не компилируются: `use of undeclared identifier 's0'`.
Примеры `0x10002770`, `0x100070C0` и соответствующие ILT scopes. Printer
пропускает offset=0 в emit_frame_slots, но может печатать его обращения.
Существующий partial честно ограничивает полноту, однако C остаётся сломанным.

**Владелец:** c_print frame slots / frame-to-C boundary. **Квитанции:**
quality-metrics.json undeclared_s0 и compiler-review.json errors.
**Закрытие:** согласовать объявление, доступ, return-PC semantics и explicit
unknown boundary; не превращать сохранённый return address в обычный C return.

### ABI-01 — номинальные сигнатуры остаются слабыми при доступном PDB, P2

Триангуляция LF_PROCEDURE дала 688 x86 и 170 x64 записей. Число печатных
параметров отличается от PDB у 45/60; primitive/void return observations
отличаются у 642/99. Это screen с явными ограничениями, не столько независимых
доказанных ABI bugs: часть позиций честно hypothesis, а virtual register width
и nominal C width — разные состояния.

Конкретно x86 wchar_lower имеет source/PDB один uint16_t аргумент, но advertised
fastcall ECX/EDX + stack аргумент; x64 wchar_lower/read16 получают дополнительные
hypothesis register inputs. x86 write32 source/PDB void, а signature отдаёт
confirmed int:8 и C uint32_t. Для корректного CPU comparison probe явно связывает
каждый C argument через signature ParamLoc; позиционное сравнение здесь неверно.

PDB procedure types доступны у vect-symbols, однако восстановленная nominal ABI
не гарантирует их согласование. **Владелец:** signature/dead-input inference,
PDB function-type consumers, call facts / DB. **Код:**
[signature.rs](../../crates/vect-decomp/src/signature.rs),
[dead_inputs.rs](../../crates/vect-decomp/src/signature/dead_inputs.rs),
[signature_query.rs](../../crates/vect-db/src/decomp_query/signature_query.rs),
[symbols](../../crates/vect-symbols/src/lib.rs).
**Квитанции:** abi-pdb-review.json, selected-witnesses.json.
**Закрытие:** nominal ABI, internal machine-input representation и uncertainty
разделены; void/narrow/float/method/variadic/stack/register tests с callee effects.

### TYPE-01 — field-shape подбор объявляет неподтверждённый named type, P2

x64 AppendStr char* объявлен `struct xhook_jmp32 *`; xhook_get_src объявляет
`XHOOK_CFG_CALL_TARGET_INFO *` по совпадению размера/offset поля. Это observed
type attribution, не новое доказанное различие памяти get_src. Field-compatible
aggregate не подтверждает nominal identity. Вместе с C-03 такая типизация может
подменить динамический адрес фиксированным полем исходного аргумента.

**Владелец:** bind_params/struct_candidates/pick_struct и type provenance.
**Закрытие:** PDB function parameter identity имеет приоритет над shape heuristic;
неподтверждённые имена помечены inferred/unknown и не разрешают unsafe rewrite.

### MCP-01 — актуальная схема backend и каталог текущего клиента расходятся, P2

Direct GUI tools/list: 46 tools, search fields
addr/case_sensitive/cursor/image/limit/mode/query/scope/whole. Текущий клиент
объявляет старый search с четырьмя полями. Direct HTTP прогнал новые options,
pagination и cursor refusal успешно. Это подтверждённый catalog discrepancy,
но cache/connector/aggregation ownership пока не локализован. Не переписывать
backend search из-за устаревшей клиентской декларации.

**Квитанции:** tools-list.json и предыдущий gui-open-20261008 client declaration.
**Закрытие:** controlled reconnect/refresh возвращает ту же актуальную схему,
новые поля и continuation доступны через обычный клиент; проверить list_changed.

### MCP-02 — confirmed field описан как число, но реализует prefix bound, P2

MCP ParamOut описывает confirmed как число подтверждённых позиций; реально
Signature::confirmed_count возвращает max confirmed index + 1, включая holes.
На 37 x86 / 14 x64 scope это отличается от количества params с confidence=confirmed.
Пример AppendStr x86: reported=6, одна промежуточная позиция hypothesis.
Алгоритм prefix bound намеренный и описан в signature.rs; дефект — неоднозначный
внешний contract/schema description, не доказанная ошибка его вычисления.

**Владелец:** [MCP schema](../../crates/vect-mcp/src/tools/args/decomp.rs),
vect-print/documentation. **Закрытие:** клиент отличает confirmed prefix/minimum
arity от количества подтверждённых аргументов; пример с hypothesis hole.

### QUALITY-01 — псевдокод больших функций остаётся трудным для чтения, P2

Самые большие anonymous C: x86 `0x10001965` 99 472 bytes / 1 948 lines /
363 locals / 12 goto; x64 `0x1800018A2` 83 053 bytes / 1 605 lines /
365 locals / 13 goto. Это объём **C без wrapper**, не всего MCP text.
Across scopes x64 содержит 1 108 self-assignments, x86 17; часто остаются
мёртвые SP calculations и повторные casts/loads. Эти метрики не доказывают
ошибочность каждого goto или выигрыш любой оптимизации.

**Владелец:** High simplify, liveness/DCE, safe expression folding, structuring
и C printer. **Закрытие:** уменьшение ненужных statements/locals проверяется
одновременно с effect/alias/call semantics и compiler/original-C controls.

## Что осталось неопределённым или ограниченным

| ID / направление | Наблюдение и следующий контроль |
|---|---|
| GAP-01 indirect/tail/EH/data graphs | Direct contract проходит; 28 x86 / 548 x64 scoped indirect jump occurrences не дают полноты indirect targets. Legacy xrefs явно только direct call между indexed functions. Нужны typed edges/sites и independent target/exception/data evidence |
| GAP-02 x64 dispatch ABI | 544 frame/signature partial и 544 IndirectUnresolved C diagnostics в основном относятся к общему call + jmp r11 pattern; это не 544 независимых bugs. Нужна bounded interprocedural target/argument/effect recovery |
| GAP-03 renderer quality | Native GUI node positions/router/LOD/camera/click-selection/cache/GPU/frame time не измерялись этой MCP-проверкой. Данные графа не являются доказательством качества отрисовки |
| GAP-04 search project/Unicode/epochs | Positive comment/overlay mutation, stale cursor после close/reopen/restart, full Unicode completeness и unusual export aliases/forwarders не проверены свежими независимыми fixtures. Comment здесь documented overlay-name mode, не поиск тела комментария |
| GAP-05 instruction/environment families | Census scopes lift, но не доказывает все flags, x87/SIMD/FPU, CPU feature-disabled paths, real OS calls, exception semantics, всех входов больших функций |
| GAP-06 WOW64/native build | x86 PE анализировался x64-host VectRE и Unicorn32. Это не запуск WOW64-сценария и не проверка native i686 analyser. Старые real-WOW64 receipts отдельные |
| GAP-07 hostile reader coverage | 26 CLI header/truncation cases: 0 panics/timeouts при harness bound 15 s, 25 rejects. x86 ImageBase=0xFFFFFFFF принят: требуется отдельный architecture/address-range policy control; не объявлено bug для допустимой DLL. Malformed PDB allocation/streams, full fuzz/cancel/restart не исчерпаны |
| GAP-08 lifetime/load/performance | Warm repeats и две reader sessions не заменяют saturation/abrupt-client/restart/long-idle tests. Старые active-lease controls не пересчитаны как новый прогон |

Не обнаружен новый подтверждённый defect engine/loader remu64: raw decode,
source↔original CPU и Low↔SSA дали указанные результаты; найденные semantic
counterexamples локализуются после lift. Union loss находится в собственном
vect-symbols TpiRec, а не в rdex. Upstream feedback подавать после отдельного
воспроизведения его контракта, без редактирования sibling из VectRE.

## Стабильность и производительность: только наблюдения

1 353 повторных stage reads: 41 выбранный scope × 11 стадий × 3, 0 differences.
Кроме них повторены каталоги и byte search; find_bytes limit=1 continuation и
foreign-pattern cursor проверены отдельно. GUI view_version 23/current selection
не изменились в ограниченном read-only stability window. Изменение курсора
между другими фазами при возможной навигации пользователя не записано как bug.
UTF-8 raw schema содержит Cyrillic, без replacement characters; mojibake консоли
не приписывается wire protocol.

All-stage collection: 24.3 s с двумя readers по уже прогретым образам. SSA32:
33.5 s x86, 23.5 s x64, включая HTTP. Single observed GUI private memory около
0.63 GiB, pressure normal. После удаления owned sessions: один клиент,
0 refused sessions, last_crash пуст. Это не cold benchmark, p99 SLA, leak proof
или гарантия работы с другими сборками/образами.

## Контроли, ошибки harness и переоценка старых выводов

Graph byte/pred/xref falsifiers обнаружены; удаление PDB start обнаруживается;
changed semantic reference для wchar_lower(65) обнаруживается (97 против 65).
Original↔source helper checks используют все 65 536 значений wchar_lower и
read16 на обеих архитектурах, плюс defined boundary/random/memory cases.
266 572 original-source inputs и O0/O2 для каждого не являются общей оценкой
надёжности программы. Нет проверки flags/callee-saved/stack-effects всех функций.

Current x86 ends_with_bin_wide caller/callee closure (три функции): 11 строк,
22 O0/O2 comparisons, AL+memory, 0 differences. Старый VP-020 относится к другому
emission/input scope; его нельзя переносить на текущий C. Это ограниченный
новый PASS, не закрытие general call ABI. При сравнении учитывались ECX/EDX и
stack ParamLoc, а не совпадение позиционных аргументов разных сигнатур.

Проверочные ошибки сохранены и отделены от дефектов продукта:

- Initial harness вычислял корень repo на один parent выше; исправлен до capture.
- LLVM multi-line procedure type / public flags сначала читались неверно;
  после исправления итоговая membership/name/source truth перепроверена.
- Raw-file byte oracle сначала пропускал mapped aligned zero tails;
  search-raw-file-oracle-red.json сохранён, итоговый oracle совпал.
- Общий pager ожидал items у find_bytes, хотя API возвращает hits. Исправлено.
  Дополнительно first oracle ошибочно считал data sections для code-only
  find_bytes; stability-code-scope-oracle-red.json сохранён, итоговый PASS.
- Adapter review сначала ожидал callers/callees keys у xrefs вместо from/to;
  итог сравнивает реальные address arrays и даёт 0 differences.
- Внешний начальный addr у bytes отвергается: его нельзя проверять как internal
  hole. Boundary receipts сохраняют реальный отказ; это не wrapped-span bug.

## Исторический порядок исправлений до VP-065

Пункты C-02/C-03/C-04/C-05 ниже уже получили реализацию и regression evidence.
Для продолжения использовать актуальный feedback и c-quality-closure выше,
а этот порядок — для воспроизведения исходного аудита.

1. Сначала RED для C-03 и C-02: source→original→raw/typed emitted C, O0/O2,
   точный ParamLoc, память/результат; отдельные loop/branch/mutation controls.
2. C-01: defined-use проверка именно напечатанного C, machine/environment
   inputs и dead expressions. Unknown обозначать явно; не скрывать нулём.
3. C-04/C-05: TypeId names, union/overlap/packing/layout, затем layout + memory
   regressions; field-shape hypothesis не должен подтверждать nominal identity.
4. C-06 и ABI-01: frame declarations, void/narrow returns, dead register inputs,
   PDB function parameters и call effects. Соблюдать L1-no-L2 и budgets.
5. MCP contracts/schema refresh отдельно от backend semantics. Затем indirect
   graphs и native renderer fixtures, mixed-mode/hostile/PDB/CPU families.

Перед product patch читать [AGENTS](../../AGENTS.md), current diff и
[NxT handoff](2026-10-08-nxt-quality.md). По одному агенту и heavy gate; budgets
и exception ceilings не расширять ради green. После изменения прогнать
профильные semantic/structure/frame/high/oracle/mirror gates, нужные x86/x64
fixtures, fmt/clippy/docs/size/hash и свежую release MCP проверку. Этот audit
не отменяет прежние PASS в их области и не объявляет их достаточными для C-01–05.

## Где воспроизвести

Git-visible [probe harness и команды](../../tools/probes/gui-pipeline-20261008/README.md)
позволяют повторить проверку. Требуются локальные sample/source/PDB и LLVM;
не переиспользовать старые адреса на других бинарниках. Отдельный output root;
identity guard не допускает смешивания resumed capture.

Локальные большие квитанции (игнорируются Git):
`openspec/changes/nxt-quality-20261008/artifacts/pipeline-gui-20261008/`.
Ключевые: baseline.json, capture-summary.json, {x86,x64}/graph-review.json,
pdb-truth.json, surface-review.json, search-review.json, census.json,
ssa_census.json, semantic-review.json, compiler-review.json, layout-review.json,
interproc-review.json, cli-mirror-review.json, malformed-pe-review.json,
stability-review.json, xref-adapter-review.json, boundary-review.json,
additional-review.json и final-verification.json. Большие raw receipts могут
отсутствовать в другом checkout: тогда rerun, а не повторение исторического PASS.

Фактическая current client declaration сохранена заново в
client-search-declaration-current.txt; schema-review.json фиксирует 22 792
валидированных объектов. Repo содержит 21 Python reader/control script.
Final review: 35/35 проверок целостности, ссылок, identities и воспроизводимости
аудита прошли. Они включают сохранение известных RED counterexamples и не
обозначают «35/35 исправлений продукта». Большие квитанции имеют отдельный
SHA-256 manifest; новый код VectRE в рамках этого аудита не вносился.

Also: PE/PDB/source/CPU→DB/GUI/MCP/CLI: проверены в названных областях; unknown/partial/SameError/render/WOW64: разделены | Frame change: полный сбор плюс независимое сопоставление: сохранён.
