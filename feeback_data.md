# Актуальный feedback VectRE — 2026-10-08

> **VERIFY-1 (2026-10-09):** четыре пункта «требующих свежего воспроизведения» перепроверены на master `f2f771db` + F20 — вердикты, точные воспроизведения и SHA-256 в [отчёте](docs/superpowers/plans/2026-10-09-verify-1.md); C-06 и VECT-F06 подтверждены (ниже, в активных), VECT-F02/04 — частично, CRT/guard-имена — не дефект продукта (дефект ворот `ida_names_gate`); опорные числа C-01 для CS-0 — в C-01.
>
> **Где теперь пункты (INT-1, 2026-10-08):** очередь — [последовательность работ](docs/superpowers/plans/2026-09-27-sequence.md), раздел «INT-1 — находки аудита в очереди». C-01, C-08, ABI-01 (C-07, VECT-F02/04), TYPE-01, QUALITY-01, C-06 — **CS** (предварительный список); MCP-02 (`confirmed`) и MCP-01 (каталог клиента, `tools/list_changed`) — **MCP-2**; VECT-F06 PACKUSWB — **лифтер** ([бэклог](docs/superpowers/plans/2026-09-27-backlog.md), «LIFT»); CRT/имена — **DISC** (бэклог). **MCP-2 (2026-10-09): MCP-02 и MCP-01 закрыты, отпечаток сборки в `server_info` — тоже** (строки в таблице проверенного ниже). Файл сохранён по просьбе владельца; ссылки на `openspec/` и `../../Revr/` — локальные квитанции автора, для ворот не нужны.

## Статус и порядок чтения

Это текущий список замечаний для возвращающегося агента. Имя `feeback_data.md`
сохранено по запросу владельца. Исправленные проявления удалены из активной
очереди; их постоянные ID и исходные контрпримеры сохранены в
[журнале VP-001–066](../../Revr/vectre-probe.md) и исторических отчётах.
Здесь различаются подтверждённые остатки, необходимая повторная проверка и
непокрытые возможности. Непроверенное не считается ни исправленным, ни новым багом.

Сначала читать [AGENTS.md](AGENTS.md), этот файл и
[последнюю передачу AppendStr/X_GetPeb/hde64s](docs/handoff/2026-10-08-c-quality-closure.md).
[Live GUI pipeline VP-064](docs/handoff/2026-10-08-reborn-lu4-pipeline.md) и
[NxT implementation](docs/handoff/2026-10-08-nxt-quality.md) — предыдущие стадии,
а не очередь повторного исправления уже закрытых проявлений.

Изменения продукта находятся в незакоммиченном рабочем дереве VectRE;
HEAD `89c313c09b83cf04d10d967dc6fe507cf2cb4c13` не определяет dirty-tree build.
При этой актуализации повторно сверены **784 файла исходников/конфигурации и
6 проверенных бинарников: дрейфа нет**. Rust-код, тесты и входные DLL/PDB не
менялись; это обновление документов, без нового семантического прогона.

## Проверенная сборка и область результатов

Последний снимок: `2026-10-08T20:06:38Z`, локальные квитанции
`openspec/changes/nxt-quality-20261008/artifacts/c-quality-closure-20261008/`.
`final-state.json`, `frozen-source.json`, `input-source-identities.json` и
`artifact-manifest.json` фиксируют конкретные источники/входы/результаты.
`openspec/` игнорируется Git; команды воспроизведения находятся в
[Git-visible runner](tools/probes/c-quality-20261008/README.md).
При отсутствии квитанций или дрейфе относящегося к изменению кода нужен rerun.

| Файл `target/release/` | SHA-256 последней проверенной сборки |
|---|---|
| `vectre.exe` | `8f8623cc78efffa214a879110c4dc34a1fb36053e1277d4eb740c21f6430ac15` |
| `vectre-mcp.exe` | `0eb099ed44b5d719c49558862db4d4f7021cae6c7309842b05d6c7da36cc6214` |
| `vect-ui.exe` | `45e031be0cdea5a57b9c49e894b62447705a734febe7b23145cb8d703edbf81a` |

Основные входы: reborn_base.dll PE32/x86 SHA-256
`732cd16d9197746dc0a7f37e4bb79bbd33a60a522d675be8898e260893590fbe`
и lu4.dll PE32+/x64
`cd64bac4949303f4289bc58086ef9bb2588156e0e0bac5dca0b65b507efdd0d8`.
Их пути, PDB и исходники указаны в handoff/runner. Более ранний reborn с SHA
`573D…`/PDB age144 — другой снимок, не текущий age145.
Пользовательский GUI во время реализации не перезапускался. Последние CLI/MCP
и headless GUI-host результаты нельзя приписывать старому запущенному процессу.

## Активные подтверждённые замечания

### C-01 / VECT-F04 / N02 — не все напечатанные C-чтения определены, P1

**Остаток:** zero idiom больше не читает неопределённый вход, известные
caller-clobber/return/native-transfer границы диагностируются, но dead SP,
копии и некоторые входящие phi ещё могут читать неинициализированные locals.
Свежий x64 AppendStr содержит `v11 + 24` без определения v11; полезный результат
совпадает в выбранных случаях, однако вычисление такого C не становится
универсально определённым. В семантической матрице сохранены **32 compiler
invocations с предупреждениями**; это не число независимых дефектов.

**Владелец:** vect-decomp High/liveness/out_of_ssa/c_print и completion boundary.
Сопоставлять [out_of_ssa.rs](crates/vect-decomp/src/out_of_ssa.rs),
[liveness.rs](crates/vect-decomp/src/c_print/liveness.rs),
[c_print.rs](crates/vect-decomp/src/c_print.rs) с actual emitted reads.

**Закрытие:** defined-use проверка напечатанного C на всех путях;
мёртвые выражения удаляются только с доказательством отсутствия effects,
живые неизвестные входы получают явную boundary/partial. Нужны branch/loop/phi,
call-clobber, alias и O0/O2 original↔C controls с памятью. Инициализация всего
нулём и подавление compiler warnings не являются исправлением.
**Квитанции:** `witness-results.json`, `full-real-c-syntax.json`, `fresh-*/current.c`.

**VERIFY-1 (2026-10-09), опора CS-0** ([отчёт](docs/superpowers/plans/2026-10-09-verify-1.md), §5): матрица на FACTS 20 — те же 16 646 сравнений без расхождений, 320 команд, **32 с предупреждениями, 28 с чтением неопределённого (11 пар исходник/переменная)**; копии входа x86 и мёртвый SP x64. Популяции (Clang C11, профиль потока): done-функций с неопределённым чтением **reborn 115** (аудит 134), **lu4 72** (85), **корпус MSVC 984**; пар в done 282 / 111 / 1 899 — **ни одна не названа диагностикой**. Классы done (корпус): копии 1 538 (callee-saved входа 827), call-clobber 171, `Scratch`+константа x64 94, мёртвый SP 49, входящая phi 8, прочее 39. Минимальные RED — `0x10001A32`, `0x18001CEF0`, `0x18000174E`, `0x100019A1`.

**CS-0 (2026-10-09) — вердикт: исправлено как класс; остаток — честные границы.** Печать C
проверяет свой текст (`vect_decomp::undefined_reads`) и не отдаёт `done=true` с чтением без
определения: каждое такое чтение — `UndefinedRead` (имя, строка, причина), ворота `c_honesty_gate`
держат это на корпусе и образах владельца. Корни исправлены, не спрятаны: мёртвые копии — по
напечатанному C; копии входа callee-saved — пары сохранения не печатаются, вход без доказанного
сохранения — `__vect_entry_<reg>()`; мёртвый SP x64 и `v3 + 24` — адрес стека печатается
`&слот`; входной регистр, который ABI не определяет, — тот же явный вход; `DF` на входе — 0 по
ABI; ветка в тело чужой руки `switch` — `goto` (раньше путь молча терял код). Матрица: 320 команд,
**0 с чтением неопределённого** (было 28 / 11 пар), 16 646 сравнений без расхождений; 18 команд с
предупреждениями — `-Wunused-but-set-variable` / `-Wself-assign` (мёртвые копии и `s8 = s8`,
QUALITY-01), не чтения. Популяции (`classify.py`, те же SHA-256): done с неопределённым чтением reborn 115 → **0**, lu4 72 → **0**, корпус 984 → **0** (done reborn 231 → 215, lu4 151 → 139 — функции, честно ставшие partial с диагностикой; корпус — 4 114 из 10 226 функций всей `corpus/build`, 84 бинаря); пары в partial, названные диагностикой, — **все** (3 187, 1 471, 13 633; было 55 %, 59 %, 42 %). Остаток — partial с
причиной: адрес локала ушёл в вызов (запись вызываемым не доказана — сводки CS), слот читается до
записи, адрес стека с потерянным смещением (очистка вызова — CS), значение блока таблицы `switch`
в руке; прочие чтения — в функциях, уже partial по `OutOfSsa` (сигнатуры, call-clobber — CS).

### C-08 — nonleaf C не имеет полного контекста объявлений вызовов, P2

**Новое подтверждённое проявление:** полный hde64_disasm
`0x180022BF0` вызывает необъявленные `sub_180001636` и `sub_180023D00`.
Отдельный C11 syntax control: **8/9 raw snippets PASS, hde raw RED с двумя
ошибками**. Это следующий барьер после исправления C-04/05, а не возврат
старой ошибки anonymous tags/union layout.

**Владелец:** vect-decomp C printer/API composition, DB function-type/call
context consumers. Отдельные declaration-only unknown-prototype зависимости
позволяют разобрать тело, но не доказывают ABI и не дают реализации callees.
Исходный raw файл и неуспешная квитанция сохранены.

**Закрытие:** воспроизводимая translation-unit closure с проверенными
типами функций и provenance; direct/indirect/import/recursive/void/narrow/wide
call controls. Неразрешённая зависимость явно ограничивает результат.
Не придумывать прототип ради зелёного compiler result.
**Квитанции:** `full-real-c-syntax.json`, `full-hde-declaration-context.json`;
[syntax_probe.py](tools/probes/c-quality-20261008/syntax_probe.py) сейчас
намеренно завершает raw проверку с exit1.

### ABI-01 / VECT-F02 / C-07 — номинальный и многорегистровый ABI неполон, P2

Физический ParamLoc adapter проверяет конкретное исполнение, но не подтверждает
номинальный прототип. Extra hypothesis inputs, signed/narrow/void параметры,
x87/SIMD returns, method/variadic conventions и callee effects остаются открытыми.
Старые PDB count/width screens — кандидаты, не столько независимых ABI bugs.

**C-07 ограничен честным fallback:** caller kind не доказывает EDX:EAX width,
поэтому wide candidate остаётся Hypothesis. Confirmed wide x86 integer return
и explicit wide stack integer argument дают Refusal/partial. Inferred eight-byte
physical register slot не считается доказанным wide formal argument.
Полная поддержка ABI этим отказом не реализована; прежние 30 counterexamples
сохранены, а не переведены в семантический PASS.

**Владелец:** vect-decomp signature/ABI/High/calls, vect-symbols/DB function types.
**Закрытие:** source/PDB→physical locations→Low/SSA/High→compiled C, O0/O2;
void/narrow/signed/float/stack/register/multi-register inputs/returns и память.
Гипотеза и доказанный nominal type должны оставаться различимыми.
Регрессии: [signature_width_test.rs](crates/vect-decomp/tests/signature_width_test.rs),
[c_layout_test.rs](crates/vect-decomp/tests/c_layout_test.rs), frame/signature/oracle gates.

### TYPE-01 — field-shape не подтверждает имя типа параметра, P2

AppendStr char* ещё может получить имя `xhook_jmp32*` по совпадению формы полей.
C-03 address corruption устранён: слабая подсказка теперь использует **текущий**
указатель или raw access и не разрешает подменить адрес начальным параметром.
Номинальная атрибуция типа всё ещё эвристическая.

**Владелец:** vect-decomp bind_params/infer и PDB function-parameter consumers.
**Закрытие:** nominal PDB identity имеет явную provenance и приоритет;
shape-only тип отражён как inferred, не как подтверждённый. Сохранить immutable
home и moving-pointer typed views, width-aware fields и semantic alias controls.

### MCP-02 — confirmed описан неоднозначно, P2 — закрыто MCP-2 (`c9a606eb`)

**Закрыто:** текст `signature` — `params: N (min arity A, confirmed C)`; в
JSON рядом с прежним `confirmed` (= минимальная арность, max подтверждённый
индекс + 1) — `min_arity` и `confirmed_params` (число подтверждённых
`ParamOut`); пример с дырой гипотезы — в описании `tools/list`, тексте и
JSON (`contract_test::signature_tells_min_arity_from_confirmed_params_in_tools_list`,
`mirror_test`). Алгоритм ABI не тронут. Ниже — исходная запись.

В актуальном [SignatureOut](crates/vect-mcp/src/tools/args/decomp.rs) описание
`confirmed` говорит о количестве подтверждённых позиций. Реализация
`Signature::confirmed_count()` — **max confirmed index + 1**, то есть prefix
bound с возможными hypothesis holes. Source discrepancy повторно проверен;
это внешний контракт, не доказанная ошибка вычисления prefix bound.

**Владелец:** vect-mcp schema/docs и vect-print. **Закрытие:** явно различить
prefix/minimum arity и количество confirmed ParamOut; проверить hole-пример
на JSON, text и tools/list. Не менять ABI алгоритм без отдельного основания.

### QUALITY-01 / N08 / A19–20 — масштаб и читаемость C остаются неполными, P2

Shared function-exiting tails ограничены, безопасный zero folding добавлен.
Последний Lua ratchet: **−100 963 C bytes**, те же 286 keys, zero goto/copied
statement growth относительно его baseline. Однако dead/self copies, casts,
materialization и большие dispatcher-функции ещё требуют effect-aware работы.
Полный алгоритм hde64_disasm не доказан набором проверок его типа hde64s.

**Владелец:** vect-decomp High/DCE/structure/C printer.
**Закрытие:** размер, statements и locals уменьшаются вместе с independent
return/data/call/effect controls; большие циклы/switch/shared tails обязательны.
Глобальный SSA zero-fold кандидат отклонён из-за роста копий на двух Lua-функциях;
не возвращать его только по локальному green. Copy/goto/output limits не подняты.

## Подтверждено VERIFY-1 (2026-10-09)

Прежние записи «требующих свежего воспроизведения» перепроверены на
текущей сборке; таблица заменена вердиктами. Подробности — [отчёт](docs/superpowers/plans/2026-10-09-verify-1.md).

### C-06 — `s0`: адрес от потерянного SP печатается слотом входа, P2 — подтверждено

Те же 14 x86 partial-функций reborn (`0x10002770`, `0x100070C0`, …), плюс
87 функций корпуса MSVC (CRT x86, два x64: `lua-x64-O2` `read_numeral`,
`traps-x64-Od` `trap_callpop`). Clang C11 и MSVC `/std:c11`: `s0` не
объявлен. Корень — `stack_offset` (`c_print.rs`) считает смещение от
**любой** версии SP/FP: после косвенного вызова с недоказанной очисткой
`push` в три разных слота печатаются одной `s0` (в `0x100070C0` — два
аргумента и адрес возврата `0x10007137`). Риск: ненулевое смещение молча
совпадёт с объявленными `s4`/`s8` (слоты параметров). **Владелец — CS-0**
(печать доказанного слота либо явная неизвестная база с partial), CS —
вернуть смещение по сводкам вызовов.

**CS-0 (2026-10-09) — вердикт: исправлено.** Имя слота печать даёт только адресу, смещение
которого от SP **входа** доказал кадр (`HighFunc::stack`; `stack_offset` в ширине указателя), иначе
— сырая память `*(T *)(…)`; запись после потери смещения больше не ложится ни в `s0`, ни в
объявленные `s4`/`s8`. Слот адреса возврата, когда его действительно читают, объявлен
`s0 = __vect_return_address()`. Адрес стека с потерянным смещением — граница: `UndefinedRead` с
причиной «смещение … кадр не доказал», `done=false`. Необъявленных `s<N>` в печатном C корпуса и
образов владельца нет (проверка грамматики `c_honesty_gate` — 0 строк вне её). Вернуть смещение
после косвенного вызова (очистка по сводке) — CS.

### VECT-F06 / VP-001 — `PACKUSWB` и место отказа, P2 — подтверждено

clmods `0x6D9E6530`: отказ подъёма, но диагностика указывает вход функции
и один отказ из восьми (`vectre ssa` видит все: `0x6D9E6589` …
`0x6D9E65F0`). Не поднимается ни одна форма PACKUSWB (SSE2, MMX,
VEX.128/256, EVEX), как и PACKSSWB/PACKSSDW/PACKUSDW/PMOVZX/PMOVSX/
PSHUFLW/PSHUFHW; PUNPCK* xmm — непрозрачный INTRINSIC, MMX/VEX — отказ; в
модели регистров нет MMX и ymm. **Владельцы:** семейство — LIFT; адрес и
число отказов в диагностике (`decomp_query.rs`, 6 мест) — CS-0.
**CS-0 (2026-10-09):** адрес и число отказов — исправлено: `decompile` и `signature` clmods
`0x6D9E6530` называют все восемь `Packuswb` по адресам (`…6589`, `…658D`, `…65AC`, `…65B0`,
`…65CC`, `…65D0`, `…65EC`, `…65F0`). Семейство pack/unpack — LIFT.

### VECT-F02/04 на clmods (VP-002…023) — частично

Держатся: VP-002 (PRGA `0x6D9E64C0` complete при неопределённых `v25`/
`v160`, 6 параметров), VP-003/004 (`0x6D995470`/`0x6D995340`: аргументы
косвенного вызова не по стеку, `lea`-адрес и результат вызова не
определены), VP-005 только на PRGA, VP-014 (лишние параметры в C), VP-015,
VP-017 (знаковое умножение — UB), VP-019 частично. Не воспроизводятся:
VP-018, 020, 021, 022, 023 — строки в таблице исправленных ниже.
**Владелец** — CS (ABI-01, сводки), CS-0 (complete при неопределённых
чтениях, определённость арифметики C).

### Ворота `ida_names_gate` не видят имён, P2 — новое

`ChunkProbe::chunk_shown` строит листинг с пустой картой имён
(`Arc::default()`), GUI — с `fold_names`. Все 45 «побед IDA» с PDB у
`traps-x64-Od` (включая четыре места CRT/guard) — имена, которые VectRE
знает; без PDB — 36 из 41. Ворота, не видящие имён, ничего не доказывают
об именах. **Владелец — CS-0**, обязательно. Настоящий пробел — 10
подсказок таблиц x64 (`jpt_` 6, `byte_` 4): DISC/LST.

**CS-0 (2026-10-09) — исправлено.** Ворота строят чанки с `fold_names` (PDB, экспорт, rdex), как
GUI. Храповик против PDB пересчитан: `traps-x64-Od` ida_right 51 → 15 (5 имён только FLIRT,
`jpt_` 6, `byte_` 4), с PDB 55 → 10 (только подсказки таблиц — DISC/LST); x86 с PDB 2 → 0;
ours_right 1 → 88 (x64 с PDB) и 1 → 133 (x86 с PDB).

### Первый `decompile` через MCP на большом образе ждёт граф вызовов образа, P3 — новое

clmods: 181–253 с против 0,3 с у CLI — `warm_closure` строит `call_graph`
всего образа (28 738 функций) до ответа, даже при отказе подъёма.
**Владелец** — CS (прогрев снизу вверх), бюджет первого вызова — ST.

## Исправленные проявления, исключённые из активной очереди

PASS относится к указанному контракту и сборке, а не к целой области реализации.

| Прежние ID | Что проверено и больше не является активным замечанием |
|---|---|
| VECT-F01 / VP-041 | Смежные guarded jump tables не смешиваются; unsigned guard/bypass regressions. Complex/RVA/byte-indexed range proofs остаются coverage gap |
| VECT-F03 / VP-038 | Ошибка переноса shared tail в switch исправлена; source/original/emitted decoder corpus согласован. Это не proof всех structuring paths |
| VP-018, VP-020–023 (VERIFY-1) | clmods: FS:0 — `__vect_fs_base()`; bare return — `__vect_unknown_return` + partial; ECX и стековый аргумент разделены (поле +4 верно); неиспользуемый `__vect_umulh` не печатается; zero idiom — `v5 = 0`. ABI-остаток — VP-014/019 |
| CRT/guard-имена, 4 места x64 (VERIFY-1) | У VectRE с PDB имена есть (`fold_names` = PDB S_PUB32/S_GPROC32); счёт «IDA права» — пустая карта имён в `ida_names_gate` (активная запись выше) |
| VECT-F02 / VP-039 | VEX helper argument/physical stack ParamLoc и private dead reservation manifestations исправлены; общий ABI остаётся ABI-01 |
| A18 / VP-049–050 | REP zero-count SSA early-exit regression исправлена и отдельно перепроверена; SameError/fuel не переименованы в успех |
| VECT-F05 / N01/N05/N06 | Wrong PDB trust, RSDS basename, executable procedure/public seeds и aliases исправлены. Старые «604 bodies без xrefs»/«OnCharPressed 0 hits» не актуальные totals |
| N03/N04 и часть N02/F04 | Void RET→PC, missing return/native transfer/caller-clobber boundaries исправлены или явно partial; остаток undefined reads — C-01 |
| N09 | Active request/idle/admission/cancel lifetime исправлен; controlled tests, real >300 s и full census receipts. Не proof любого proxy/restart/network failure |
| N10 search | Pagination, six modes/options, bound cursors и stale/foreign refusal реализованы и проверены. «Поиск обрезан 500 без продолжения» удалён |
| C-02 | FS/GS providers, оба X_GetPeb и четыре mode/segment combinations; controlled environment, не native Windows proof |
| C-03 | Mutation-aware alias identity/current-base typed views; branch/loop/home/overlap/truncation/8192-chain/cycle controls и independent C witnesses |
| C-04/05 | Anonymous type identity/C names/dependency order и union packed layout. hde64s size37, imm21/disp29/flags33; все 29 scalar leaves проверены. Полные alignment/by-value/bitfields не закрыты |
| Graph cache/layout/xrefs manifestations | Snapshot refresh, edge kind, node/VA dedup/self-recursion и iterative layout регрессии проверены. Данные графа не сертифицируют native renderer |
| GUI↔CLI mismatch при source/build skew | На синхронизированных frozen binaries 5 GUI-host mirrors PASS; прежний RED retained, отдельный current defect не воспроизведён |
| MCP-02 (MCP-2, `c9a606eb`) | `min_arity` и `confirmed_params` разведены в тексте, JSON и `tools/list`; пример с дырой гипотезы |
| MCP-01 (MCP-2, `112eea6d`) | Оба хоста объявляют `tools.listChanged`; мост `--stdio` при смене хоста (GUI ↔ отдельный сервер) пишет клиенту `notifications/tools/list_changed` и пересылает поток `GET` сессии GUI-хоста (`resources/updated`, задачи) — `bridge_notify_test`. Обновит ли конкретный клиент кэш по уведомлению — дело клиента; сервер его теперь шлёт |
| Build provenance (MCP-2, `46025e30`) | `server_info.build` = `<коммит>+dirty.<отпечаток исходников>`, `build_source` рядом |
| Build/test harness manifestations | Queued exe deletion в disk guard исправлена. Wrong GDT, overlapping witness runs и MSVC C11 mode — сохранённые ошибки стенда; они не активные product semantic bugs |

## Непокрытые возможности и отдельные контракты

| Область / владелец | Следующее основание для оценки |
|---|---|
| Indirect/tail/EH/data/IAT refs, DB/analysis | Typed edges/sites и independent targets/effects. XREFS сейчас direct-call/indexed contract; отсутствие data refs не означает отсутствие данных |
| Native renderer, vect-ui / renderer sibling | Router/LOD/camera/selection/cache, frame-time/GPU/memory на свежем GUI. Headless host mirrors и 20k-node layout stress не заменяют визуальную проверку |
| Search/project/Unicode/exports | Positive overlay/comment mutation, close/reopen/restart cursor epochs, Unicode и unusual forwarder/alias forms; comment mode не обещает поиск тела комментария |
| CPU/OS/x86/x64/WOW64 | Unsupported families, feature-disabled BSF/BSR paths, x87/SIMD, real OS calls и exceptions. PE32 на x64-host + Unicorn32 не равно native i686 analyser/WOW64 decompiler |
| Hostile PE/PDB resources | Truncation/counts/streams/allocation/cancel/time controls; x86 max ImageBase требует policy proof. GUID/age refusal и старый bounded PE smoke не исчерпывают PDB parser |
| C storage/layout/ABI | Overlapping stack storage, alignment, strict aliasing, bitfields и by-value ABI; packed byte-layout proof не заменяет их |
| Load/performance/restart | Controlled idle cold/warm and saturation/abrupt-client/restart, p50/p95/p99/alloc/private. Walltime contended runs и рост memory без lifetime oracle не доказывают SLA/leak |

## Последняя проверенная серия — результаты и ограничения

| Проверка | Результат | Чего не утверждает |
|---|---|---|
| Serial original/formula/source↔compiled C O0/O2 | 16 646 observable comparisons, 0 divergence; 320 compiler/linker commands | Warnings сохранены; не все paths/ABI и не весь HDE algorithm |
| Low/SSA/High/reference | 800 synthetic + 1 024 real-image states, successful agreement | Интерпретаторы имеют общую семантику; SameError не PASS |
| hde64s layout/member values | 1 708 checks, 29 leaves, size/offset assertions | Pointer-free x64 PDB type проверен двумя C ABI; не x86 HDE PDB/full decoder |
| Targeted Rust / DB / CLI+MCP | 40 PASS / 72 PASS+3 ignored / 183 PASS+4 ignored | Наборы именованные; ignores и старые long-wall controls отдельно |
| Structure / High / out-of-SSA / signature / MSVC C11 | 11 / 1 / 1 / 3 / 32 PASS; measurement ignores перечислены в handoff | Structure gate raw C path сам по себе не тестирует typed-base rewrite |
| Fresh own-host CLI/MCP parity | 50 exact texts, 20 schema-provided structured texts, 50 full repeats; host stopped | Не rerun пользовательского старого GUI/client schema refresh |
| Fresh synchronized GUI-host | 5 PASS / 0 ignored, включая corpus/project/system images | Headless backend/bridge, не native renderer |
| Full raw C11 syntax | 8/9 PASS; hde C-08 RED retained | Declaration-only context PASS не ABI/implementation proof |
| Static / guards | All-target + shipped clippy, public/private rustdoc, scoped fmt и xtask78 PASS; size allowances only shrink | Не rerun всего workspace при этой doc-only актуализации |

## Порядок продолжения и распределение по слоям

1. **C-01:** минимальный defined-use RED через актуальный emitted C, затем
   liveness/dominance и честные unknown boundaries; не маскировать warnings.
2. **C-08 + ABI-01/TYPE-01:** checked function/parameter provenance и callee
   context; сохранить FS/GS, current pointer bits и opaque/raw fallback.
3. **C-06** подтверждён VERIFY-1 — честная печать слота в CS-0, смещение — CS
   (MCP-02 и MCP-01 закрыты в MCP-2).
4. Большие C/graphs и coverage gaps расширять с независимым oracle и falsifier.
   Профильные gates обеих разрядностей; budgets/exceptions/ceilings не расширять.

Обладатель исправлений: VectRE image/symbols/analysis/lift/DB/decomp/MCP/UI.
Новый подтверждённый engine/rdex defect remu64 этой серией не обнаружен;
[remu64 feedback](../remu64/feeback_data.md) не переписывался. Sibling source
не менять из VectRE; запрос по его слою требует отдельного воспроизведения.
Число наблюдений, compiler warnings, совпавших correlated cases и `done=true`
не дают общего reliability score 99.99%.
