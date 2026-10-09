# NxT quality: изменения и передача следующему агенту

Актуальная очередь и статусы — в [feeback_data.md](../../feeback_data.md),
последняя реализация — [AppendStr/X_GetPeb/hde64s](2026-10-08-c-quality-closure.md).
Последующий [live GUI pipeline](2026-10-08-reborn-lu4-pipeline.md) сохраняет
исходные C counterexamples; C-02–05 уже исправлены в проверенных новых slices,
C-01 и новый C-08 остаются открыты. Результаты ниже относятся к более ранним
сборкам и не определяют текущую активную очередь или release fingerprint.

## Статус и порядок чтения

Передача от 2026-10-08 по поручению владельца. Ветка `stage-mcp-1`,
HEAD проверки `89c313c09b83cf04d10d967dc6fe507cf2cb4c13`; изменения находятся
в **незакоммиченном рабочем дереве**. Коммит, merge, push и архивирование
контракта не выполнялись. В предыдущей серии release GUI/CLI/MCP собраны,
GUI агентом не запускался. Последующий запуск пользователя и live MCP smoke
описаны ниже отдельно от предыдущих результатов.
Исходные EXE/PDB и ранее существовавшие правки сохранены. Производственные
исходники remu64/rdex, egui-custom-mods и useful-lib не изменялись.

Это запись предыдущей стадии, доступная для включения в Git. Сначала читать
[AGENTS.md](../../AGENTS.md), актуальный feedback/последнюю передачу, текущий
diff и профильные тесты; этот документ нужен для соответствующей истории кода.
Общая очередь остаётся в
[sequence](../superpowers/plans/2026-09-27-sequence.md), история — в
[checkpoint](../superpowers/plans/2026-09-26-checkpoint.md). Эти исправления
не закрывают автоматически MCP-2, SCR, CAS, SIG, STR, CS или CLS.

Локальный контракт: `openspec/changes/nxt-quality-20261008/`; первоначальные
9 задач этой стадии завершены, последующие реализации и актуализация feedback
учтены отдельно в его `tasks.md`. Контракт оставлен открытым для ревью.
**`/openspec/` исключён из Git**: его документы, логи и большие
артефакты доступны на этой машине, но могут отсутствовать в другом checkout.
Не объявлять повторную проверку пройденной только по приведённым ниже числам.
При отсутствии квитанций запустить относящиеся к изменению проверки заново.

## Что изменилось и где сопоставлять

| Область / владелец | Результирующее поведение | Код и регрессии |
|---|---|---|
| PDB / image, symbols, DB | RSDS GUID/age и безопасное локальное имя проверяются; names/types/discovery принимают одну и ту же подтверждённую идентичность. PDB Info age допускает последующий возраст, ненулевой DBI linker age должен совпадать; конфликтные/повреждённые записи отвергаются | [debug_dir.rs](../../crates/vect-image/src/debug_dir.rs) (до DBG-1 — `codeview.rs`), [identity.rs](../../crates/vect-symbols/src/identity.rs), [pdb_query.rs](../../crates/vect-db/src/pdb_query.rs); `debug_dir_test` (до DBG-1 — `codeview_test`), `pdb_attachment_test` |
| Имена и discovery / symbols, DB, CLI, MCP, UI | Procedures и function-public symbols, детерминированные aliases; matching PDB сеет исполняемые начала. `open_path_with_sidecar` разбирает образ один раз и используется consumers | [function_symbols.rs](../../crates/vect-symbols/src/function_symbols.rs), [pdb_query.rs](../../crates/vect-db/src/pdb_query.rs); `pdb_attachment_test` |
| Кэш discovery / DB | Штамп `discovery-facts/3` включает digest принятого PDB; старый индекс не выдаётся за результат с новым PDB | [facts_query.rs](../../crates/vect-db/src/facts_query.rs); UI project/cache controls |
| Сессии / MCP | Единственный владелец idle lifetime — VectRE. Одноразовые idle 30 s, остальные 300 s после окончания ответа; EOF/drop освобождает lease. Приём сериализован, reservation предшествует SDK await; shutdown блокирует admission | [sessions.rs](../../crates/vect-mcp/src/sessions.rs), [tests.rs](../../crates/vect-mcp/src/sessions/tests.rs), `sessions_test`; контракт в [mcp.md](../mcp.md#сессии-и-пределы) |
| Отмена cleanup / MCP | После удаления из book SDK cleanup продолжает owned task, удерживая admission до завершения. Отмена caller больше не оставляет detached SDK session без учёта | `sessions.rs`, `complete_closes`, отмена close/eviction/shutdown в library controls |
| Значения и управление C / decomp, DB | Void RET не возвращает машинный PC; отсутствующий ABI return становится typed unknown boundary, caller-clobbered read диагностируется. Native transfer — именованная nonreturning граница + IndirectUnresolved. `done` учитывает диагностики печати | [c_print.rs](../../crates/vect-decomp/src/c_print.rs), [c_preamble.rs](../../crates/vect-decomp/src/c_preamble.rs), [control.rs](../../crates/vect-decomp/src/c_print/control.rs), [decomp_query.rs](../../crates/vect-db/src/decomp_query.rs); [c_quality_test.rs](../../crates/vect-decomp/tests/c_quality_test.rs) |
| Shared switch tails / decomp | Copy budget применяется к доказанным function-exiting tails; превышение приводит к детерминированной label/goto. Вложенный loop связывает break+continue, switch только break; ambient/opaque escape запрещает независимую компактизацию | [switch_emit.rs](../../crates/vect-decomp/src/structure_build/switch_emit.rs), [tests.rs](../../crates/vect-decomp/src/structure_build/switch_emit/tests.rs); `switch_dup_test`, `switch_reentry_test`, `structure_gate`, `oracle3_gate` |
| Switch label / decomp | Метка сохраняется перед удаляемым fallthrough-prefix, если на неё ссылается goto | [switch.rs](../../crates/vect-decomp/src/c_print/switch.rs); isolated label RED/green и structure/gold controls |
| Поиск / DB, MCP | Страницы `1..=10000`, default 500; options/scope и курсор. Курсор связан с образом, запросом, options, overlay и версией; чужой/устаревший отвергается. Byte scan получает настоящий начальный адрес | [MCP search.rs](../../crates/vect-mcp/src/tools/search.rs), [DB search.rs](../../crates/vect-db/src/search.rs); `search_logic_test`, `search_pages_test`; контракт в [mcp.md](../mcp.md) |
| TZCNT/LZCNT / lift | Feature-enabled 16/32/64-bit register/memory semantics, CF/ZF и lane rules. Источник читается до записи, учитывается EA alias, LOCK отвергается | [zero_count.rs](../../crates/vect-lift/src/x86/zero_count.rs), [zero_count_test.rs](../../crates/vect-lift/tests/zero_count_test.rs), coverage; отсутствие CPU feature не выведено из opcode |
| Уборка build artifacts / xtask | Build lock не защищает ещё не запущенный exe из очереди Cargo. Страж сохраняет executable units и companions, включая mixed rlib/exe и extensionless output; stale libraries по-прежнему убираются | [disk.rs](../../xtask/src/disk.rs), 7 disk controls; [checks.rs](../../xtask/src/checks.rs) также регистрирует ранее пропущенный `calls_shared_test` |
| UI/IDA test controls / UI, xtask | Cache/reopen control принимает sidecar так же, как worker. IDA names сравниваются отдельно без PDB и с PDB, старый EA/length population сохраняется | [project.rs](../../crates/vect-ui/src/worker/tests/project.rs), [lifecycle.rs](../../crates/vect-ui/src/worker/tests/lifecycle.rs), [ida_listing.rs](../../crates/vect-ui/src/worker/ida_listing.rs), [recorded-names.txt](../../xtask/tests/fixtures/ida/recorded-names.txt); [ida.md](../ida.md) |

Unknown helpers в C — декларации границ, **не восстановленные реализации**.
Для unsupported x86 x87 return сохраняется заявленный float/double тип и
partial; x87 recovery этим исправлением не реализован. Ни unknown→0, ни
ослабление completion, ни увеличение output/semantic budgets не применялись.

## Результаты проверки текущей реализации

| Проверенная область | Фактический результат | Граница вывода |
|---|---|---|
| NxT PDB membership | 56 121 функций против 55 499: +622, старые адреса не удалены. Все 17 805 distinct executable procedure starts и 4 209 function-public starts представлены против независимых LLVM records/PE geometry | Полнота указанной PDB-популяции, не всех возможных функций |
| Большая функция `0x1400F2450` | Старые 376 563 printed / 995 distinct и capped ~4 MiB C; теперь 1 176/995 до lowering и 710/574 после, 20 gotos. Anonymous C 56 656 B, release CLI с PDB names 57 958 B; unplaced 0 | C остаётся partial. Уменьшение объёма не доказывает универсальную читаемость или speedup |
| Structure и compiled C | `structure_gate`: 11 pass / 2 timing ignored. `oracle3_gate`: 31 pass / 1 timing ignored. Size record: те же 286 rows, 16 изменённых; суммарно +10 gotos, −798 copied stmts, −8 924 C bytes | Gate source hash прежний, exceptions/budgets не расширены; увеличение goto отражено явно |
| C boundary controls | 5 quality tests и 8 generated Clang C11 syntax cases проходят | Syntax не заменяет полную ABI/CPU equivalence |
| Fresh direct CFG/XREFS | 623 scopes: все 622 новых + большая функция; 1 277 blocks, 12 377 insns, 1 024 edges, 0 direct/reverse issues. Все 3 corrupt byte/pred/xref controls обнаружены | 559 indirect jumps не решены; не свежая full-image/visual проверка |
| Full SSA8 NxT | 56 121 visited; 50 030 Same, 3 502 SameError, 2 589 not compared; divergence/liveness 0. SameError: fuel 3 468, intrinsic 30, division 2, read-only 2 | SameError и not compared не входят в semantic successes. Low/SSA agreement не независимый CPU proof |
| Long HTTP / MCP | Full SSA8 4 152,38 s без ping на tested SID: полный result и успешный same-SID follow-up. Отдельный legacy HTTP census 310,09 s без ping тоже прошёл. 11 controlled session tests | Debug/parallel compilation; не paired performance proof. Один auxiliary initialize timeout 15 s сохранён без установленной причины |
| Count instructions | 531 944 count/width/alias/defined-flags controls, remu64 witness обеих разрядностей и corrupted-result falsifier. Свежие 2 719 TZCNT: intrinsic/refused 0 | Коррелированные случаи не IID reliability sample; feature-disabled BSF/BSR fallback не покрыт |
| x86/x64/WOW64 | Real strict rdex OS oracle 25 pass / 0 ignored; VectRE boundary 2 и HTTP 1 pass. Hostile h1–h4 обеих разрядностей, h5 обеих, 449 s при прежних limits | Native i686 analyser build и mixed-mode/native-WOW64 decompiler не проверены/не реализованы |
| Общая проверка | Strict fast workspace passed, GUI lib 680 pass / 0 fail / 24 explicit ignores; relevant DB/lift/MCP/CLI checks запускались отдельно. `calls_shared` 1 pass / 0 ignored; GUI-backend 13, headless mirrors 10 pass / 1 existing trap ignored | Это именованные наборы, не утверждение о запуске каждого heavy/ignored test |
| Static/build | Workspace fmt, all-target и shipped clippy `-D warnings`, public/private rustdoc `-D warnings` pass. Release GUI/CLI/MCP built; latest MCP `--check`: CHECK OK, 43 tools | Новый GUI не запускался; fresh renderer/manual UI остаются открытыми |

## Где лежат квитанции и как отделить наши правки

Каталог артефактов: `openspec/changes/nxt-quality-20261008/artifacts/`.
Ключевые файлы: `source-baseline.json` и сохранённые исходные patch/archive;
`final-fingerprint.json`, `final-evidence-validation.json` (24 consistency
checks, не новая семантическая выборка), `structure-size-review.json`,
`ida-scope-review.json`, `fresh-http/*`, `large-final/*`,
`final-bound-context-gates-reviewed.log`, `mcp-final.log`,
`mcp-real-wall-no-heartbeat.log`, `wow64-real-host.log`,
`hostile-both-modes.log`, `final-workspace-strict.log`,
`last-source-static.log`, `calls-shared-final.log`,
`release-unchanged-source-confirmation.log`, `release-mcp-latest-check.log`.

Fingerprint проверки от 14:22 UTC: dirty-source identity
`291447f535c345b19d89d9019280599d5c0017dde7682a27f734e449aaa14cc3`.
Он включает `docs/mcp.md`; последующее исправление справки в этом handoff
меняет документ, а не runtime/test sources. Не перезаписывать старую квитанцию
для сокрытия изменения. Сверять timestamp, diff и отдельную doc-only запись.

| Release file в `target/release/` | SHA-256 предыдущей проверенной сборки (14:22 UTC) |
|---|---|
| `vect-ui.exe` | `e13b4e0c5656af797c3036f68f62731be618493cdd7b9f43f229705cb54e899c` |
| `vectre.exe` | `6861404623745a714cdc10bf9f881773af8aca222cd7c3e57b923a3471fba6c4` |
| `vectre-mcp.exe` | `d667ae23b92a9a76d1c5261b46fa80e19f6010c096853cadcde484dcc5845f57` |

При doc-only проверке обнаружено, что **все три release-файла заменены**
(mtime 14:43–14:44 UTC). Проверка сначала остановилась на binary-drift
assertion; старые hash receipts сохранены. Runtime/test sources в прежнем
manifest неизменны, изменился только `docs/mcp.md`; причина отличия бинарных
байтов не установлена. Совпадение HEAD/размера не делает сборки тождественными.
Файлы на этапе GUI smoke (исторический снимок, не последний release):

| Release file | SHA-256 наблюдаемого файла при новом GUI smoke |
|---|---|
| `vect-ui.exe` | `9e233d8780aee05253e978c2c15b59e5c078a2f9a6994f9bcce8e5ea170693ba` |
| `vectre.exe` | `b66bc902a0dcffe12945293ae3a2365401f3ac1598ea8a90c5355ba9300de17e` |
| `vectre-mcp.exe` | `94b8b7da549f8ef8bab67d89f4a7d892e8a65ab3b681054c9b2ecd612f28d8a7` |

## Последующая проверка opening через поднятый пользователем GUI MCP

По отдельному поручению владельца проверен его `vectre-gui`, release
`89c313c`, PID 35028, HTTP `127.0.0.1:7392`. До проверки вкладок не было.
Указанные ниже файлы **открывались статически**, их код не исполнялся.

- x86: `D:\GitHub\VsProjects\NxT-Bundle\x32\bootstrap\build_reborn\Debug\reborn_base.dll`,
  base `0x10000000`, entry `0x10001140`, 6 sections, 828 indexed functions.
  Первый MCP open 325 ms, повтор 17 ms; идентификатор тот же, дубликата нет.
- x64: `D:\GitHub\VsProjects\NxT-Bundle\x64\bootstrap\build\Debug\lu4.dll`,
  base `0x180000000`, entry `0x1800014B0`, 7 sections, 800 indexed functions.
  MCP open 319 ms. `gui_context` показывает обе вкладки `ready`, текущая x64.
- `images`, `entry`, `functions`, `diagnostics`, CFG/disasm/decompile точки
  входа отвечают. Loading diagnostics обоих образов пусты. Обе декомпиляции
  возвращают текст, `done=false` и OutOfSsa для неизвестных/call-arg значений;
  это частичный анализ, не ошибка opening и не полная ABI реконструкция.
- Несуществующий `.dll` возвращает `-32602` / os error 2. После него остаются
  ровно две исходные вкладки, фантомного образа нет. Patches у обоих 0.

Wall times выше включают bridge/GUI/очереди и являются одиночными наблюдениями,
не performance SLA. Вкладки оставлены пользователю; rename/comment/patch не
выполнялись. Квитанции `artifacts/gui-open-20261008/receipt.json` и
`verification.json` фиксируют raw results, sample hashes и PE/byte controls.
Другие числа старых reborn/lu4 отчётов нельзя переносить на новый индекс:
это свежий opening/entry smoke, не повтор полного старого source/graph corpus.

Проверка `gui-open-20261008/verify.py` проходит 187 assertions: independent
PE header/bitness/base/entry/section count, 49 x86 и 45 x64 instruction byte
matches, CFG predecessor inverse/geometry, text в обоих MCP channels и
negative-path/no-duplicate controls. Это число assertions ограниченного smoke,
не 187 независимых тестов надёжности. Doc-only проверка проходит 41 ссылку;
runtime/test manifest files неизменны, предыдущий fingerprint сохранён.

**Наблюдение о каталоге MCP клиента.** Прямой актуальный `tools/list` GUI
возвращает 46 tools; `search.inputSchema` содержит `addr`, `case_sensitive`,
`cursor`, `image`, `limit`, `mode`, `query`, `scope`, `whole`. Декларация
инструмента, доступная текущему агенту, всё ещё описывает только старые
`addr/image/mode/query` и capped result без continuation. Квитанции:
`tools-list-current.json` и `client-search-declaration.txt`. Это подтверждённое
расхождение опубликованной схемы и каталога клиента; место устаревания
(connector/client cache) не установлено, дефект backend search этим не доказан.
Перед проверкой новых options сверять актуальную схему и обновление каталога
клиента; не сообщать, что сервер не поддерживает поле, по старой декларации.
Owned metadata session после `tools/list` удалена. Первый read-only probe
неверно декодировал SSE через guessed encoding/Unicode splitlines и упал;
исправлен UTF-8 byte decode, повтор успешен. Это ошибка harness, не сервера.

Финальный `follow-up.json`: обе вкладки по-прежнему ready, текущая x86;
analyzed counters 827/828 и 799/800 не являются числом semantic-complete
декомпиляций. `server_info`: одна live session, last_crash пуст. Неизменность
индекса/живой follow-up подтверждены; soak/leak/все GUI transitions не проверены.

`git diff` показывает всё незакоммиченное дерево, включая чужой исходный WIP.
47 captured-changed и 31 not-in-baseline-inventory paths из manifest не равны
числу исключительно наших edits. Для атрибуции сравнить сохранённый baseline,
patch/archive и текущий файл. Не делать reset/clean/batch rename и не коммитить
весь diff как одну новую работу. Target EXE/PDB не запускались нативно.
Owned copied HTTP host завершён и остановлен после проверки PID/path/start/hash;
это не crash GUI. Секреты/ключи не переносить в документы.

## Что ревью выявило, но не следует считать новым product bug

- Ранний context-proof fix ошибочно запрещал bound break/continue внутри
  вложенных регионов и вернул NxT к 4 MiB cap. Это **наша пойманная регрессия**:
  `large-context-conservative-red*`, `switch-bound-context-red.log` сохранены;
  исправленный proof проверен final large и semantic gates. Ранние green
  промежуточного этапа не заменяют final результаты.
- Void fixture, ожидавшие numeric return; старая native-GNU-goto assertion;
  assertion namespace/import errors; byte-only UI fixture против PDB worker —
  ошибки/расхождения harness contract. Assertions/caps не ослаблялись.
- IDA gate сохранил все 6 старых no-PDB bounds (x64 ida_right 51, x86 16).
  Добавлены 6 **отдельных** with-PDB records (55 и 2); старые EA/length
  сохранены. Новая x64 популяция содержит ещё 227 IDA-comparable instructions.
  Четыре добавленных call sites без CRT/guard names — реальный открытый gap:
  `_initialize_narrow_environment`, `_set_app_type`,
  `_register_onexit_function`, `_guard_check_icall_nop`. Запись нового scope
  их не исправляет; missing table/name hints тоже остаются.
- `structure_size.recorded` сохраняет пустую последнюю TSV-колонку с tab.
  Source-only `git diff --check`, исключающий этот файл данных, прошёл;
  writer/gate hash не менялся ради формата.

## Как продолжать и когда корректировать результат

1. Сверить текущие source/binary hashes, accepted PDB и параметры проверки.
   При дрейфе кода старые PASS считать историческими. Выбрать конкретный
   контракт, независимую истину и negative control до исправления.
2. Запустить относящиеся к области short regressions. Примеры команд:

   ```powershell
   cargo test -p vect-db --test pdb_attachment_test --test calls_shared_test
   cargo test -p vect-decomp --test c_quality_test --test switch_dup_test --test switch_reentry_test
   cargo test -p vect-mcp --lib sessions
   cargo test -p vect-mcp --test search_pages_test --test sessions_test --test wow64_boundary_test
   cargo test -p vect-lift --test zero_count_test
   ```

3. После семантической правки запустить профильные gates обеих разрядностей,
   `structure_gate`/`oracle3_gate` для C, mirrors для MCP/UI, hostile для budgets.
   Heavy gates — по одному, одним агентом; scope и strict env брать из
   AGENTS/xtask. Отдельный real-wall test >300 s запускать осознанно; paused-time
   control не подменяет real HTTP. Не поднимать budgets или добавлять exceptions
   ради прохождения; новое расхождение сначала минимизировать и объяснить.
4. После production changes — fmt, оба clippy profiles, оба rustdoc variants,
   size/hash/path guards и нужная свежая release/HTTP проверка. Для doc-only
   изменения достаточно ссылок/контрактов/diff; прошедшие semantic suites
   не запускать повторно без причины.
5. Новые counterexamples, статус и ограничения писать здесь либо в новую
   именованную стадию; краткие ссылки — checkpoint/sequence. Feedback по слою
   в [feeback_data.md](../../feeback_data.md); remu64 получает запрос только
   после отдельного engine/loader воспроизведения. Общие планы не отмечать
   готовыми по одному успешному локальному примеру.

| Открытый вопрос | Следующая проверка / критерий закрытия |
|---|---|
| ABI, x87/SIMD returns, args и effects | Source/PDB ABI + original CPU vs compiled C, O0/O2, память/alias/calls; unknown boundary нельзя считать готовой реализацией |
| Indirect/EH/data/tail refs и renderer | Независимые targets/edge kinds + fresh full-image census; отдельно нативный GUI router/LOD/camera/cache и время кадра |
| Malformed PDB resource bounds | Fault-injected truncation/counts/streams + allocation/time/cancellation ceilings; одного GUID mismatch недостаточно |
| Cursor close/reopen/restart scope | Старый курсор после нового открытия/процесса не должен тихо менять популяцию; положительный и чужой/stale controls. Пока это вопрос, не подтверждённый дефект |
| Каталог инструментов клиента после пересборки MCP | Сверить direct tools/list с доступной агенту схемой, проверить refresh/reconnect и вызов новых search options; определить владелец cache/connector, не менять backend на основании старой декларации |
| Count CPU feature-disabled paths | Отдельные BSF/BSR fallback semantics и определённые flags при отсутствии BMI1/LZCNT |
| CRT/table/name hints | Истина по PDB/bytes/slot provenance; измерять старую и expanded популяции раздельно, сохранять legacy bounds |
| Performance и build cleanup churn | Idle interleaved cold/warm одним build, p50/p95/p99/alloc/private; library feature-profile churn отдельно от analysis latency |
| 99,99% | Назвать популяцию/контракт; отдельно success, SameError, partial, unsupported, refusal и harness failure. Коррелированные instruction cases не общий reliability score |

Also: ownership, source drift, PDB population, active/idle and partial outcomes: explicit | Frame change: reproducible handoff and named remaining contracts instead of a global completion score.
