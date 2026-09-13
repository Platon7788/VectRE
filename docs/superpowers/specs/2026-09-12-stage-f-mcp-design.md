# Стадия F — `vect-mcp`: MCP-сервер как зеркало запросов `vect-db`

Дата: 2026-09-12. Предшественник: [A4](2026-09-12-stage-a4-query-engine-design.md) —
движок запросов. Архитектурный спек: [§2](2026-09-10-vectre-architecture-design.md)
(«F идёт вторым намеренно: MCP и CLI не проектируются как отдельный API — они тонкое
зеркало запросов»), [§5.5](2026-09-10-vectre-architecture-design.md) (снимки и
поток записи).

## 1. Что стадия решает

После A4 всякий анализ — запрос `vect-db` с памятью и доказанной инкрементальностью,
но спросить его может только `vectre` из командной строки, по одному вопросу на
процесс. F даёт агентам — любым, не одному вендору — постоянно живущий сервер, который
держит открытые образы, отвечает на много вопросов одновременно из общего кэша,
принимает правки (`patch`) и пересчитывает только затронутое.

**Правило расширения, которое стадия закрепляет.** Инструмент MCP — это регистрация
над запросом `vect-db`: имя, схема аргументов, схема результата, текстовое
представление. Логики анализа в сервере нет. Новый анализ появляется как запрос в
`vect-db` (с тестами по ядрам), инструмент — одна функция над ним. Так второго
словаря сущностей не возникает, а CLI и MCP всегда отвечают одно и то же.

`rmcp 3.3.0` (официальный Rust SDK, протокол **2026-07-28**) проверен по исходникам
`rmcp-v3.3.0`: `StreamableHttpService` на axum 0.8, `StreamableHttpServerConfig`
(`allowed_hosts` по умолчанию — только loopback, `allowed_origins`, `json_response`),
`RequestContext { ct: CancellationToken, peer, … }`, `TaskManager`/`TaskOptions`/
`TaskExit` (SEP-2663, задачи), `Json<T>` для `outputSchema`, курсоры `next_cursor`,
`#[tool_router]`/`#[tool]`. В 2026-07-28 сессий Streamable HTTP нет (SEP-2567):
сервер отвечает без состояния на уровне протокола; состояние — открытые образы —
живёт в самом сервере и общее для всех клиентов. `rust-version` SDK — 1.88, наш
стабильный 1.98.

## 2. Цель и критерий готовности

**Цель.** Крейт `vect-mcp`: библиотека `VectServer` (обработчик `ServerHandler`) и
бинарь `vectre-mcp --listen 127.0.0.1:PORT`. Инструменты — зеркало запросов `vect-db`
(§4). Много клиентов, много образов, параллельные чтения из общего кэша,
сериализованные записи, долгие операции — как задачи MCP с прогрессом и отменой.

**Критерий — числа, снятые тестами** (`vect-mcp/tests`, клиент — `rmcp` с
`transport-streamable-http-client-reqwest`, сервер поднимается в тесте на свободном
порту):

1. **Зеркало побайтово.** Для каждого инструмента, у которого есть команда `vectre`
   (`functions`, `cfg`, `vir`, `ssa`, `census`, `ssa_census`), текстовое содержимое
   ответа **равно** stdout команды на пяти образах A2b
   (`the_mirror_prints_what_the_cli_prints`).
2. **Параллельность.** 8 клиентов одновременно просят `ssa` восьми разных функций
   kernel32 (после прогрева `functions`): время по стене ≤ 0.75× времени тех же
   восьми запросов подряд, ответы равны последовательным (`eight_readers_share_one_cache`).
3. **Инкрементальность сквозь MCP.** `patch` одного байта в теле функции notepad64
   после `ssa` всех функций: `executed` сервера (§5) содержит `vir_ssa` ≤ 2 функций
   (`a_patch_through_mcp_recomputes_one_function`); `ssa` этой функции после патча
   равен `vectre ssa` на патченной базе (через `vect_db::open` + `patch`).
4. **Отмена.** `ssa_census` kernel32 запущен как задача и отменён через 200 мс:
   задача в состоянии `cancelled` не позже чем через 500 мс, следующий запрос к
   серверу отвечает (`a_cancelled_task_frees_the_server`).
5. **Живой прогон** (в журнал, не в тест): Claude Code и MCP Inspector подключаются к
   `http://127.0.0.1:PORT/mcp`, `open` → `functions` → `disasm` → `patch` → `disasm`.

**Не входит:**

| Что | Почему | Когда |
|---|---|---|
| Аннотации, переименования, комментарии, undo | входы подсистемы D; MCP отдаст их теми же инструментами | D |
| OAuth, удалённый доступ, TLS | только устройство пользователя; `127.0.0.1` | не планируется до E |
| Псевдокод C | декомпилятор | B |
| Эмуляция по запросу (`emulate(f, state)`) | `Machine` есть, но это оракул, не продукт | H |
| Подписки на изменения ресурсов (`resources/subscribe`) | нужен UI или второй писатель | E |

## 3. Порядок работ

1. Каркас: крейт, транспорт, `Workspace`, `open`/`close`/`images`, ворота 1 на
   `functions` (§4, §5).
2. Новые запросы в `vect-db`: `listing`, `direct_calls`/`call_graph`, `imports`,
   `strings`, функция `find_bytes` — с тестами по ядрам (§6).
3. Все инструменты чтения, `Json<T>` + текст, пагинация; ворота 1 целиком (§4).
4. Задачи, прогресс, отмена; `patch`/`patches`; ворота 2–4 (§5, §7).
5. Безопасность, stdio-адаптер, `docs/mcp.md` «как подключить» (§8).
6. Закрытие: живой прогон, журнал.

## 4. Инструменты

Имена — snake_case, аргумент `image` — везде, где вопрос об образе. Каждый инструмент
возвращает **структуру** (`Json<T>`, `outputSchema` из `schemars`) и **текст** —
второй блок содержимого; для инструментов с командой `vectre` — её stdout дословно.

| Инструмент | Запрос `vect-db` | Результат |
|---|---|---|
| `open(path)` | `vect_db::open` | `{image, path, bits, base, entry, sections[]}` |
| `close(image)` | — | `{}` |
| `images()` | — | `{images: [{image, path, bits, patches}]}` (структура MCP — объект) |
| `sections(image)` | `ImageInput::parsed` | `{sections: [{name, start, end, executable}]}` |
| `entry(image)` | `parsed.entry_point` | `{addr}` (`addr` — `null`, если точки входа нет) |
| `exports(image)` | `parsed.exports` | `{exports: [{name, addr}]}` (ординала у `ExportedSymbol` нет) |
| `imports(image)` | **новый** `imports` | `{imports: [{dll, name?, ordinal?, iat_addr}]}` |
| `bytes(image, addr, len ≤ 4096)` | `PageSource` / `parsed.bytes_at` | `{addr, hex}` |
| `find_bytes(image, pattern, cursor?)` | **новая функция** `find_bytes` | `{hits[], next_cursor}`; `pattern` вида `"48 8b ?? 05"` |
| `strings(image, min_len=5, cursor?)` | **новый** `strings` | `{items[{addr, kind: ascii/utf16, text}], next_cursor}` |
| `functions(image, cursor?, limit=500)` | `functions`, `function_bounds`, `exports` | `{items[{addr, size?, name?}], total, next_cursor}`; текст — `vectre functions` для страницы (весь stdout, когда список умещается в одну) |
| `function(image, addr)` | `cfg`, `function_bounds`, `exports`, `call_graph` | `{addr, name?, bounds?, blocks, callers, callees}` |
| `disasm(image, addr)` | **новый** `listing` | `{blocks[{start, end, insns[{addr, bytes, text}], succs}]}` + текст |
| `callers(image, addr)` / `callees(image, addr)` | **новый** `call_graph` | `{addr, items[addr]}` (структура MCP — объект, не массив) |
| `cfg(image, addr)` | `cfg` | `{blocks[{start, end, succs, preds}]}` + текст `vectre cfg` |
| `vir(image, addr)` | `cfg` + лифт по инструкции (как CLI) | текст `vectre vir` + `{ops, refused}` |
| `ssa(image, addr, raw=false)` | `vir_ssa` / `vir_ssa_raw` | текст `vectre ssa` + `{values, blocks}`; отказ — ответ с `isError` и текстом отказа, поля `error` нет |
| `census(image)` | `census` | `Census` как JSON (`by_code` — вся таблица, не только отказы) + текст `vectre census` |
| `ssa_census(image, states=4)` | `ssa_census` | `SsaCensus` как JSON + текст; **задача** |
| `patch(image, addr, hex)` | `vect_db::patch` | `{addr, applied}` — в момент патча пересчитывать нечего, salsa ленива |
| `patches(image)` | журнал сервера | `[{addr, old_hex, new_hex, reexecuted_since: {cfg, vir_ssa}}]` — что исполнилось заново с момента патча до момента вопроса |

Ошибки — двух родов, как у `vectre` два потока. Невозможный аргумент (чужой
образ, кривой шаблон, устаревший курсор, `len` вне предела, `PatchError`,
`OpenError`) — ошибка протокола `invalid_params` с текстом ядра. Правильный
аргумент, на который образ не отвечает (адрес вне кода, функция без SSA), —
ответ с `isError` и текстом, слово в слово равным тому, что `vectre` печатает
в stderr после `Error: `. Паник наружу нет.

**Ресурсы.** Шаблоны `vectre://{image}/function/{addr}` (то, что `function`),
`vectre://{image}/disasm/{addr}`, `vectre://{image}/ssa/{addr}` — те же данные, чтобы
агент мог ссылаться на объект, а не переспрашивать. `resources/list` — открытые образы.

**Пагинация.** Курсор — непрозрачная строка (`base64` от смещения и версии списка);
курсор от прежней версии (после `patch`) отвергается с `invalid_params` — агент
перечитывает с начала.

## 5. Сервер: состояние и конкурентность

```rust
pub struct VectServer { ws: Arc<Workspace>, tools: ToolRouter<Self>, tasks: TaskManager }
pub struct Workspace { images: RwLock<BTreeMap<ImageId, Arc<ImageSlot>>>, next_id: AtomicU32 }
pub struct ImageSlot {
    path: String,
    db: Mutex<(Database, ImageInput)>,
    // Патчи и исполнившиеся запросы — под одним замком: их читают и пишут
    // всегда вместе, а два замка дали бы порядок захвата и риск взаимной
    // блокировки между читателем, кончающим `with_db`, и патчем.
    ledger: Mutex<Ledger>, // { patches: Vec<PatchRecord>, executed: Vec<String> }
}
```

`ImageId` — `img1`, `img2`, … на время жизни сервера; повторный `open` того же пути
возвращает тот же идентификатор. Одна `Database` на образ — `vect-db` не меняется
(карта страниц у базы одна на образ, A4 §4.3).

**Чтение.** Инструмент берёт снимок: короткая блокировка `db`, `db.clone()`,
разблокировка; затем `tokio::task::spawn_blocking` считает запрос на снимке. Так
N клиентов работают параллельно, мемо общие (salsa делит хранилище между клонами).
Токен `RequestContext::ct` передаётся в замыкание: между шагами длинных циклов
(`ssa_census`, `listing` всех функций) — `if ct.is_cancelled() { return … }`.

**Запись.** `patch` берёт `db` под мьютексом и зовёт `vect_db::patch(&mut db, …)`.
salsa ждёт, пока чужие снимки отпустят, отменяя их запросы (`salsa::Cancelled`):
читатель ловит `Cancelled::catch`, отпускает снимок и **повторяет** чтение на новой
версии — клиент видит только ответ. Правило A4 (клон через `patch` на одном потоке
— дедлок) соблюдается конструкцией: снимки живут только внутри `spawn_blocking` и
никогда не ждут мьютекса `db`. После каждого чтения, пока есть хоть один патч,
сервер забирает `take_executed()` в журнал слота — это счётчик `reexecuted_since`
в ответе `patches` и для ворот 3.

**Задачи.** Если клиент объявил `tasks`, `ssa_census` (и `census` на образах больше
1000 функций) возвращают `CallToolResponse::Task`; тело задачи — `spawn_blocking` со
снимком, прогресс раз в 100 функций (сделано / всего) — в `statusMessage` задачи
(`tasks/get`), а `notify_progress` — только клиенту с сессией (у транспорта без
сессий канал уведомлений закрыт сразу после ответа `CreateTaskResult`). Токен
запроса `RequestContext::ct` в задачу **не** передаётся: транспорт без сессий гасит
его сразу после ответа, и привязанная к нему задача умерла бы, не начав; задачу
отменяет только `tasks/cancel` → `TaskExit::Cancelled`, снимок отпущен. Клиент без
`tasks` получает обычный ответ (то же вычисление, без прогресса).

## 6. Новые запросы в `vect-db`

Все — `#[salsa::tracked(returns(ref))]`, по функции, где это возможно (единица
инвалидации — функция, A4):

- `listing(db, img, f) -> Listing` — по блокам `cfg(f)` декод инструкций через
  `PageSource`, текст NASM (`vect_disasm::Decoded::text`, тот же форматтер, что в
  `vectre vir`), байты; зависит от страниц функции.
- `direct_calls(db, img, f) -> Vec<u64>` — прямые `call rel32` из `cfg(f)` (ядро
  `direct_call_targets` уже есть в `vect-analysis`); `call_graph(db, img) ->
  CallGraph { callees: BTreeMap<u64, Vec<u64>>, callers: BTreeMap<u64, Vec<u64>> }` —
  свёртка по `functions`, как переписи A4: после патча пересчитываются
  `direct_calls` затронутых функций и сама свёртка.
- `imports(db, img) -> Vec<Import>` — обёртка `vect_image::Image::imports()` (новое,
  над `rdex::pe_imports::read_pe_imports`), `HIGH`.
- `strings(db, img) -> Vec<FoundString>` — ASCII (печатные, длина ≥ 4) и UTF-16LE по
  всем секциям образа из `ImageInput::parsed`; `HIGH` (данные не патчатся в F —
  `patch` разрешён только в код, A4 §6). Фильтр `min_len` — в инструменте.
- `find_bytes` — **не запрос**, а функция над `PageSource`/`parsed.bytes_at`
  (результат зависит от шаблона, мемоизировать нечего): маска `??`, обход
  исполняемых секций постранично.

Тесты — по ядрам, без сервера: `listing` notepad64 первой функции равен построчно
выводу `vectre vir` в части адресов и текста инструкций; `call_graph` симметричен
(`a ∈ callees[b] ⇔ b ∈ callers[a]`), число рёбер kernel32 — в журнал; `imports`
notepad64 содержат `KERNEL32.dll!GetProcAddress`; `strings` находят известную строку
notepad64 (`"Notepad"` в UTF-16).

## 7. Отмена, прогресс, ошибки

- Отмена обычного запроса (`notifications/cancelled`) → `ct` → замыкание выходит на
  ближайшей проверке; снимок падает вместе с задачей `spawn_blocking`; ответа нет
  (по спеку MCP). Задачу `ct` запроса не касается (§5): её отменяет `tasks/cancel`.
- Прогресс — только у задач, через `statusMessage`; обычные инструменты отвечают
  целиком (все < 1 с на корпусе, кроме переписей).
- Невозможный аргумент → ошибка протокола (`invalid_params`) с текстом ядра;
  правильный аргумент, на который образ не отвечает, → ответ с `isError` и
  сообщением CLI (§4). Ошибка сервера (мьютекс отравлен, поток упал) —
  `internal_error`; паника в `spawn_blocking` ловится `JoinError` и превращается в
  `internal_error`, сервер продолжает жить. Тест: `patch` по адресу вне кода →
  `invalid_params`, следующий запрос отвечает.

## 8. Безопасность и транспорт

- `--listen 127.0.0.1:PORT` (по умолчанию `127.0.0.1:7391`); не-loopback адрес
  отвергается флагом, а не советом.
- `allowed_hosts` — значение SDK по умолчанию (loopback); `allowed_origins =
  ["http://127.0.0.1:PORT", "http://localhost:PORT"]` — защита от DNS rebinding из
  браузера, по спеку MCP. `Origin: null` (страница с `file://`, песочница) не в
  списке: ни один клиент стадии его не шлёт, а пускать по нему значило бы пускать
  любую локальную страницу.
- Токен: `--token <str>` или сгенерированный (печатается при старте); проверка
  `Authorization: Bearer` — слой axum перед `StreamableHttpService`; `--no-token`
  отключает явно.
- `json_response = true` (простые ответы — `application/json`; SDK сам переходит на
  SSE, если инструмент шлёт уведомления).
- stdio: `vectre-mcp --stdio` — тот же `VectServer` через `rmcp::transport::stdio`;
  одна задача, один тест (клиент `TokioChildProcess` → `functions`).
- `docs/mcp.md`: как подключить в Claude Code (`claude mcp add --transport http`),
  MCP Inspector, Cursor; список инструментов генерируется из `list_tools` тестом и
  сверяется с документом (документ не может отстать от кода).

## 9. Риски

- **Снимок, пережидающий мьютекс, — дедлок.** Правило: снимок создаётся и умирает
  внутри одного `spawn_blocking`; мьютекс `db` берётся только для клонирования или
  для патча, никогда — держа снимок. Тест: `patch` во время 8 параллельных `ssa` —
  завершается, читатели повторяют и отвечают.
- **`Cancelled` из salsa — паника-unwind.** `spawn_blocking` её ловит как
  `JoinError::is_panic`; отличить от настоящей паники — `Cancelled::catch` внутри
  замыкания. Тест на «повтор после патча» это покрывает.
- **Память при многих образах.** Одна база на образ — A4 измерила 815 MiB на kernel32
  после полного прогрева; `close` освобождает. Ограничения не вводим; число — в
  документ.
- **Версия протокола у клиентов.** Клиент со старым протоколом (< 2026-07-28) получает
  сессии (`legacy_session_mode` SDK) — работает, состояние всё равно серверное.
- **Пагинация после патча.** Курсор несёт версию списка функций; несовпадение —
  явная ошибка, не тихо съехавший список.
