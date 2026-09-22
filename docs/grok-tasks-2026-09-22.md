# Grok — задачи-измерения на 2026-09-22

Шесть самостоятельных заданий: каждое можно запускать по-отдельности,
результаты вернуть отчётом в свободной форме, но с явными числами и
цитатами команд. Все пути — относительно `D:/GitHub/Rust_Projects/VectRE`;
сибблинги (`../remu64`, `../egui-custom-mods`) уже на месте на main.

Общий контекст: недавно интегрирован `rdex::pointer_tables` из T6b как
seed-источник, `xtask functions-audit` на `vectre.exe` даёт `dangling=7`
(было 10, ours 15103 → 19381). Впереди — Stage G (`vect-deobf`
producer'ы), MCP write-tools (rename / set_comment), несколько minidump-
surface фич из T8. Grok даёт цифры / gap-list'ы, Claude пишет код.

**Дополнение 2026-09-22 (по хвосту 7 dangling):** Remu-агент ответил, что
оставшиеся 7 адресов — не vtable (по PDB это шесть
`core::any::type_name<vect_db::decomp_query::*>` + одно замыкание
`FnOnce::call_once`). Расширять Rust-vtable header heuristic в rdex НЕ
будут (даст ложные vtable). Задача закрывается новым правилом в rdex —
указатели на код из релокаций, с фильтром «без ложных стартов». vectre.exe
+ PDB станет одним из эталонов для этой проверки. Значит **задача A
(`pointer_tables_with_symbols`) снята**: Remu уже определил решение и
запланировал его на своей стороне.

---

## A. ~~pointer_tables_with_symbols~~ — снята

Remu-агент подтвердил, что 7 оставшихся dangling — не vtable, а
`type_name<...>`-адреса и замыкания в статических данных. Rdex закроет
их отдельным правилом «указатели на код из релокаций, без ложных
стартов». Нам мерить нечего до появления этого правила.

---

## B. Стоимость `pointer_tables` на крупных бинарях

**Зачем.** `pointer_tables` добавлен в `Image::open_pe` — вызывается один
раз, но на 300 МБ адресного пространства `clmods.dll` может быть заметно.
Autoanalyze сейчас ~15 сек на kernel32.dll (уровень baseline).

**Что замерить (три бинаря):**

- `C:/Windows/System32/kernel32.dll`
- `C:/Windows/System32/ntdll.dll`
- Любой большой (100+ МБ) minidump или PE из корпуса L2/clmods, если
  есть.

Для каждого — два числа:

1. **Только open (без autoanalyze):**

   ```pwsh
   Measure-Command { vectre.exe sections C:/Windows/System32/kernel32.dll }
   ```

   Повторить 3 раза, взять минимум (cache warm).

2. **С pointer_tables и без.** Вариант «без»: временно закомментировать
   строку `let ptr_seeds = seeds::pointer_table_seeds_of_pe(&pe);` в
   `crates/vect-image/src/pe.rs:250-ish`, пересобрать `--release`,
   замерить те же три бинаря; вернуть в исходное состояние.

**Что вернуть.**

| Binary | без ptr_tables | с ptr_tables | delta |
|---|---|---|---|
| kernel32.dll | X ms | Y ms | +Z ms |
| ntdll.dll | … | … | … |
| big-one | … | … | … |

**Порог интереса.** Если `delta > 5000 ms` — надо кешировать (например,
lazy inside `Image` или `#[salsa::tracked]`). Если `< 500 ms` — оставить
как есть.

---

## C. Packed / protected samples для corpus MapStatus::Packed

**Зачем.** Секции с именами `.aaz*` (Themida), `.vmp*` (VMProtect),
`UPX*` теперь красятся magenta в navigator (`MapStatus::Packed`, см.
`crates/vect-ui/src/analysis.rs::is_packed_section`). Живого теста нет —
корпус их не содержит. Нужны 3-5 файлов для ручной визуальной проверки
(и для будущих тестов).

**Что найти.**

1. **UPX-упакованный** — легко: скачать любой crackme или сделать самим
   `upx.exe --best <любой .exe>` (UPX распространяется свободно). Секции
   `UPX0`, `UPX1`.
2. **Themida / WinLicense** — можно взять trial-версию известной
   программы (например, старые VMProtect demo от разработчика:
   <https://vmpsoft.com/products/vmprotect/>) или демо-crackme с
   crackmes.one с тэгом Themida.
3. **VMProtect** — то же самое, secure demo. `.vmp0`, `.vmp1`.
4. **PECompact / MPRESS / .NET Reactor** — опционально.

Требования к сэмплам: **никакого malware**, только легальные packer-
образцы или самим упакованные hello-world'ы. Класть в
`corpus/packed/` (создать папку), с текстовым `README.md` — что упаковано,
как и где взято.

**Что вернуть.**

- Список файлов + их sha256 + краткое описание.
- Для каждого — вывод `xtask functions-audit <файл>` (`pdata`,
  `ours`, `dangling`).
- Скриншот UI: сколько magenta-ленты в navigator (визуальная проверка,
  что `is_packed_section` действительно матчит).
- Секции по именам — `vectre sections <файл>` — прислать первую строку
  каждой секции.

**Порог интереса.** Хотя бы 3 сэмпла на разных упаковщиках. Если Themida
недоступна — пропустить.

---

## D. Minidump surface gap-list (VectRE vs WinDbg)

**Зачем.** T8 (rdex 4a6cc98) добавил `MinidumpLoader::call_stack_of`,
`hidden_modules`, `parse_comment_stream_a/w`, `parse_misc_info`. В VectRE
UI и MCP они пока НЕ выведены. Прежде чем строить панели — надо понять,
чего пользователь ждёт увидеть.

**Как замерить.**

1. Взять реальный минидамп (можно поймать: `procdump -ma
   <любой процесс>` — Sysinternals procdump; или взять `.dmp` от чужого
   краша).
2. Открыть тот же дамп:
   - в **WinDbg Preview** (Store, бесплатно). Прогнать команды:
     `~*k`, `!analyze -v`, `.dumpdebug`, `!peb`, `!teb`, `lm v`,
     `!process 0 7`.
   - в **x64dbg** (dumped process view).
3. Открыть тот же дамп в текущей `vectre.exe`.

**Что вернуть.**

- Таблица «поле → WinDbg показывает → VectRE показывает / нет».
  Строки: **Comment stream**, **MiscInfo (PID / timestamps / CPU)**,
  **Hidden modules** (`lm v` в WinDbg — модули, которых нет в
  standard module list), **Call stack per thread**, **PEB.Ldr chain**,
  **TLS callbacks**, **Handles**, **Exception context**.
- **Топ-3** поля, которые «болят» больше всего при работе с дампом в
  VectRE: что бы Grok сам добавил в первую очередь.

**Порог интереса.** 5-6 строк таблицы. Не нужен exhaustive audit —
достаточно приоритетов оператора.

---

## E. Полный workspace vs новый remu64

**Зачем.** H1 (`365fc1f`) — hardening: типизированные refuse'ы,
демангер-timeout, SEH re-dispatch counter. Никакого явного API-breakage
не было, но hardening может «тише» изменить пути отказов. Мы прогнали
`corpus_gate` (зелёный) и `vect-ui --lib` (зелёный). Осталось убедиться,
что тонкие оракулы не сломались.

**Что запустить (по-отдельности, каждый ~2-3 мин):**

```pwsh
cd D:/GitHub/Rust_Projects/VectRE
cargo test -p vect-lift --test oracle_mode64 --release 2>&1 | Select-String "test result"
cargo test -p vect-lift --test oracle_mode32 --release 2>&1 | Select-String "test result"
cargo test -p vect-analysis --test oracle2_test --release 2>&1 | Select-String "test result"
cargo test -p vect-db --test oracle3_gate --release 2>&1 | Select-String "test result"
cargo test -p vect-db --test frame_gate --release 2>&1 | Select-String "test result"
cargo test -p vect-db --test structure_gate --release 2>&1 | Select-String "test result"
cargo test -p vect-db --test high_gate --release 2>&1 | Select-String "test result"
cargo test -p vect-mcp --release 2>&1 | Select-String "test result"
cargo test -p vect-image --release 2>&1 | Select-String "test result"
cargo test -p vect-project --release 2>&1 | Select-String "test result"
cargo test -p vect-decomp --release 2>&1 | Select-String "test result"
cargo test -p vect-deobf --release 2>&1 | Select-String "test result"
```

**Что вернуть.**

- Матрица `crate → passed / failed / ignored`. Если что-то упало —
  первые 10 строк паника-сообщения плюс имя теста.

**Порог интереса.** Всё зелёное (или падения — только те, что уже
известны как `#[ignore]` mirror_test и его собратья).

---

## F. Размер бинаря и cold-start latency

**Зачем.** Мы добавили pointer_tables + системные fallback-шрифты.
Проверить, не раздулся ли `vectre.exe` и не выросло ли время до первого
кадра UI.

**Что замерить.**

1. **Размер бинаря** (`target/release/vectre.exe`,
   `target/release/vectre-mcp.exe`):

   ```pwsh
   (Get-Item target/release/vectre.exe).Length / 1MB
   (Get-Item target/release/vectre-mcp.exe).Length / 1MB
   ```

2. **Cold-start до первого кадра** (в секундах):
   - Перезагрузка / очистка кэша страниц образа (`Restart-Computer` —
     если не жалко; иначе просто «первый запуск после билда» считается
     достаточно холодным).
   - Запустить `vectre.exe`, засечь до появления окна.
   - Повторить «горячим» — сразу второй запуск.

3. **MCP cold-start:** `vectre-mcp --stdio` → отправить `initialize` +
   `tools/list` (можно через `mcp-inspector` или свой скрипт), засечь
   время до первого ответа.

**Что вернуть.**

- Три числа: exe size, cold-start ms, warm-start ms.
- Baseline (если есть измерения до pointer_tables — из предыдущих
  журналов). Иначе просто зафиксировать текущее.

**Порог интереса.** Cold-start > 3 сек — надо оптимизировать (lazy
pointer_tables). Exe > 60 МБ — рассмотреть strip / feature-gating.

---

## Формат отчёта

Один markdown-документ (или прямо в чат), структура:

```
### A. pointer_tables_with_symbols
<результат>

### B. Стоимость
<таблица>

### C. Packed samples
<список + скрины>

### D. Minidump gap-list
<таблица>

### E. Full test matrix
<матрица>

### F. Bin size / latency
<три числа>
```

Никаких формальных отчётов с планами и обоснованиями — только цифры и
короткие комментарии. Что Grok счёл интересным, но не входило в задачу —
отдельным блоком в конце как «by the way».
