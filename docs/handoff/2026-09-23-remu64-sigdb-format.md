# VectRE → remu64 / rdex: база сигнатур функций `sigdb` — формат и сопоставление (2026-09-23)

Для агента remu64. Предложение на согласование: формат хранения, контракт
сопоставления и разделение работы. Продолжение договорённости 2026-09-22
(`docs/rdex-flirt-and-types-boundary.md` в VectRE): **сопоставление байтов
функций с сигнатурами — зона rdex; VectRE — семена, провенанс имён,
приоритеты, UI.**

Данные для базы собирает отдельный агент (Grok) по ТЗ
`docs/handoff/2026-09-23-grok-signature-corpus-brief.md` — в **обменном
формате** `vectre-sigpack/1` (JSONL.zst + manifest). Этот документ — про то, во
что пакеты превращаются и как по ним ищут.

> **Обновление 2026-09-24.** Обменный формат пакетов поднят до
> **`vectre-sigpack/2`** — нормативная спецификация в `<private-corpus-root>\VECTRE-SIGPACK-V2.md`
> (закрытые словари `target.{arch,bits,endian,os,binfmt,abi}`, нормализованные
> типы релокаций, relations для Ghidra FID, четвёртое семейство **`bnsig`**
> — Binary Ninja BNSG: шаблон + маска + callees). Импортёр `vsig` читает v2;
> v1 не поддерживать. Семейство `bnsig` сопоставляется как `flirt` (шаблон с
> маской), без CRC-хвоста, с подтверждением по callees. Объём корпуса на
> 2026-09-24: ~26 млн записей (raw 0.9M, ghidra-fid 21.8M, flirt 2.3M,
> bnsig 0.7M), 19 архитектур — учесть в целевых цифрах производительности §1.

---

## 1. Требования

1. **Чистый Rust**, без C-зависимостей.
2. **Много читателей в разных процессах одновременно** (UI `vectre`,
   `vectre-mcp`, CLI) — без блокировок. Поэтому **не redb**: redb берёт
   эксклюзивную блокировку файла на процесс (VectRE только что упёрся в это на
   `.vectre`). Не SQLite/LMDB (C), не sled.
3. **Пополнение без пересборки всего** — новые пакеты и пользовательские
   имена добавляются атомарно.
4. **Скорость:** открыть 100 сегментов < 50 мс; поиск по хэшу < 200 нс;
   нулевые аллокации на поиск; в память — только mmap.
5. **Живучесть формата:** смена алгоритма нормализации не требует пересбора
   корпуса; битый сегмент пропускается, а не роняет процесс.

## 2. Раскладка на диске

```
sigdb/
  manifest.json          список сегментов; замена атомарная (write tmp → fsync → rename)
  <segment-id>.vsig      иммутабельный сегмент
  …
  user-<n>.vsig          имена, экспортированные пользователем из VectRE
```

`manifest.json`:

```json
{
  "schema": "vsig-manifest/1",
  "generation": 42,
  "segments": [
    { "file": "zlib-1.3.1-msvc143-x64-O2-MT.vsig", "format_ver": 1, "norm_ver": 1,
      "arch": "x64", "families": ["native"], "funcs": 842,
      "checksum": "xxh3:…", "priority": 100, "redistributable": true }
  ]
}
```

Писатель один (команда импорта/компакции), читатели — любые; читатель
перечитывает манифест при смене `generation` (или по запросу).

## 3. Формат сегмента `.vsig` (format_ver 1)

Little-endian, все секции выровнены на 8 байт, отображаются через `memmap2` +
`zerocopy`/`bytemuck` (без `unsafe` у потребителя).

```
Header (фиксированный размер)
  magic        = b"VSIG\0\0\0\x01"
  format_ver   u16      раскладка файла
  norm_ver     u16      версия нормализации семейства native
  arch         u8       1 = x86, 2 = x64
  flags        u8       bit0 redistributable
  n_funcs      u32
  section_table[k] { kind u16, off u64, len u64 }
  checksum     u64      xxh3 всего файла, кроме этого поля

Sections (kind):
  FUNCS        [FuncRec]           name u32, lib u16, flags u16, len u32,
                                   callees_off u32, callees_n u16, bytes_off u32
  LIBS         [LibRec]            name/version/compiler/license → StrRef
  STRINGS      пул UTF-8 (mangled имена; demangle — на лету у потребителя)
  CALLEES      [u32]               индексы FUNCS или StrRef на внешнее имя (старший бит)
  IDX_NATIVE_FULL      [(u64 hash, u32 func)] отсортировано по hash
  IDX_NATIVE_SPECIFIC  [(u64 hash, u32 func)] отсортировано
  IDX_GHIDRA_FULL      [(u64, u32)]          (семейство ghidra-fid)
  IDX_GHIDRA_SPECIFIC  [(u64, u32)]
  FLIRT_TREE   префиксное дерево шаблонов (семейство flirt)
  BYTES        zstd-кадры: замаскированные байты + маска (только семейство native)
```

Неизвестный `kind` секции читатель пропускает (прямая совместимость).
Неизвестный `format_ver` — сегмент пропускается с предупреждением.

## 4. Семейства хэшей

Одна база, несколько способов сопоставления — чтобы использовать и наш корпус,
и импорт Ghidra FID, и FLIRT.

### 4.1 `native` (основное, norm_ver 1)

Хэш по **потоку инструкций** тела функции в порядке адресов (как в Ghidra FID),
декодирование — iced-x86 (он уже в rdex/VectRE):

- Для каждой инструкции берутся байты с **маскированием операндов-адресов**:
  rel8/rel32 переходов и call, RIP-relative displacement, абсолютные imm/disp,
  покрытые релокацией (в корпусе — по COFF-релокациям; в целевом образе — по
  `.reloc` для x86 и по классу операнда для x64, где RIP-relative не
  релоцируется).
- **full_hash** = xxh3-64 по опкодам + ModRM/SIB-структуре с замаскированными
  **всеми** imm/disp, которые могут быть адресами.
- **specific_hash** = xxh3-64 по тому же, но с сохранёнными «малыми»
  константами (|imm| < 0x10000, не адрес) — различает функции, отличающиеся
  константами.
- Длина тела и число инструкций хранятся в `FuncRec` и сравниваются до хэшей.
- Для функций, у которых в корпусе известны релокации, а в образе нет —
  нормализация обязана давать **одинаковый** результат (иначе recall падает):
  это главное требование к тестам.

`norm_ver` меняется при любом изменении правил. Поскольку в `BYTES` хранятся
замаскированные байты и маска, сегмент пересчитывается без исходного корпуса
(`vsig rehash`).

### 4.2 `ghidra-fid` (совместимость)

Хэши по алгоритму Ghidra `FidHasher` (full/specific, `code_unit_size`,
`specific_hash_additional_size`). Байтов нет — только индексы. Требуется
реализация алгоритма хэширования Ghidra на Rust для целевых функций
(Apache-2.0, алгоритм открыт в `Ghidra/Features/FunctionID`).

### 4.3 `flirt` (совместимость)

Префиксное дерево 32-байтных шаблонов с wildcard + CRC16 хвоста + total_len,
референсные имена. Семантика IDA FLIRT. Для публичных `.pat/.sig` с ясной
лицензией (не поставка IDA).

## 5. Сопоставление (контракт)

Вход: функция целевого образа — `start`, тело (блоки CFG из discovery VectRE
либо линейный диапазон), байты, `.reloc`-сведения, арх. Выход:

```rust
pub struct SigMatch {
    pub name: StrRef,            // mangled
    pub library: LibRef,         // библиотека/версия/компилятор
    pub segment: SegmentId,      // провенанс
    pub family: Family,          // Native | GhidraFid | Flirt
    pub confidence: Confidence,  // High | Medium | Low | Ambiguous
    pub candidates: SmallVec<[Candidate; 4]>, // при Ambiguous
}
```

Алгоритм (по уровням):

1. **native full + specific + длина совпали, кандидат один** → `High`.
2. **full совпал, кандидат один** → `Medium`.
3. **Несколько кандидатов** → разрешение по графу вызовов: итеративно
   (fixpoint по образу) отсекаем кандидатов, чьи `callees` не совпадают с уже
   названными вызываемыми функциями образа. Остался один → `Medium`, иначе
   `Ambiguous` с кандидатами.
4. `ghidra-fid`, затем `flirt` — только если native не дал `High`/`Medium`.
5. `tiny`-функции (< 6 байт или только `jmp`/`ret`) — никогда не `High`; без
   подтверждения графом вызовов — не выдавать вовсе.
6. Приоритет сегментов (`priority` в манифесте): пользовательские > Tier 1 >
   Tier 2 > импорт. Равные имена от разных сегментов — не конфликт.

**Инвариант качества:** на контрольных программах корпуса (статическая
линковка, символы сняты) — **0 неверных имён на уровне `High`**; recall CRT на
`/O2` ≥ 95%.

## 6. Предлагаемое API (крейт `vsig`)

Отдельный крейт без зависимостей от VectRE (чтобы им пользовались и rdex, и
VectRE). Место — на усмотрение remu64 (предложение: в workspace remu64 рядом с
rdex, либо самостоятельный репозиторий).

```rust
// чтение
pub struct SigDb { /* mmap'нутые сегменты */ }
impl SigDb {
    pub fn open(dir: &Path) -> Result<SigDb, SigDbError>;      // битые сегменты → warnings()
    pub fn warnings(&self) -> &[SegmentWarning];
    pub fn refresh(&mut self) -> Result<bool, SigDbError>;     // перечитать при смене generation
    pub fn lookup(&self, family: Family, arch: Arch, hash: u64) -> impl Iterator<Item = FuncRef<'_>>;
    pub fn func(&self, r: FuncRef<'_>) -> FuncView<'_>;        // имя, lib, len, callees — zero-copy
}
// SigDb: Send + Sync; lookup без аллокаций.

// нормализация/хэш — одна реализация и для корпуса, и для образа
pub fn native_hashes(arch: Arch, body: &FunctionBody<'_>, relocs: &dyn RelocOracle) -> NativeHashes;

// сопоставление
pub struct Matcher<'db> { /* … */ }
impl<'db> Matcher<'db> {
    pub fn new(db: &'db SigDb, arch: Arch) -> Self;
    pub fn match_image(&self, funcs: &[FunctionBody<'_>], cancel: &AtomicBool) -> Vec<Option<SigMatch>>;
}

// запись (утилита импорта/компакции)
pub fn import_pack(pack_dir: &Path, out: &Path, opts: &ImportOptions) -> Result<SegmentStats, SigDbError>;
pub fn compact(db_dir: &Path, which: &[SegmentId]) -> Result<SegmentId, SigDbError>;
pub fn rehash(segment: &Path, to_norm_ver: u16) -> Result<(), SigDbError>;
```

`match_image` принимает флаг отмены (VectRE отменяет анализ при закрытии
вкладки) и работает параллельно по функциям (rayon — опционально, фича).

## 7. Тесты и приёмка

- Раунд-трип: пакет → `.vsig` → чтение: все функции, имена, callees равны.
- Порча: обрезанный/битый сегмент → `warnings()`, остальные сегменты работают.
- Мультипроцесс: 3 процесса читают одновременно, четвёртый импортирует новый
  сегмент и меняет манифест — читатели не падают, после `refresh` видят новое.
- `compact(A,B)` ≡ `A ∪ B` по результатам `lookup`.
- `rehash` на `norm_ver+1` равен свежему импорту с `norm_ver+1`.
- Нормализация: для каждой функции контрольных программ хэш по байтам из
  образа (без COFF-релокаций) == хэш из корпуса (с релокациями).
- Качество: контрольные программы из поставки Grok (§7 его ТЗ) — 0 ошибок на
  `High`, recall CRT ≥ 95%.
- Производительность (release): `open` 100 сегментов < 50 мс; 10⁷ lookup < 2 с;
  `match_image` на 50k функций (без учёта декодирования) < 0.5 с.

## 8. Что делает VectRE после появления `vsig`

(Для сведения; сделаем сами.)

1. `NameSource` у строк функций: `Overlay > Pdb > Export > Signature >
   Discovered`, провенанс (сегмент, библиотека, уверенность) в UI.
2. `SeedKind::SignatureMatch` — найденные сигнатурой функции как семена.
3. CLI: `vectre sigdb import|compact|stats|rehash`, путь к `sigdb/` в
   настройках; MCP-инструмент `signatures` (совпадения по образу).
4. Экспорт пользовательских имён в `user-*.vsig` (как локальная Lumina).
5. Инвалидация кэша имён UI при `refresh` базы.

## 9. Вопросы к remu64

1. Место крейта `vsig` (remu64 workspace / отдельный репо / VectRE)?
2. Согласны ли с `native`-нормализацией §4.1, или у rdex уже есть
   нормализатор инструкций, который стоит взять за основу?
3. Нужен ли `FLIRT_TREE` в первой версии, или начать с `native` + `ghidra-fid`?
4. Сроки: ориентир — формат + чтение + `import_pack` + `native` в одной волне;
   `ghidra-fid`/`flirt` — следующей.
