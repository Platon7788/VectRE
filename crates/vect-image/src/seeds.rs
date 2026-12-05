//! Семена функций из таблиц загрузчика и EH-инфраструктуры:
//! TLS-callbacks, `GuardCFFunctionTable` (address-taken code),
//! `GuardEHContinuationTable`, `GuardLongJumpTargetTable`,
//! `SEHandlerTable` (SafeSEH, только PE32), UNWIND_INFO scope-tables
//! (`__except` filters и `__finally` handlers), C++ EH funclets
//! (`FuncInfo v3/v4` catch и unwind actions).
//!
//! Читает rdex — три функции с host-oracle корпусом:
//!   * `pe_seeds::entry_points_with_diagnostics` — loader-таблицы.
//!   * `pe_seeds::scope_seeds` — `__except`/`__finally` из UNWIND_INFO
//!     (wave 6, VectRE request 10a). Закрывает 7 dangling функций на
//!     vectre.exe, которых обход от вызовов не находит: `core::any::
//!     type_name<vect_db::decomp_query::*>` (6 шт.) и один
//!     `FnOnce::call_once` — закрывались только через SEH scope
//!     handlers.
//!   * `pe_seeds::cxx_seeds` — MSVC C++ EH funclets (wave 6 task 3,
//!     VectRE item 10b).
//!
//! Копии парсера здесь нет: только отображение `EntryKind` →
//! [`SeedKind`] и фильтр «не сеем то, что уже сеется отдельно»
//! (EntryPoint/DllMain и экспорты — их берёт `image.entry_point()` /
//! `image.exports_slice()`; IAT-slot `GuardAddressTakenIatEntry` — данные,
//! не код). Соответствует C3 / C6 ida-parity плана.

use rdex::facts::{
    CxxFuncletKind, Diagnostics, EntryKind, HandlerNames, ParsedImage, PointerTablesError, Refusal,
    Seed, Severity, TableShape, cxx_seeds_from_parsed_with, entry_points_with_diagnostics,
    is_cancelled, pointer_tables_from_parsed_with, scope_seeds_from_parsed_with,
};

use crate::cancel::{Cancel, Cancelled};
use crate::directories::{PeDirectories, Read};

/// Откуда семя пришло. Отражает подмножество `rdex::pe_seeds::EntryKind` —
/// только «код», без служебных (EntryPoint/DllMain — уже семя `entry_point()`;
/// экспорт — уже семя `exports()`; IAT-slot — данные, не код). `Other`
/// собирает CxxFunclet и любые будущие варианты, чтобы `#[non_exhaustive]`
/// rdex не ломал нам сборку.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedKind {
    TlsCallback,
    GuardCf,
    GuardEhContinuation,
    GuardLongJumpTarget,
    SeHandler,
    ScopeFilter,
    ScopeHandler,
    /// Slot из таблицы указателей, найденной `rdex::pointer_tables`:
    /// vtable (MSVC / Itanium / Rust / COM), jump-table `switch`,
    /// FnSlice (`&[fn]`, C init array, TLS callback array). rdex
    /// признаёт shape и удерживает ceilinги на все таблицы; на нашей
    /// стороне это ещё один источник «взятых-по-адресу» функций,
    /// закрывающий типичные vtable-кластеры, где `data_pointer_seeds`
    /// не срабатывает из-за нетипичного пролога у метода.
    PointerTable,
    /// Начало отделённого сегмента C++ EH-функции v4
    /// (`SepIPtoStateMapEntry4::addrStartRVA`) — фрагмент, который POGO/BBT
    /// вынес со своей записью `.pdata`: продолжение funclet-а, а не начало
    /// функции (rdex R7, расхождение 2: карта его началом не считает).
    CxxSeparatedSegment,
    /// Точка входа модуля по записи загрузчика ОС (`LDR_DATA_TABLE_ENTRY`)
    /// из паспорта дампера: протектор затирает `AddressOfEntryPoint` в
    /// памяти (антидамп), запись загрузчика остаётся.
    LoaderEntry,
    /// Адрес, с которого ОС запустила поток процесса (паспорт дампера), —
    /// начало процедуры потока.
    ThreadStart,
    /// Первый байт исполняемого региона папки дампа (RGN-2): выделение
    /// памяти начинается с её базы, и код, который туда положили
    /// (распакованный, переходник), обычно — с первого байта; так же сеет
    /// один регион, открытый отдельно (RGN-3). Эвристика: проверяется как
    /// код ([`Self::needs_code_check`]).
    RegionStart,
    Other,
}

impl SeedKind {
    /// Семя этого рода — начало функции. Нет у точек возобновления
    /// (R7, расхождения 1 и 2; план rdex-интеграции §7.5):
    /// `GuardEHContinuationTable` (адрес, куда управление возвращается
    /// после `catch`) и `GuardLongJumpTargetTable` (адрес возврата
    /// `setjmp`) — точки **внутри** функции; отделённый сегмент C++ EH —
    /// продолжение funclet-а. Засеянные началами, они резали функцию на
    /// месте возобновления: на System32 (kernelbase, combase, user32,
    /// shell32) 587 ложных функций. Таблицы остаются фактом образа
    /// ([`crate::Image::seed_entries`]); обнаружение их началами не сеет.
    #[must_use]
    pub fn starts_a_function(self) -> bool {
        !matches!(
            self,
            SeedKind::GuardEhContinuation
                | SeedKind::GuardLongJumpTarget
                | SeedKind::CxxSeparatedSegment
        )
    }

    /// Семя этого рода — эвристика, а не таблица загрузчика (ANA-5):
    /// слот таблицы указателей (`rdex::pointer_tables` узнаёт форму, но не
    /// гарантирует, что каждый слот — начало функции) и `Other` (будущие
    /// варианты rdex), начало региона папки дампа ([`Self::RegionStart`]).
    /// Discovery пропускает такое семя только через
    /// `looks_like_code` и `sane_function`
    /// (`vect_analysis::discover_functions_checked`). Таблицы загрузчика
    /// (TLS, GuardCF, SafeSEH, scope-таблицы UNWIND_INFO) — доверенные.
    #[must_use]
    pub fn needs_code_check(self) -> bool {
        matches!(self, SeedKind::PointerTable | SeedKind::RegionStart | SeedKind::Other)
    }
}

/// Слить семена таблиц загрузчика (`seeds`, по возрастанию адреса, без
/// дублей) с семенами таблиц указателей (`pointer`, так же). Адрес, который
/// есть в обоих, остаётся за `seeds`: GuardCf / TlsCallback / SeHandler
/// специфичнее, чем «просто слот таблицы».
///
/// IMG-4: раньше дубль искался `binary_search` по вектору, в который тут же
/// дописывались элементы — отсортированным он уже не был, и поиск мог и
/// пропустить дубль, и потерять слот. Теперь поиск — по исходному срезу.
pub(crate) fn merge_seeds(seeds: Vec<SeedEntry>, pointer: Vec<SeedEntry>) -> Vec<SeedEntry> {
    let extra: Vec<SeedEntry> = pointer
        .into_iter()
        .filter(|p| seeds.binary_search_by_key(&p.addr, |s| s.addr).is_err())
        .collect();
    let mut merged = seeds;
    merged.extend(extra);
    merged.sort_by_key(|s| s.addr);
    merged.dedup_by_key(|s| s.addr);
    merged
}

/// Одно семя: адрес по базе образа и его источник.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedEntry {
    pub addr: u64,
    pub kind: SeedKind,
}

/// Фраза строки «читатель семян отказал целиком»: по ней
/// `vect_db::diagnostic_level` даёт уровень Error и строке без кода, и
/// строке, чей код реестр знает и как `Degraded`.
pub const SEEDS_REFUSED: &str = "seeds refused";

/// Семена образа + причины отказа rdex-читателей директорий. По
/// возрастанию адреса, без дублей по `addr`.
///
/// Три источника семян:
///   1. `entry_points_with_diagnostics` — TLS-callbacks, GuardCF,
///      GuardEHContinuation, GuardLongJumpTarget, SafeSEH.
///   2. `scope_seeds` — `__except` filters и `__finally` handlers из
///      UNWIND_INFO scope-tables (Remu wave 6, VectRE request 10a).
///      Без этого 7 dangling функций на vectre.exe (SEH scope handlers,
///      которых обход от вызовов не находит).
///   3. `cxx_seeds` — C++ EH funclets (`__CxxFrameHandler3/4` catch и
///      unwind actions; wave 6 task 3, VectRE item 10b).
///
/// `HandlerNames` строится один раз на образ (`resolve` каждого scope-
/// table вызывает его через closure). Отказ любого из трёх источников и
/// предупреждения rdex (`Degraded`: `PE0031`, `PE0032` «покрытие
/// C++-обработчиков неизвестно» и др.) — своя строка поля `refused`
/// каждое: уровень показа берётся из кода строки по реестру rdex
/// (`vect_db::diagnostic_level`) — `Degraded` предупреждение, `Refused`
/// отказ (Q1, владелец 2026-12-02), отказ читателя целиком —
/// [`SEEDS_REFUSED`].
///
/// R8: scope- и C++-семена идут через `_with`-двери rdex с пробой `cancel`;
/// поднятая проба — [`Cancelled`], без частичного списка. Таблицы
/// загрузчика (`entry_points_with_diagnostics`) двери с отменой не имеют —
/// они короткие; проба спрашивается сразу после них.
pub(crate) fn seeds_of_pe(
    parsed: &ParsedImage<'_>,
    dirs: &PeDirectories,
    cancel: &Cancel,
) -> Result<Read<SeedEntry>, Cancelled> {
    let pe = parsed.image();
    let mut items: Vec<SeedEntry> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    // 1) Loader tables (TLS, Guard*, SafeSEH).
    match entry_points_with_diagnostics(pe) {
        Ok((seeds, diagnostics)) => {
            append_seeds(&mut items, seeds);
            append_diagnostic_lines(&mut lines, &diagnostics);
        }
        Err(e) => lines.push(format!("loader table {SEEDS_REFUSED}: {e:#}")),
    }
    cancel.check()?;
    // 2) Scope handlers + 3) C++ funclets. Оба resolver'а идут через
    // одну и ту же `HandlerNames`: imports/exports читаются по разу.
    // Отказ читателя импортов/экспортов — просто короткая строка в
    // refused и пропуск обоих scope/cxx (они без имён отличают меньше
    // handler-shapes → больше PE0018/PE0030 нот, но seed'ы всё равно
    // валидны структурно).
    //
    // IMG-5: директории — уже прочитанные `open_pe` (`PeDirectories`).
    // IMG-3: имена обработчикам дают и отложенные импорты (delay-load IAT):
    // `__except`-фильтр, зовущий delay-load API через свой слот, иначе
    // остаётся безымянным. Отказ читателя отложенных импортов не отменяет
    // обычные — их имён хватает на остальное.
    let imports = match &dirs.imports {
        Ok((v, _notes)) => {
            let mut all = v.clone();
            if let Ok((delay, _)) = &dirs.delay_imports {
                all.extend(delay.iter().cloned());
            }
            Some(all)
        }
        Err(e) => {
            lines.push(format!("scope and C++ {SEEDS_REFUSED}: import directory: {e}"));
            None
        }
    };
    let exports = match &dirs.exports {
        Ok(v) => Some(v),
        Err(e) => {
            lines.push(format!("scope and C++ {SEEDS_REFUSED}: export directory: {e}"));
            None
        }
    };
    // Scope/cxx seeds оба входят через exception directory. Если её
    // здесь нет или она уже отказала (bounds_of_pe добавил свою
    // строку), молча пропускаем — иначе дублируем ту же ошибку трижды
    // (bounds, scope, cxx) на тестовых PE-фикстурах без валидной
    // директории (pdata_test / exports_test / relocs_test).
    let have_pdata = matches!(&dirs.pdata, Ok(v) if !v.is_empty());
    if have_pdata && let (Some(imports), Some(exports)) = (imports, exports) {
        let names = HandlerNames::new(pe, &imports, exports);
        let resolve = |va: u64| names.resolve(va);
        // Одна запись .pdata с битым UNWIND_INFO — отказ читателя целиком:
        // ни одного funclet-а всего образа этого рода. Прочее (границы,
        // семена обхода) остаётся, но потеря — строкой: без неё образ
        // выглядел бы прочитанным полностью (SYNC-FIX).
        let options = cancel.read_options();
        match scope_seeds_from_parsed_with(parsed, &resolve, &options) {
            Ok((seeds, diagnostics)) => {
                append_seeds(&mut items, seeds);
                append_diagnostic_lines(&mut lines, &diagnostics);
            }
            Err(e) if is_cancelled(&e) => return Err(Cancelled),
            Err(e) => lines.push(format!("scope {SEEDS_REFUSED}: {e:#}")),
        }
        match cxx_seeds_from_parsed_with(parsed, &resolve, &options) {
            Ok((seeds, diagnostics)) => {
                append_seeds(&mut items, seeds);
                append_diagnostic_lines(&mut lines, &diagnostics);
            }
            Err(e) if is_cancelled(&e) => return Err(Cancelled),
            Err(e) => lines.push(format!("C++ {SEEDS_REFUSED}: {e:#}")),
        }
    }
    // Стабильная сортировка (IMG-4): из семян с одним адресом остаётся
    // первое по порядку источников — таблицы загрузчика, затем scope,
    // затем C++ funclets, — а не какое придётся.
    items.sort_by_key(|s| s.addr);
    items.dedup_by_key(|s| s.addr);
    Ok(Read { items, refused: lines })
}

/// Push each rdex [`Seed`] into `items` as a [`SeedEntry`], mapping
/// `EntryKind` → `SeedKind`. Non-code kinds and duplicates by (va,kind)
/// that rdex may still emit are dropped silently — rdex already dedupes
/// its own output, so this is defensive.
fn append_seeds(items: &mut Vec<SeedEntry>, seeds: Vec<Seed>) {
    for s in seeds {
        let Some(kind) = seed_kind_of(s.kind) else { continue };
        items.push(SeedEntry { addr: s.va, kind });
    }
}

fn seed_kind_of(kind: EntryKind) -> Option<SeedKind> {
    Some(match kind {
        EntryKind::TlsCallback => SeedKind::TlsCallback,
        EntryKind::GuardCfFunction { .. } => SeedKind::GuardCf,
        EntryKind::GuardEhContinuation => SeedKind::GuardEhContinuation,
        EntryKind::GuardLongJumpTarget => SeedKind::GuardLongJumpTarget,
        EntryKind::SeHandler => SeedKind::SeHandler,
        EntryKind::ScopeFilter => SeedKind::ScopeFilter,
        EntryKind::ScopeHandler => SeedKind::ScopeHandler,
        EntryKind::CxxFunclet { kind: CxxFuncletKind::SeparatedSegment } => {
            SeedKind::CxxSeparatedSegment
        }
        // EntryPoint/DllMain/Export уже сеются через
        // `image.entry_point()` и `image.exports_slice()`; IAT-slot — данные,
        // не код.
        EntryKind::EntryPoint
        | EntryKind::DllMain
        | EntryKind::Export { .. }
        | EntryKind::GuardAddressTakenIatEntry => return None,
        // CxxFunclet и любые новые `#[non_exhaustive]` варианты, где
        // rdex говорит `is_code()`: пусть будет `Other`, discovery
        // отфильтрует по looks_like_code + sane_function
        // (`SeedKind::needs_code_check`).
        other if other.is_code() => SeedKind::Other,
        _ => return None,
    })
}

/// Строки диагностики читателя семян rdex, дословно (`PE0032: …`): код в
/// начале строки — по нему `vect_db::diagnostic_level` берёт уровень из
/// реестра rdex. `Degraded` (`PE0032` — обработчик без имени и узнаваемой
/// формы, покрытие C++-funclet-ов неизвестно) — предупреждение: семена
/// прочитаны, но не все; `Refused` — отказ. `Note` — телеметрия
/// (PE0064-scan-summary и пр.); её не поднимаем, чтобы не спамить баннер
/// каждого образа.
fn append_diagnostic_lines(lines: &mut Vec<String>, diagnostics: &Diagnostics) {
    for entry in &diagnostics.entries {
        if matches!(entry.severity, Severity::Note) {
            continue;
        }
        lines.push(entry.to_string());
    }
}

/// Семена из таблиц указателей (`rdex::pointer_tables`): каждый slot
/// vtable-подобной таблицы (MsvcVTable / ItaniumVTable / RustVTable /
/// ComVTable) или `FnSlice` идёт как `SeedKind::PointerTable` — там slot
/// это метод/callback, всегда начало функции. `JumpTable` (slots — цели
/// внутри своей функции), `Vtt` (данные) и `Unknown` (rdex сама
/// сомневается) сюда не попадают: seed внутрь чужой функции роняет
/// corpus_gate с «invented function» (проверено на lua-x64-O2, 300+
/// таких кандидатов из jump-таблиц). Что сказала rdex — строки `refused`,
/// как у [`seeds_of_pe`]. Не x86/x64 — пусто без ошибки (rdex сам вернёт
/// `PointerTablesError::UnsupportedMachine`, а нам того же значения
/// ноль лишних сит).
///
/// Дедуп по адресу делает вызывающий (`open_pe` сливает и сортирует все
/// семена в один вектор).
///
/// R8: самая долгая дверь открытия PE (0,7 с на mshtml.dll, 11 с на
/// msedge.dll по замеру rdex) — `pointer_tables_from_parsed_with` с пробой
/// `cancel`; отмена — [`Cancelled`], не пустой список.
///
/// R13: таблица `.pdata` идёт в rdex целиком, перекрытые записи тоже. rdex
/// декодирует байт один раз на единицу раскрутки и ограничивает работу
/// размером образа (`MAX_DECODE_BYTES_PER_IMAGE_BYTE`); перекрытие он
/// называет сам — `PE0068` (вложенная запись или частичное перекрытие,
/// правило `RtlLookupFunctionEntry`). Прежний фильтр VectRE
/// (`disjoint_functions`, отбрасывал перекрытые записи) и его строка
/// диагностики удалены.
pub(crate) fn pointer_table_seeds_of_pe(
    parsed: &ParsedImage<'_>,
    dirs: &PeDirectories,
    cancel: &Cancel,
) -> Result<Read<SeedEntry>, Cancelled> {
    // `pointer_tables` требует список функций (`.pdata`) для sanity: любой
    // slot, попадающий в известную функцию, идёт в seeds как есть; slot
    // между функциями — тоже (это ровно те vtable-методы, что нам нужны).
    let functions = match &dirs.pdata {
        Ok(v) if !v.is_empty() => v,
        // Без `.pdata` (x86, битая директория, или маленький фикстур-PE
        // без exception directory вовсе) — `pointer_tables` без
        // функций-опоры даёт слишком широкие результаты и роняет
        // PE0065 в diagnostics. Тихо пусто.
        _ => return Ok(Read { items: Vec::new(), refused: Vec::new() }),
    };
    let options = cancel.table_options();
    let (tables, diagnostics) =
        match pointer_tables_from_parsed_with(parsed, None, functions, None, &options) {
            Ok(pair) => pair,
            Err(PointerTablesError::Cancelled) => return Err(Cancelled),
            Err(e) => {
                return Ok(Read {
                    items: Vec::new(),
                    refused: vec![format!("pointer table {SEEDS_REFUSED}: {e}")],
                });
            }
        };
    let mut items: Vec<SeedEntry> = Vec::new();
    for t in &tables {
        // Только shape-ы, где каждый slot гарантированно — начало
        // функции (а не jump-target внутри чужой функции и не data).
        //
        // - MsvcVTable / ItaniumVTable / ComVTable / RustVTable — все
        //   слоты это методы, каждый — начало функции.
        // - FnSlice — по определению массив `fn`.
        // - JumpTable — slots это jump-targets, обычно внутрь тела
        //   функции-владельца, не начала функций. CFG recovery в
        //   discovery подхватывает их сам как блоки текущей функции;
        //   если бы мы seed'или их как самостоятельные функции,
        //   corpus_gate падает с сотнями «invented function» (замерено
        //   на lua-x64-O2).
        // - Unknown / Vtt — rdex сама сомневается / это данные.
        let take = matches!(
            t.shape,
            TableShape::MsvcVTable { .. }
                | TableShape::ItaniumVTable { .. }
                | TableShape::ComVTable { .. }
                | TableShape::RustVTable { .. }
                | TableShape::FnSlice { .. }
        );
        if !take {
            continue;
        }
        for &slot in &t.slots {
            if slot != 0 {
                items.push(SeedEntry { addr: slot, kind: SeedKind::PointerTable });
            }
        }
    }
    items.sort_unstable_by_key(|s| s.addr);
    items.dedup_by_key(|s| s.addr);
    // Only `Refused` / `Degraded` diagnostics are user-facing failures;
    // `Note` entries (e.g. `PE0064` — the pointer_tables scan summary,
    // always emitted) are internal telemetry and would otherwise flood
    // Image::diagnostics on every open. We report only the loud ones.
    let refused = fold_repeats(diagnostics.entries.iter().filter(|e| e.severity != Severity::Note));
    Ok(Read { items, refused })
}

/// Находки одного кода — первая дословно, остальные счётом. rdex перечисляет
/// до 64 находок на код и добавляет строку «…and N more … (of M)» с точным
/// итогом ([`is_rdex_tally`]); у враждебной `.pdata` это 64 длинные
/// фразы `PE0068` на одно открытие (40 КБ баннера у fuzz `slow-unit`). Итог
/// rdex сохраняется дословно — число находок видно, текст каждой — в rdex.
/// Порядок — по первой находке кода.
fn fold_repeats<'a>(entries: impl Iterator<Item = &'a Refusal>) -> Vec<String> {
    let mut codes: Vec<(&'static str, Vec<&'a Refusal>)> = Vec::new();
    for e in entries {
        match codes.iter_mut().find(|(code, _)| *code == e.code) {
            Some((_, group)) => group.push(e),
            None => codes.push((e.code, vec![e])),
        }
    }
    let mut out = Vec::new();
    for (code, group) in codes {
        let (tally, found): (Vec<&Refusal>, Vec<&Refusal>) =
            group.into_iter().partition(|e| is_rdex_tally(e));
        if let Some(first) = found.first() {
            out.push(first.to_string());
        }
        if found.len() > 1 {
            out.push(format!("{code}: {} more such finding(s) listed by rdex", found.len() - 1));
        }
        out.extend(tally.iter().map(|e| e.to_string()));
    }
    out
}

/// Строка-итог rdex вместо находок сверх потолка на код
/// (`…and N more <вид> findings under <код> (of M) not listed`).
fn is_rdex_tally(e: &Refusal) -> bool {
    e.message.starts_with("…and ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(code: &'static str, message: &str) -> Refusal {
        Refusal::new(Severity::Degraded, "pdata", message, code)
    }

    /// Повторы одного кода сворачиваются: первая находка дословно, счёт
    /// остальных, итог rdex «…and N more» — как есть; другие коды — в
    /// порядке первого появления.
    #[test]
    fn repeated_findings_of_one_code_fold_into_the_first_and_a_count() {
        let entries = [
            finding("PE0068", "the entry RVA 0x1001..0x1100 lies inside the entry RVA 0x1000"),
            finding("PE0063", "the decode budget is spent"),
            finding("PE0068", "the entry RVA 0x1002..0x1100 lies inside the entry RVA 0x1000"),
            finding("PE0068", "the entry RVA 0x1003..0x1100 lies inside the entry RVA 0x1000"),
            finding(
                "PE0068",
                "…and 999 more pdata overlap findings under PE0068 (of 1002) not listed",
            ),
        ];
        assert_eq!(
            fold_repeats(entries.iter()),
            [
                "PE0068: the entry RVA 0x1001..0x1100 lies inside the entry RVA 0x1000",
                "PE0068: 2 more such finding(s) listed by rdex",
                "PE0068: …and 999 more pdata overlap findings under PE0068 (of 1002) not listed",
                "PE0063: the decode budget is spent",
            ]
        );
        assert!(fold_repeats(std::iter::empty()).is_empty());
    }

    /// Q1 (владелец 2026-12-02): `PE0032` — `Degraded`, строка дословно с
    /// кодом впереди (уровень warn по реестру rdex), не отказ; `Note`
    /// не поднимается.
    #[test]
    fn degraded_handler_coverage_is_a_coded_line_and_notes_stay_quiet() {
        let mut diagnostics = Diagnostics::new();
        diagnostics.push(Refusal::new(Severity::Note, "pdata", "scan summary", "PE0064"));
        diagnostics.push(Refusal::new(
            Severity::Degraded,
            "C++ handlers",
            "2 handler(s) of 5 function(s) not classified",
            "PE0032",
        ));
        let mut lines = Vec::new();
        append_diagnostic_lines(&mut lines, &diagnostics);
        assert_eq!(lines, ["PE0032: 2 handler(s) of 5 function(s) not classified"]);
    }

    #[test]
    fn seed_entry_is_copy_and_small() {
        fn is_copy<T: Copy>() {}
        is_copy::<SeedEntry>();
        assert!(std::mem::size_of::<SeedEntry>() <= 16);
    }

    /// Регрессия для интеграции с rdex T6b (`pointer_tables`): на
    /// корпусном `fptr-x64-Od.exe` — единственный образец корпуса, чьи
    /// исходники специально содержат таблицы `fn` — pointer_tables_seeds_of_pe
    /// не отказывает и находит хотя бы одну функцию среди slot'ов
    /// vtable / FnSlice. Все возвращённые адреса лежат в исполняемой
    /// секции образа: если хотя бы один promoted в data — регрессия
    /// shape-фильтра из commit'а с JumpTable exclusion.
    ///
    /// `fptr-x64-Od.exe` не собран — пропуск через `test_input` (в строгом
    /// режиме xtask — падение), как у остальных corpus-тестов crate'а.
    #[test]
    fn pointer_table_seeds_are_all_executable_on_fptr_x64_od() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/build/fptr-x64-Od.exe");
        if !crate::test_input::present(&corpus) {
            return;
        }
        let bytes = std::fs::read(&corpus).expect("read fptr-x64-Od.exe");
        let pe = rdex::facts::PeImage::load(&bytes).expect("parse PE");
        let dirs = PeDirectories::read(&pe);
        let read = pointer_table_seeds_of_pe(&dirs.parsed(&pe), &dirs, &Cancel::none())
            .expect("no probe, no cancel");
        assert!(
            read.refused.is_empty(),
            "pointer_table_seeds refused on fptr-x64-Od: {:?}",
            read.refused
        );
        assert!(
            !read.items.is_empty(),
            "fptr-x64-Od has no pointer-table slots — did rdex integration regress?"
        );
        // Каждый slot должен попадать в **исполняемую** секцию: наши
        // shape-фильтры сознательно отсеивают JumpTable/Vtt/Unknown,
        // чтобы data-slot не попал в seeds. Проверяем через PeImage.
        use crate::pe::Image;
        let image = Image::open(&bytes).expect("open");
        for s in &read.items {
            assert_eq!(s.kind, SeedKind::PointerTable, "wrong kind on {:#x}", s.addr);
            assert!(
                image.is_executable(s.addr),
                "slot {:#x} lands in data — vtable/FnSlice shape filter regressed",
                s.addr
            );
        }
    }
}
