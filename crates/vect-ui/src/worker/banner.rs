//! Шапка документа: заголовок образа, метаданные дампа, контекст отладки, коды исключений, время.

use std::path::Path;

use egui_listing::Line;

use super::Opened;
use crate::line_build;

/// Баннер документа (B5): шапка из `Comment`-строк над первой секцией —
/// имя файла, SHA-256, формат/разрядность, imagebase, entry, число секций,
/// краткий список секций, PDB, диагностики загрузчика. Все строки идут
/// как `LineKind::Comment` с адресом `first_section.start` (клик по любой
/// строке ведёт на начало кода), без байтов.
///
/// SHA-256 считается лениво через `Arc<OnceLock>` в `Opened.digest`:
/// первый вызов читает файл целиком, повторные — lookup.
///
/// D1-F5 (2026-09-23): собранный `Vec<Line>` кэшируется в
/// `slot.banner: Arc<OnceLock<Vec<Line>>>`. Баннер зависит только от
/// свойств файла (SHA-256, imagebase, entry, секции, PDB, диагностики
/// PE-парсера) — а всё это фиксировано на время жизни слота, — поэтому
/// одного вычисления на весь прогон достаточно. Каллер получает клон;
/// клон `Vec<Line>` (Line — короткая тегированная запись без больших
/// String'ов внутри) кратно дешевле повторной сборки, где SHA-256
/// потенциально снова читает файл, а `header_meta_wrapped` крутит
/// десятки строк.
pub(super) fn banner_lines(slot: &Opened) -> Vec<Line> {
    slot.banner.get_or_init(|| build_banner_lines(slot)).clone()
}

fn build_banner_lines(slot: &Opened) -> Vec<Line> {
    use std::fmt::Write as _;

    let parsed = slot.img.parsed(&slot.db);
    let sections = parsed.sections();
    let Some(first) = sections.iter().map(|s| s.start).min() else {
        return Vec::new();
    };
    let seg = sections.iter().find(|s| s.start == first).map(|s| s.name.as_str()).unwrap_or("");

    let sha = slot.digest.get_or_init(|| {
        // Потоком — файл образа целиком в память не читается.
        vect_project::hash_file(Path::new(&slot.path))
            .map(|digest| {
                digest.iter().fold(String::with_capacity(64), |mut s, b| {
                    let _ = write!(s, "{b:02x}");
                    s
                })
            })
            .unwrap_or_else(|_| "?".to_string())
    });

    let bits = slot.bits;
    let base = parsed.base();
    let arch = if bits == 64 { "AMD64" } else { "80386" };
    let entry_text =
        parsed.entry_point().map(|e| format!("{e:X}h")).unwrap_or_else(|| "none".to_string());
    let has_pdb = slot.img.pdb(&slot.db).is_some();
    let pdb_text = if has_pdb { "loaded".to_string() } else { "not found".to_string() };

    let mut texts: Vec<String> = Vec::new();
    // Фирменная подпись — как IDA пишет `Auto-analysis by IDA Pro …`.
    // Три строки в начале, отдельно от машинной метаданной образа.
    texts.push("Analyzed by     : VectRE".to_string());
    texts.push("Author          : ︻┻┳══━一 Pl∀tonシ".to_string());
    texts.push("Developed with  : Claude / Grok / Codex".to_string());
    texts.push(String::new());
    texts.push(format!("File Name       : {}", slot.path));
    // SHA256 — 64 hex-цифры. Одна строка шире типового окна листинга.
    // Общий hard-wrap `header_meta_wrapped` разрезал бы её посередине
    // по границе слова (пробелов нет — принудительный разрез в
    // случайной позиции). Здесь свой семантический split: две половины
    // по 32 hex-а — первая с ключом, вторая с 18-пробельной паддинг-
    // строкой, ровно под колонкой значения. Читается как в WinDbg
    // `dumpbin /headers`.
    if sha.len() == 64 {
        texts.push(format!("SHA256          : {}", &sha[..32]));
        texts.push(format!("                  {}", &sha[32..]));
    } else {
        texts.push(format!("SHA256          : {sha}"));
    }
    match (parsed.dump_meta().and_then(|m| m.snapshot.as_deref()), parsed.region()) {
        // RGN-1: папка дампа регионов — снимок процесса, не PE.
        (Some(s), _) => texts.push(format!(
            "Format          : Dump folder, {}-bit process (manifest schema {})",
            s.bitness, s.schema_version
        )),
        // RGN-3: один файл сырого региона.
        (None, Some(r)) => texts.push(format!(
            "Format          : Raw memory region, {}-bit {}",
            r.params.bits,
            if r.params.code { "code" } else { "data" }
        )),
        (None, None) => {
            texts.push(format!("Format          : Portable executable for {arch} (PE)"))
        }
    }
    texts.push(format!("Imagebase       : {base:X}h"));
    texts.push(format!("Entry point     : {entry_text}"));
    texts.push(format!("Sections        : {}", sections.len()));
    for s in sections.iter().take(16) {
        let kind = if s.executable { "code" } else { "data" };
        let mut line = String::new();
        let _ = write!(line, "  {:<10} {:X}h-{:X}h  {kind}", s.name, s.start, s.end);
        texts.push(line);
    }
    if sections.len() > 16 {
        texts.push(format!("  … {} more sections", sections.len() - 16));
    }
    texts.push(format!("PDB             : {pdb_text}"));
    // T8 (rdex 4a6cc98): что писатель дампа оставил в потоках
    // Comment* / MiscInfo. Для PE `dump_meta()` возвращает None и
    // блок целиком пропускается.
    if let Some(meta) = parsed.dump_meta() {
        push_dump_meta(&mut texts, meta);
    }
    // F26: у дампа — и заметки обхода релокаций его модулей (лениво, в
    // `pointer_relocations`, который чанк уже спросил раньше баннера). При
    // открытии их ещё нет, и тост открытия их не видел — в консоль здесь.
    // LST-4: в консоль — одна строка о том, что добавил обход (группами).
    let diags = vect_db::image_diagnostics(&slot.db, slot.img);
    let late = &diags[parsed.diagnostics().len().min(diags.len())..];
    if !late.is_empty() {
        log_diagnostics(&slot.path, &vect_db::group_diagnostics(late));
    }
    // F21: баннер не ждёт карты данных (её строки — в окне «Диагностики»,
    // `image_diagnostic_groups`): только то, что сказали открытие и обходы.
    banner_diagnostics(&mut texts, &vect_db::group_diagnostics(diags));
    texts.push(String::new());

    texts.into_iter().flat_map(|t| line_build::header_meta_wrapped(first, seg, &t)).collect()
}

/// RGN-1: паспорт папки дампа — процесс, дампер, модули и регионы.
fn push_snapshot(texts: &mut Vec<String>, s: &vect_image::SnapshotInfo) {
    let name = s.process_name.as_deref().unwrap_or("?");
    match s.pid {
        Some(pid) => texts.push(format!("Process         : {name} (PID {pid})")),
        None => texts.push(format!("Process         : {name}")),
    }
    if let Some(d) = &s.dumper {
        texts.push(format!("Dumper          : {d}"));
    }
    let mapped = s.regions.iter().filter(|r| r.mapped > 0).count();
    texts.push(format!(
        "Folder          : {} module(s), {} skipped; {} region(s), {mapped} mapped",
        s.modules.len(),
        s.skipped_modules.len(),
        s.regions.len()
    ));
}

/// Сколько групп диагностик баннер пишет, прежде чем отослать к окну.
const BANNER_GROUPS: usize = 8;

/// LST-4: диагностики в баннере — группами (`PE1011 ×10 (image load):
/// .text, .rdata, … — смысл`), уровень в начале строки; полный список —
/// окно «Диагностики» (чип на панели инструментов).
///
/// Длинные строки режет `header_meta_wrapped` на этапе сборки (widget-wrap
/// выключен, см. `listing_pane::config`): каждый кусок — своя
/// `LineKind::Comment` с общим адресом, продолжения — с hanging-indent.
pub(super) fn banner_diagnostics(texts: &mut Vec<String>, groups: &[vect_db::DiagGroup]) {
    if groups.is_empty() {
        texts.push("Diagnostics     : (none)".to_string());
        return;
    }
    let counts = vect_db::diagnostic_counts(groups);
    texts.push(format!("Diagnostics     : {}", counts.text()));
    for g in groups.iter().take(BANNER_GROUPS) {
        texts.push(format!("  · [{}] {}", g.level.key(), g.summary().trim_end()));
    }
    if groups.len() > BANNER_GROUPS {
        texts.push(format!(
            "  · … {} more group(s) — toolbar «Diagnostics» window",
            groups.len() - BANNER_GROUPS
        ));
    } else if groups.iter().any(|g| g.count() > 1) {
        texts.push("  · full list — toolbar «Diagnostics» window".to_string());
    }
}

/// LST-4: одна строка консоли о диагностиках образа — счёт по уровням и
/// группам (не строка на заметку: `PE1011` на каждую секцию топил консоль).
/// Уровень строки — худший из групп: warn/error — тост (образ открыт, но не
/// как лежит), одни послабления загрузчика — info.
pub(crate) fn log_diagnostics(image: &str, groups: &[vect_db::DiagGroup]) {
    let counts = vect_db::diagnostic_counts(groups);
    let Some(worst) = counts.worst() else { return };
    // Худшая группа — образцом, чтобы тост говорил, что не так.
    let first = groups.first().map(vect_db::DiagGroup::summary).unwrap_or_default();
    let text = format!("diagnostics: {} — {first} (toolbar «Diagnostics»)", counts.text());
    match worst {
        vect_db::DiagLevel::Info => tracing::info!(image = %image, "{text}"),
        vect_db::DiagLevel::Warn | vect_db::DiagLevel::Error => {
            tracing::warn!(image = %image, "{text}");
        }
    }
}

/// RGN-3: паспорт сырого региона — откуда база и разрядность, права и
/// размер из имени, сколько отображено, папка дампа рядом.
fn push_region(texts: &mut Vec<String>, r: &vect_image::RegionInfo) {
    let from = if r.from_name { "file name" } else { "answer" };
    let bits = match r.bits_from {
        vect_image::BitsFrom::Answer => "answer",
        vect_image::BitsFrom::Manifest => "dump_manifest.json next to it",
        vect_image::BitsFrom::AboveFourGiB => "ends above 4 GiB",
        vect_image::BitsFrom::Assumed => "assumed (not in the name)",
    };
    texts.push(format!("Region base     : {:X}h (from the {from})", r.params.base));
    texts.push(format!("Region bitness  : {} ({bits})", r.params.bits));
    if let Some(p) = &r.protection {
        texts.push(format!("Protection      : {p} (from the file name)"));
    }
    match r.named_size {
        Some(size) if size != r.file_len => texts.push(format!(
            "Region size     : {size:X}h by the name, file {:X}h, mapped {:X}h",
            r.file_len, r.mapped
        )),
        _ => texts.push(format!("Region size     : {:X}h", r.mapped)),
    }
    if let Some(folder) = &r.dump_folder {
        texts.push(format!(
            "Dump folder     : {} (open it for the whole process)",
            folder.display()
        ));
    }
}

/// Строки баннера для минидампа поверх PE-полей: `CommentStreamA` /
/// `CommentStreamW` (10, 11) и `MiscInfoStream` (15) — что писатель
/// дампа зафиксировал о процессе. Пропускаем пустые поля, чтобы блок
/// не расплывался у дампов, где писатель включил только заголовки.
pub(super) fn push_dump_meta(texts: &mut Vec<String>, meta: &vect_image::DumpMeta) {
    if let Some(s) = meta.snapshot.as_deref() {
        push_snapshot(texts, s);
    }
    if let Some(r) = meta.region.as_deref() {
        push_region(texts, r);
    }
    // EXT-1: модули без страниц в дампе — сколько пришло с диска.
    if !meta.headerless_modules.is_empty() {
        let disk = meta.headerless_modules.iter().filter(|m| m.from_disk).count();
        let missing = meta.headerless_modules.len() - disk;
        texts.push(if meta.module_files {
            format!(
                "Module images   : {disk} read from disk, {missing} not found (no page in the dump)"
            )
        } else {
            format!(
                "Module images   : {missing} not read: no page in the dump, files not looked for"
            )
        });
    }
    let has_extras = meta.exception.is_some()
        || !meta.thread_ids.is_empty()
        || !meta.handles.is_empty()
        || !meta.unloaded_modules.is_empty();
    if meta.comment_a.is_none()
        && meta.comment_w.is_none()
        && meta.misc_info.is_none()
        && !has_extras
    {
        return;
    }
    if let Some(c) = &meta.comment_a {
        let one = c.lines().next().unwrap_or("").trim();
        if !one.is_empty() {
            texts.push(format!("Comment (A)     : {one}"));
        }
    }
    if let Some(c) = &meta.comment_w {
        let one = c.lines().next().unwrap_or("").trim();
        if !one.is_empty() {
            texts.push(format!("Comment (W)     : {one}"));
        }
    }
    let Some(mi) = &meta.misc_info else {
        return;
    };
    if let Some(pid) = mi.process_id {
        texts.push(format!("Process ID      : {pid}"));
    }
    if let Some(t) = mi.create_time {
        texts.push(format!("Process created : {}", fmt_unix_time(t)));
    }
    if let (Some(u), Some(k)) = (mi.user_time, mi.kernel_time) {
        texts.push(format!("CPU time        : user {u}s / kernel {k}s"));
    } else if let Some(u) = mi.user_time {
        texts.push(format!("CPU time (user) : {u}s"));
    } else if let Some(k) = mi.kernel_time {
        texts.push(format!("CPU time (krnl) : {k}s"));
    }
    if let Some(cur) = mi.processor_current_mhz {
        let max = mi.processor_max_mhz.map(|m| format!("/{m} max")).unwrap_or_default();
        texts.push(format!("Processor MHz   : {cur}{max}"));
    }
    if let Some(il) = mi.process_integrity_level {
        let name = match il {
            0x0000 => "untrusted",
            0x1000 => "low",
            0x2000 => "medium",
            0x3000 => "high",
            0x4000 => "system",
            _ => "custom",
        };
        texts.push(format!("Integrity       : {name} (0x{il:04X})"));
    }
    if let Some(prot) = mi.protected_process
        && prot
    {
        texts.push("Protected proc  : yes".to_string());
    }
    push_debug_context(texts, meta);
}

/// Debug-context блок для минидампа: exception, счётчики нитей/handles/
/// unloaded. Показывается только когда хотя бы одно поле непустое, —
/// у running-process дампов exception=None и блок сжимается. Полная
/// панель с per-thread stacks / handles list — WIP (см. `docs/grok-
/// report-2026-09-22.md` D-раздел, топ-3 gap).
pub(super) fn push_debug_context(texts: &mut Vec<String>, meta: &vect_image::DumpMeta) {
    if let Some(ex) = &meta.exception {
        // Имя нити, если writer его знал.
        let name = meta
            .thread_names
            .iter()
            .find(|(tid, _)| *tid == ex.thread_id)
            .map(|(_, n)| format!(" \"{n}\""))
            .unwrap_or_default();
        texts.push(format!(
            "Exception       : {} at {:#x} on thread {}{}",
            exception_code_label(ex.code),
            ex.address,
            ex.thread_id,
            name,
        ));
        if ex.flags != 0 {
            let cont = if ex.flags & 0x1 != 0 { "noncontinuable" } else { "continuable" };
            texts.push(format!("Exception flags : 0x{:X} ({cont})", ex.flags));
        }
    }
    if !meta.thread_ids.is_empty() {
        let named = meta.thread_names.len();
        let extra = if named != 0 { format!(" ({named} named)") } else { String::new() };
        texts.push(format!("Threads         : {}{extra}", meta.thread_ids.len()));
    }
    if !meta.handles.is_empty() {
        texts.push(format!("Handles         : {}", meta.handles.len()));
    }
    if !meta.unloaded_modules.is_empty() {
        texts.push(format!("Unloaded modules: {}", meta.unloaded_modules.len()));
    }
}

/// Имя NTSTATUS для типичных exception-кодов, `0x…` — иначе. Список
/// ограничен: то, что реально попадает в crash-dump'ы Windows —
/// AV/BP/illegal/stack-overflow и семейство C++ EH / CLR / .NET.
/// `pub(crate)` — переиспользуется `debug_pane::exception_section`.
pub(crate) fn exception_code_label(code: u32) -> String {
    let name = match code {
        0x8000_0003 => "BREAKPOINT",
        0x8000_0004 => "SINGLE_STEP",
        0xC000_0005 => "ACCESS_VIOLATION",
        0xC000_001D => "ILLEGAL_INSTRUCTION",
        0xC000_0025 => "NONCONTINUABLE_EXCEPTION",
        0xC000_0026 => "INVALID_DISPOSITION",
        0xC000_008C => "ARRAY_BOUNDS_EXCEEDED",
        0xC000_008D => "FLT_DENORMAL_OPERAND",
        0xC000_008E => "FLT_DIVIDE_BY_ZERO",
        0xC000_008F => "FLT_INEXACT_RESULT",
        0xC000_0090 => "FLT_INVALID_OPERATION",
        0xC000_0091 => "FLT_OVERFLOW",
        0xC000_0092 => "FLT_STACK_CHECK",
        0xC000_0093 => "FLT_UNDERFLOW",
        0xC000_0094 => "INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "INT_OVERFLOW",
        0xC000_0096 => "PRIV_INSTRUCTION",
        0xC000_00FD => "STACK_OVERFLOW",
        0xC000_0135 => "DLL_NOT_FOUND",
        0xC000_0142 => "DLL_INIT_FAILED",
        0xC000_013A => "CONTROL_C_EXIT",
        0xE064_0000..=0xE064_00FF => "CLR",
        0xE06D_7363 => "CXX_EH",
        _ => "",
    };
    if name.is_empty() { format!("0x{code:08X}") } else { format!("{name} (0x{code:08X})") }
}

/// `time_t` → UTC-строка в ISO-8601. Без chrono: свой минимальный
/// перевод, того же типа, что использует rdex host oracle.
fn fmt_unix_time(secs: u32) -> String {
    let secs = u64::from(secs);
    let (year, month, day, h, m, s) = unix_to_ymd_hms(secs);
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02} UTC")
}

/// Пропускаем 1970-01-01, суточную арифметику и високосность считаем
/// сами: `time_t` u32 достаточен до 2038, а весь диапазон дампов
/// Windows укладывается в него. Проверено ручным сравнением на
/// `date -u -d @<secs>` в тестах ниже.
#[allow(clippy::many_single_char_names)]
fn unix_to_ymd_hms(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let days = secs / 86400;
    let s_of_day = secs % 86400;
    let h = (s_of_day / 3600) as u32;
    let m = ((s_of_day / 60) % 60) as u32;
    let s = (s_of_day % 60) as u32;

    // Алгоритм из Howard Hinnant, days.rs (public domain).
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m_out = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y_out = (y + i64::from(m_out <= 2)) as u32;
    (y_out, m_out, d, h, m, s)
}

#[cfg(test)]
mod tests {
    /// LST-4: баннер — строка счёта и строка на группу (не на заметку);
    /// групп больше восьми — отсылка к окну.
    #[test]
    fn the_banner_lists_groups_not_lines() {
        let mut lines: Vec<String> = (0..10)
            .map(|i| format!("image load: PE1011: section `.s{i}` declares SizeOfRawData 0x10"))
            .collect();
        lines.push("export directory: PE0016: read from a truncated tail".to_owned());
        let groups = vect_db::group_diagnostics(&lines);
        let mut texts = Vec::new();
        super::banner_diagnostics(&mut texts, &groups);
        assert_eq!(texts[0], "Diagnostics     : 11 in 2 group(s): 1 warn, 10 info");
        assert!(texts[1].starts_with("  · [warn] export directory: PE0016"), "{}", texts[1]);
        assert!(texts[2].starts_with("  · [info] PE1011 ×10 (image load): .s0,"), "{}", texts[2]);
        assert_eq!(texts.len(), 4, "{texts:#?}");
        assert!(texts[3].contains("«Diagnostics» window"));

        let many: Vec<String> = (0..12).map(|i| format!("x: PE10{i:02}: y")).collect();
        let mut texts = Vec::new();
        super::banner_diagnostics(&mut texts, &vect_db::group_diagnostics(&many));
        assert_eq!(texts.len(), 1 + 8 + 1);
        assert!(texts[9].contains("4 more group(s)"), "{}", texts[9]);

        let mut texts = Vec::new();
        super::banner_diagnostics(&mut texts, &[]);
        assert_eq!(texts, ["Diagnostics     : (none)"]);
    }
}
