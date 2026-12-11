//! Модули дампа без страницы заголовков: образ с диска и строки о нём (EXT-1).

use rdex::facts::{DiskImageOutcome, DiskImageRefusal, ProcessSnapshot};

use super::*;

/// EXT-1: модули без захваченной страницы заголовков получают образ с диска
/// (см. модуль). Снимок rdex ставится, только если такой модуль есть;
/// каждый такой модуль — куски, которые снимок отдаёт с диска, секциями
/// модуля (по правам своей секции файла, без права записи — «только
/// чтение»: под `IMAGE_STATIC` это байты файла вне диапазонов загрузчика).
/// Проба `cancel` — между модулями (загрузка образа с диска — чтение
/// файла). Снимок, от которого rdex отказался (модули перекрываются, …),
/// образов с диска не даёт: у каждого такого модуля — строка с отказом,
/// старого вида в запасе нет.
pub(super) fn with_disk_images(
    dump: &mut DumpImage,
    sections: &mut Vec<Section>,
    modules: &[Module],
    loader: &MinidumpLoader<'static>,
    module_files: bool,
    cancel: &Cancel,
) -> Result<Vec<HeaderlessModule>, Cancelled> {
    let mut headerless: Vec<&Module> =
        modules.iter().filter(|m| mapped_headers(&*dump.memory, m.base).is_err()).collect();
    if headerless.is_empty() {
        return Ok(Vec::new());
    }
    if !module_files {
        headerless.sort_by_key(|m| m.base);
        headerless.dedup_by_key(|m| m.base);
        return Ok(headerless.into_iter().map(|m| HeaderlessModule::of(m, false)).collect());
    }
    // Враждебный список модулей может поставить два модуля на одну базу.
    // Снимок rdex держит на базу один модуль — первый в порядке списка (R27,
    // fix round 1) — и ищет файл только для него; так и здесь: устойчивая
    // сортировка по базе, первый остаётся, о каждом следующем — строка, а не
    // чужой ответ поиска под его именем и не второй набор секций.
    headerless.sort_by_key(|m| m.base);
    let mut kept: Vec<&Module> = Vec::with_capacity(headerless.len());
    for m in headerless {
        match kept.last() {
            Some(first) if first.base == m.base => dump.no_disk_image.push(format!(
                "module image of {} at {:#x} not read from disk: the dump lists {} at the same \
                 base first, and only that module's file was searched",
                file_name_of(&m.name),
                m.base,
                first.name
            )),
            _ => kept.push(m),
        }
    }
    let headerless = kept;
    let snapshot = match loader.snapshot(loader.disk_images()) {
        Ok(snapshot) => snapshot,
        Err(refusal) => {
            for m in &headerless {
                dump.no_disk_image.push(format!(
                    "module image of {} at {:#x} not read from disk: rdex refused the dump's \
                     process snapshot ({refusal})",
                    file_name_of(&m.name),
                    m.base
                ));
            }
            dump.no_disk_image.sort();
            return Ok(headerless.into_iter().map(|m| HeaderlessModule::of(m, false)).collect());
        }
    };
    let view = snapshot.memory(OriginSet::IMAGE_STATIC);
    let _ = dump.process.set(snapshot.clone());
    let mut captured: Vec<(u64, u64)> = sections.iter().map(|s| (s.start, s.end)).collect();
    captured.sort_unstable();
    let mut out = Vec::with_capacity(headerless.len());
    for m in headerless {
        cancel.check()?;
        let memory = &view;
        let from_disk = mapped_headers(memory, m.base).is_ok();
        if from_disk {
            let name = file_name_of(&m.name);
            for (start, end, permissions) in disk_pieces(memory, &captured, m.base, m.size) {
                sections.push(Section {
                    name: name.to_string(),
                    start,
                    end,
                    executable: permissions.contains(Permission::EXEC),
                });
                if !permissions.contains(Permission::WRITE) {
                    dump.read_only.push((start, end));
                }
                dump.end = dump.end.max(end);
            }
        }
        if !from_disk {
            dump.no_disk_image.push(no_disk_image_line(&snapshot, m));
        }
        out.push(HeaderlessModule::of(m, from_disk));
    }
    dump.no_disk_image.sort();
    out.sort_by_key(|m| m.base);
    // Секции модулей — по адресу внутри своей группы (см. `from_loader`):
    // куски с диска встают среди захваченных диапазонов своих модулей.
    let (mut named, anon): (Vec<Section>, Vec<Section>) =
        std::mem::take(sections).into_iter().partition(|s| !s.name.is_empty());
    named.sort_by_key(|s| s.start);
    named.extend(anon);
    *sections = named;
    dump.read_only.sort_unstable();
    dump.with_disk = Some(view);
    if dump.entry_point.is_none() {
        dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    }
    Ok(out)
}

/// Сколько путей поиска назвать в строке о модуле без образа; остальные —
/// числом. Поиск rdex пробует не больше `1 + 2 × MAX_SYMBOL_STORES` путей.
const SEARCHED_SHOWN: usize = 4;

/// Строка диагностики о модуле без страницы заголовков, которому снимок
/// образа с диска не дал: ответ **того же** поиска, которым снимок искал
/// файл модуля (F15, R27; снимок ищет модуль один раз за жизнь, и чтение
/// заголовков в `with_disk_images` его уже сделало). Второго поиска нет.
/// `NoFileMatches` — где искал (`PE0070`); `Refused` — отказ rdex его
/// текстом и кодом, где у отказа есть код (`PE0077` — путь дампа не
/// открыт по форме, `PE0071` — файл другой сборки), иначе текстом;
/// `SetAsideByLayout` — файл той сборки, но таблица секций, которую
/// захватил дамп, другая (`PE0262`); `NoIdentity` — модулю не к чему
/// привязать файл. `Found` при непрочитанных заголовках и `NotSearchedYet`
/// после чтения не ожидаются — но если будут, строка говорит это прямо.
fn no_disk_image_line(snapshot: &ProcessSnapshot, m: &Module) -> String {
    let outcome = snapshot.module_at(m.base).map(|module| module.file_outcome_if_searched());
    let why = match outcome {
        Some(DiskImageOutcome::NoFileMatches { searched, stores_not_searched }) => {
            let mut list = searched
                .iter()
                .take(SEARCHED_SHOWN)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            if searched.len() > SEARCHED_SHOWN {
                list.push_str(&format!(", …and {} more", searched.len() - SEARCHED_SHOWN));
            }
            if list.is_empty() {
                list.push_str("nothing");
            }
            let mut line = format!(
                "no file on this machine matches the dump's record of {} (PE0070; searched: \
                 {list}",
                m.name
            );
            if *stores_not_searched > 0 {
                line.push_str(&format!(
                    "; {stores_not_searched} symbol store(s) past the limit not searched"
                ));
            }
            line.push(')');
            line
        }
        Some(DiskImageOutcome::Refused(refusal)) => match refusal_code(refusal) {
            Some(code) => format!("{refusal} ({code})"),
            None => refusal.to_string(),
        },
        Some(DiskImageOutcome::Found { path, .. }) => format!(
            "rdex matched {} to the dump's record, but the dump's snapshot served no headers \
             from it",
            path.display()
        ),
        Some(DiskImageOutcome::SetAsideByLayout { path, difference, .. }) => format!(
            "{} has the module's identity, but the section table the dump captured differs \
             from the file's (PE0262: {difference})",
            path.display()
        ),
        Some(DiskImageOutcome::NoIdentity) => "the dump holds no identity of the module to hold \
                                               a file to (PE0278)"
            .to_owned(),
        Some(DiskImageOutcome::NotSearchedYet) => {
            "the dump's snapshot has not searched for its file (rdex answered NotSearchedYet)"
                .to_owned()
        }
        Some(other) => format!("rdex answered an outcome VectRE does not know yet: {other:?}"),
        None => "the dump's snapshot lists no module at this base".to_owned(),
    };
    format!("module image of {} at {:#x} not read from disk: {why}", file_name_of(&m.name), m.base)
}

/// Код заметки rdex для отказа, у которого он есть (`docs` rdex,
/// `diagnostics.rs`): путь дампа не открыт по форме — `PE0077`, файл не та
/// сборка — `PE0071`. Константы кодов не в фасаде, поэтому строками.
fn refusal_code(refusal: &DiskImageRefusal) -> Option<&'static str> {
    match refusal {
        DiskImageRefusal::RecordedPathRefused { .. } => Some("PE0077"),
        DiskImageRefusal::IdentityMismatch { .. } => Some("PE0071"),
        _ => None,
    }
}

/// Строки диагностики образа о модулях без страницы заголовков: сколько
/// пришло с диска и скольким образа не нашлось — по строке, до восьми имён
/// в каждой. Пусто у полного дампа.
pub(crate) fn headerless_lines(meta: &DumpMeta) -> Vec<String> {
    let modules = &meta.headerless_modules;
    let names = |from_disk: bool| -> (usize, String) {
        let all: Vec<&str> = modules
            .iter()
            .filter(|m| m.from_disk == from_disk)
            .map(|m| file_name_of(&m.name))
            .collect();
        let mut list = all.iter().take(8).copied().collect::<Vec<_>>().join(", ");
        if all.len() > 8 {
            list.push_str(&format!(", …and {} more", all.len() - 8));
        }
        (all.len(), list)
    };
    let mut out = Vec::new();
    let (n, list) = names(true);
    if n > 0 {
        out.push(format!(
            "{n} module(s) read from their image on disk — the dump holds no page of their \
             headers; rdex matched the file's TimeDateStamp, SizeOfImage and RSDS to the dump's \
             record and its section table to the captured one; writable sections and the \
             ranges the loader writes (the IAT, load-config slots, the cookie, …) stay \
             unmapped: {list}"
        ));
    }
    let (n, list) = names(false);
    if n > 0 && !meta.module_files {
        out.push(format!(
            "{n} module(s) have no page of their headers in the dump — not read: {list}. Their \
             files were not looked for: module files from disk are turned off (offline)"
        ));
    } else if n > 0 {
        out.push(format!(
            "{n} module(s) have no page of their headers in the dump and no matching image on \
             this machine (the recorded path, then _NT_SYMBOL_PATH's local stores) — not read: \
             {list}"
        ));
    }
    out
}

/// Куски `[base, base + size)`, которые `memory` отдаёт **не** из дампа
/// (`captured` — захваченные диапазоны, по возрастанию): образ модуля с
/// диска, с правами своей секции. Где снимок молчит (секция с правом
/// записи, диапазоны загрузчика, зазоры), он сам говорит без чтения, докуда
/// (`Stretch::Absent`); иначе — шаг к следующей странице.
fn disk_pieces(
    memory: &dyn MemoryTrait,
    captured: &[(u64, u64)],
    base: u64,
    size: u64,
) -> Vec<(u64, u64, Permission)> {
    let end = base.saturating_add(size);
    let mut out: Vec<(u64, u64, Permission)> = Vec::new();
    let mut at = base;
    while at < end {
        let i = captured.partition_point(|&(s, _)| s <= at);
        if let Some(&(_, e)) = i.checked_sub(1).map(|i| &captured[i]).filter(|r| at < r.1) {
            at = e;
            continue;
        }
        if let Some(region) = memory.find_region(at) {
            let stop = region
                .address
                .saturating_add(region.data.len() as u64)
                .min(end)
                .min(captured.get(i).map_or(u64::MAX, |r| r.0));
            if stop <= at {
                break;
            }
            match out.last_mut() {
                Some(last) if last.1 == at && last.2.bits() == region.permissions.bits() => {
                    last.1 = stop;
                }
                _ => out.push((at, stop, region.permissions)),
            }
            at = stop;
            continue;
        }
        // R26.3: снимок знает без чтения, докуда не отдаёт ничего (`Absent`
        // — и `.data`, и IAT, и зазор) — шаг сразу туда, не по странице.
        at = match memory.stretch_at(at) {
            Stretch::Absent { end } | Stretch::Zero { end } if end > at => end,
            _ => (at | 0xFFF).saturating_add(1),
        };
    }
    out
}
