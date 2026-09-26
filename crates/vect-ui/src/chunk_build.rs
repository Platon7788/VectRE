//! Обход адресов одного чанка листинга: инструкции функций, данные между
//! ними, заголовки и разделители секций. Каждый байт чанка покрыт ровно
//! одной строкой `Instruction` / `Data` / дыры, и `bytes` строки — ровно
//! эти байты.
//!
//! Правило классификации — IDA-подобное:
//!
//! 1. **Код, доказанный discovery**, — инструкции CFG функций (`owned`) —
//!    всегда инструкции. Инструкция, на которую ссылаются данные или код
//!    как на значение (`push offset loc_X`, слот `dd offset loc_X`),
//!    получает строку-метку с тем же именем, что у ссылки.
//! 2. **Между ними** — по порядку: строка (`vect_db::strings`, правило
//!    для исполняемых секций — в [`crate::data_items`]), продолжение строки,
//!    слот импорта, структура RTTI (`??_R4…` — заголовок и поля),
//!    `UNWIND_INFO` x64, указатель (слот по релокации в данных, слот vftable
//!    или слот на известную цель — `dd offset loc_X` таблицы `switch`),
//!    слот RVA x64 (`dd rva loc_X`), запись `.pdata`, данные со ссылкой
//!    (`dword_X dd …`, `unk_X db …`), повтор заполнителя (`align 10h` /
//!    `db N dup(0)`).
//! 3. **Остальное** — в исполняемой секции линейная развёртка (после
//!    discovery — приглушённая: это код, до которого анализ не дошёл), в
//!    данных — `db` по 16 байт. Ни одна строка п. 2–3 не перешагивает
//!    начала элемента (строки, цели ссылки, слота импорта, структуры):
//!    инструкция, наехавшая на строку, становится `db` своих байт до неё.
//!
//! **Границы чанков.** Элемент не режется границей чанка: строка, начатая в
//! чанке, дорисовывается целиком (до [`OVERFLOW`] байт за его концом, не
//! дальше конца секции, следующей инструкции функции, начала функции и
//! читаемых байт дампа), инструкция функции — тоже. Следующий чанк
//! начинается за таким элементом ([`lead_in`]): решение «что пересекает
//! начало чанка» — функция глобальных фактов (инструкции CFG, строки,
//! секции), и оба чанка приходят к нему независимо. Прочие элементы
//! (указатели, поля, `db`) выровнены или обрезаются концом чанка.
//!
//! До конца discovery (`funcs`/`owned` пусты, ссылок кода нет) работают
//! только факты о байтах: строки, импорты, релокации, структуры, заполнители.

use std::collections::{BTreeMap, BTreeSet};

use egui_listing::{Line, LineKind};
use vect_db::LayoutKind;
use vect_disasm::Disassembler;
use vect_image::Image;

use crate::data_items::{DataIndex, TargetName, section_in};
use crate::line_build::{self, NameCtx};
use crate::listing_doc::{CHUNK, ChunkArrow, DocSection, ListingDoc};

/// Всё, что обход берёт у образа и анализа.
pub(crate) struct ChunkCtx<'a> {
    pub image: &'a Image,
    /// Секции по возрастанию начала.
    pub sections: &'a [DocSection],
    pub dis: &'a Disassembler,
    pub names: &'a BTreeMap<u64, String>,
    /// Начала всех функций, по возрастанию.
    pub funcs: &'a [u64],
    /// Инструкции CFG функций в окне `[start - CHUNK, end + CHUNK)` чанка —
    /// `(адрес, байты)` по возрастанию: и то, что рисует чанк, и то, что
    /// решает границы элементов у его краёв ([`lead_in`], [`string_extent`]).
    pub owned: &'a [(u64, Vec<u8>)],
    /// Метки `loc_X:` чанка.
    pub labels: &'a BTreeSet<u64>,
    pub data: &'a DataIndex<'a>,
    /// Пользовательские комментарии по адресу.
    pub comments: &'a BTreeMap<u64, String>,
    /// Приглушать линейную развёртку вне функций: discovery завершена, и
    /// такой код анализ не подтвердил.
    pub dim_gaps: bool,
    /// Инструкция CFG, пересекающая начало чанка, и — конец: одно правило
    /// для обоих чанков у границы (`worker::crossing_insn`).
    pub lead_insn: Option<(u64, u64)>,
    pub tail_insn: Option<(u64, u64)>,
}

/// Наименьший повтор заполнителя (`00`/`CC`), который становится одной
/// строкой, — в исполняемой секции (`00 00` — `add [eax],al`, `CC` —
/// `int3`: оба — не код, а набивка) и в данных.
const FILL_MIN_EXEC: u64 = 2;
const FILL_MIN_DATA: u64 = 8;
/// Байт в строке `db` без типа.
const DATA_ROW: u64 = 16;
/// Насколько строка, начатая в чанке, может выйти за его конец: дальше она
/// продолжается строкой без метки в следующем чанке.
pub(crate) const OVERFLOW: u64 = CHUNK;

/// Строки и стрелки чанка `[start, end)`. `prefix` — строки перед первой
/// (баннер документа); `headers(addr, segment, entry)` — строки
/// заголовка функции (или точки входа) на `addr`.
pub(crate) fn walk_chunk(
    ctx: &ChunkCtx<'_>,
    start: u64,
    end: u64,
    prefix: Vec<Line>,
    headers: &mut dyn FnMut(u64, &str, bool) -> Vec<Line>,
) -> (Vec<Line>, Vec<ChunkArrow>) {
    let entry = ctx.image.entry_point();
    let segment_of = |addr: u64| section_in(ctx.sections, addr).map_or("", |s| s.name.as_str());
    let data = ctx.data;
    let mut lines = prefix;
    let mut arrows = Vec::new();
    let lead = lead_in(ctx, start);
    if lead >= end {
        lines.push(line_build::continued(start, segment_of(start)));
        return (lines, arrows);
    }
    let items = item_starts(ctx, lead, end);
    let mut at = lead;
    let mut oi = ctx.owned.partition_point(|o| o.0 < at);
    let mut fi = ctx.funcs.partition_point(|&a| a < at);
    while at < end {
        if let Some(s) = section_in(ctx.sections, at).filter(|s| s.start == at) {
            lines.extend(line_build::section_banner(s));
        }
        while fi < ctx.funcs.len() && ctx.funcs[fi] < at {
            fi += 1;
        }
        let is_func = fi < ctx.funcs.len() && ctx.funcs[fi] == at;
        let is_entry = entry == Some(at);
        if is_func || is_entry {
            lines.extend(headers(at, segment_of(at), is_entry));
        }

        while oi < ctx.owned.len() && ctx.owned[oi].0 < at {
            oi += 1;
        }
        if let Some((_, bytes)) = ctx.owned.get(oi).filter(|o| o.0 == at) {
            let seg = segment_of(at);
            if ctx.labels.contains(&at) {
                let name = ctx.names.get(&at).cloned().unwrap_or_else(|| format!("loc_{at:X}"));
                lines.push(line_build::named_block_label(at, &name, seg));
            } else if !is_func && !is_entry && data.is_ref_target(at) {
                // Цель ссылки-значения (`push offset`, слот данных) внутри
                // функции: метка с тем именем, что видит ссылка.
                let name = match data.data_name(at) {
                    Some(TargetName::Label(n) | TargetName::Data(n)) => n,
                    _ => format!("loc_{at:X}"),
                };
                lines.push(line_build::named_block_label(at, &name, seg));
            }
            let next = at.saturating_add((bytes.len() as u64).max(1));
            if next > end && ctx.tail_insn != Some((at, next)) {
                // Через границу, но сосед по правилу границы её не видит
                // (перекрытый код): байты до конца чанка, без двойного
                // покрытия.
                if let Some(b) = ctx.image.bytes_at(at, (end - at) as usize) {
                    lines.push(line_build::data_row(at, b, seg));
                }
                at = end;
                oi += 1;
                continue;
            }
            let d = ctx.dis.decode_at(bytes, at);
            lines.push(line_build::instruction(&d, bytes, seg, &name_ctx(ctx)));
            arrows.extend(line_build::arrow_of(&d));
            at = next;
            oi += 1;
            continue;
        }

        let stop = hard_stop(ctx, at, end);
        let next = gap_item(ctx, &items, at, stop, segment_of(at), &mut lines, &mut arrows);
        debug_assert!(next > at, "gap_item must advance");
        at = next.max(at + 1);
    }
    // Инструкция на границе по правилу границы (`worker::crossing_insn`)
    // кончается дальше, чем дошёл обход (перекрытый код): её хвост — байтами
    // здесь, потому что следующий чанк начнётся за ней.
    if let Some((_, e)) = ctx.tail_insn
        && at < e
        && let Some(b) = ctx.image.bytes_at(at, (e - at) as usize)
    {
        lines.push(line_build::data_row(at, b, segment_of(at)));
    }
    // Цели переходов внутри чанка открывают базовые блоки (striping) —
    // если перед инструкцией стоит метка, блок открывает она.
    let targets: BTreeSet<u64> = arrows.iter().map(|a| a.to).collect();
    for i in 0..lines.len() {
        let l = &lines[i];
        if l.kind != LineKind::Instruction || !l.address.is_some_and(|a| targets.contains(&a)) {
            continue;
        }
        let labelled = i > 0
            && lines[i - 1].kind == LineKind::BlockLabel
            && lines[i - 1].address == lines[i].address;
        if !labelled {
            lines[i].block_start = true;
        }
    }
    if !ctx.comments.is_empty() {
        for l in &mut lines {
            if matches!(l.kind, LineKind::Instruction | LineKind::Data)
                && let Some(text) = l.address.and_then(|a| ctx.comments.get(&a))
            {
                line_build::set_comment(l, text);
            }
        }
    }
    (lines, arrows)
}

fn name_ctx<'a>(ctx: &'a ChunkCtx<'a>) -> NameCtx<'a> {
    NameCtx {
        names: ctx.names,
        sections: ctx.sections,
        funcs: ctx.funcs,
        labels: ctx.labels,
        data: Some(ctx.data),
    }
}

/// Инструкция CFG, внутри которой (или на начале которой) лежит `addr`:
/// `(начало, конец)`.
fn owned_covering(ctx: &ChunkCtx<'_>, addr: u64) -> Option<(u64, u64)> {
    let i = ctx.owned.partition_point(|o| o.0 <= addr).checked_sub(1)?;
    let (a, bytes) = &ctx.owned[i];
    let e = a.saturating_add((bytes.len() as u64).max(1));
    (addr < e).then_some((*a, e))
}

/// Ближайшая граница, которую не перешагивает ни один элемент промежутка
/// с `at`: инструкция функции, начало секции (и конец своей), точка входа,
/// начало функции — не дальше `limit`.
fn hard_stop(ctx: &ChunkCtx<'_>, at: u64, limit: u64) -> u64 {
    let mut stop = limit;
    let o = ctx.owned.partition_point(|o| o.0 <= at);
    if let Some(next) = ctx.owned.get(o) {
        stop = stop.min(next.0);
    }
    let s = ctx.sections.partition_point(|s| s.start <= at);
    if let Some(next) = ctx.sections.get(s) {
        stop = stop.min(next.start);
    }
    if let Some(sec) = section_in(ctx.sections, at) {
        stop = stop.min(sec.end);
    }
    if let Some(e) = ctx.image.entry_point().filter(|&e| e > at) {
        stop = stop.min(e);
    }
    let f = ctx.funcs.partition_point(|&a| a <= at);
    if let Some(&next) = ctx.funcs.get(f) {
        stop = stop.min(next);
    }
    stop.max(at)
}

/// Конец читаемых байт в `[at, end)`: у дампа строка может упереться в
/// край захваченного диапазона — элемент кончается там.
fn readable_end(image: &Image, at: u64, end: u64) -> u64 {
    let len = end.saturating_sub(at);
    if len == 0 || image.bytes_at(at, len as usize).is_some() {
        return end;
    }
    // Двоичный поиск наибольшей читаемой длины: читаемость монотонна.
    let (mut lo, mut hi) = (0u64, len);
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if image.bytes_at(at, mid as usize).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    at + lo
}

/// Конец строки `s`, нарисованной от её начала: весь текст с терминатором,
/// но не дальше [`OVERFLOW`] за концом чанка начала, конца секции, границ
/// [`hard_stop`] и читаемых байт. Одна и та же функция решает, где
/// кончается строка, и у чанка, где она начата, и у следующего
/// ([`lead_in`]).
pub(crate) fn string_extent(ctx: &ChunkCtx<'_>, s: &vect_db::FoundString) -> u64 {
    let at = s.addr;
    let cap = ListingDoc::chunk_key(at).saturating_add(CHUNK + OVERFLOW);
    let full_end = at.saturating_add(ctx.data.full_bytes(s));
    let end = hard_stop(ctx, at, full_end.min(cap));
    readable_end(ctx.image, at, end)
}

/// Конец структуры (RTTI с известным экстентом или `UNWIND_INFO`),
/// начатой на `at`, как её объявляют байты и rdex, — без обрезки.
fn struct_end(ctx: &ChunkCtx<'_>, at: u64) -> Option<u64> {
    let data = ctx.data;
    if data.is_unwind(at) {
        return unwind_len(ctx, at).map(|n| at + n);
    }
    let item = data.layout?.at(at)?;
    match item.kind {
        LayoutKind::VTable | LayoutKind::Other => None,
        _ => item.end,
    }
}

/// Структура, внутри которой (не на начале) лежит `addr`: её начало.
fn struct_containing(ctx: &ChunkCtx<'_>, addr: u64) -> Option<u64> {
    let data = ctx.data;
    let u = data.unwind.partition_point(|&x| x < addr);
    if let Some(&a) = u.checked_sub(1).and_then(|i| data.unwind.get(i))
        && struct_end(ctx, a).is_some_and(|e| addr < e)
    {
        return Some(a);
    }
    let item = data.layout?.containing(addr)?;
    struct_end(ctx, item.start).filter(|&e| addr < e).map(|_| item.start)
}

/// Где кончается структура на `at`, нарисованная от начала: её конец, но
/// не дальше [`OVERFLOW`] за концом чанка начала и границ [`hard_stop`].
fn struct_extent(ctx: &ChunkCtx<'_>, at: u64) -> u64 {
    let cap = ListingDoc::chunk_key(at).saturating_add(CHUNK + OVERFLOW);
    let end = struct_end(ctx, at).unwrap_or(at).min(cap);
    readable_end(ctx.image, at, hard_stop(ctx, at, end))
}

/// Начало элемента на `a` рисует его прошлый чанк: оно не внутри
/// инструкции функции, другой показываемой строки или структуры.
fn anchor(ctx: &ChunkCtx<'_>, a: u64) -> bool {
    owned_covering(ctx, a).is_none()
        && ctx.data.string_containing(a).is_none()
        && struct_containing(ctx, a).is_none()
}

/// Первый адрес с `start`, который чанк рисует сам: за инструкцией функции,
/// строкой или структурой, начатой раньше и нарисованной целиком прошлым
/// чанком (решение — по глобальным фактам, см. модульный комментарий).
pub(crate) fn lead_in(ctx: &ChunkCtx<'_>, start: u64) -> u64 {
    let mut lead = ctx.lead_insn.map_or(start, |(_, e)| e.max(start));
    if let Some(a) = struct_containing(ctx, start)
        && anchor(ctx, a)
    {
        lead = lead.max(struct_extent(ctx, a));
    }
    if let Some((s, _)) = ctx.data.string_containing(start)
        && anchor(ctx, s.addr)
    {
        lead = lead.max(string_extent(ctx, s));
    }
    lead
}

/// Начала элементов данных в `[start, end)`, через которые не шагает ни
/// `db`, ни линейная развёртка, ни поле: строки, цели ссылок, слоты
/// импортов, структуры rdex, `UNWIND_INFO`.
fn item_starts(ctx: &ChunkCtx<'_>, start: u64, end: u64) -> Vec<u64> {
    let data = ctx.data;
    let mut out = Vec::new();
    let mut a = start.saturating_sub(1);
    while let Some(s) = data.next_string_start(a, end) {
        out.push(s);
        a = s;
    }
    let mut a = start.saturating_sub(1);
    while let Some(t) = data.next_ref_target(a, end) {
        out.push(t);
        a = t;
    }
    if let Some(layout) = data.layout {
        let ptr = data.ptr as u64;
        let mut a = start.saturating_sub(ptr + 1);
        while let Some(t) = layout.next_start(a, end.saturating_add(ptr)) {
            out.push(t);
            // vftable: слоты и указатель на COL перед точкой адреса — границы,
            // чтобы линейная развёртка (регион с угаданными правами) их не съела.
            if let Some(item) = layout.at(t).filter(|x| x.kind == LayoutKind::VTable) {
                out.push(t.saturating_sub(ptr));
                let slots_end = item.end.unwrap_or(t + ptr).min(end);
                out.extend((t..slots_end).step_by(ptr as usize));
            }
            a = t;
        }
    }
    let u = data.unwind.partition_point(|&x| x < start);
    out.extend(data.unwind[u..].iter().take_while(|&&x| x < end));
    out.extend(data.imports.range(start..end).map(|(&a, _)| a));
    out.retain(|&a| a >= start);
    out.sort_unstable();
    out.dedup();
    out
}

/// Ближайшая граница элемента в `(at, stop)`, иначе `stop`.
fn boundary(items: &[u64], at: u64, stop: u64) -> u64 {
    let i = items.partition_point(|&a| a <= at);
    items.get(i).copied().filter(|&a| a < stop).unwrap_or(stop)
}

/// Нужна ли строке на `at` метка: на адрес ссылаются, его назвал
/// пользователь или rdex (vftable, структура), это `UNWIND_INFO`.
fn wants_label(ctx: &ChunkCtx<'_>, at: u64) -> bool {
    let data = ctx.data;
    data.is_ref_target(at)
        || ctx.names.contains_key(&at)
        || data.layout.is_some_and(|l| l.at(at).is_some())
        || data.is_unwind(at)
}

/// Метка строки данных на `at` — то же имя, что видят ссылки.
fn label_at(ctx: &ChunkCtx<'_>, at: u64) -> String {
    ctx.data.item_label(at).unwrap_or_else(|| ctx.data.data_label(at))
}

/// Строка элемента и её комментарии: первый — в строку, остальные —
/// строками-продолжениями (`DATA XREF` по одной на ссылку, как у IDA).
fn push_item(lines: &mut Vec<Line>, mut line: Line, comments: &[String], seg: &str) {
    let addr = line.address.unwrap_or(0);
    if let Some(first) = comments.first()
        && line.comment.is_none()
    {
        line_build::set_comment(&mut line, first);
    }
    lines.push(line);
    for c in comments.iter().skip(1) {
        lines.push(line_build::comment_continuation(addr, seg, c));
    }
}

/// Одна строка (или несколько) промежутка `[at, stop)`; возвращает адрес
/// за покрытым (строка может уйти за `stop` — до [`string_extent`]).
#[allow(clippy::too_many_lines)]
fn gap_item(
    ctx: &ChunkCtx<'_>,
    items: &[u64],
    at: u64,
    stop: u64,
    seg: &str,
    lines: &mut Vec<Line>,
    arrows: &mut Vec<ChunkArrow>,
) -> u64 {
    let data = ctx.data;
    let image = ctx.image;
    let ptr = data.ptr;
    let executable = data.executable(at);
    let bound = boundary(items, at, stop);

    // 1. Строка с начала — целиком, хоть и за конец чанка.
    if let Some(s) = data.string_at(at) {
        let end = string_extent(ctx, s);
        let n = end.saturating_sub(at);
        if n > 0
            && let Some(bytes) = image.bytes_at(at, n as usize)
        {
            let unit = DataIndex::unit(s);
            let chars = (n.min(DataIndex::text_bytes(s)) / unit) as usize;
            let terminated = n == data.full_bytes(s) && data.terminated(s);
            let label = ctx.names.get(&at).cloned().unwrap_or_else(|| data.string_name(s));
            let comments = data.item_comments(at, Some(&s.text));
            let line = line_build::string_row(
                at,
                Some(&label),
                unit == 2,
                &s.text[..chars],
                terminated,
                bytes,
                seg,
                None,
            );
            push_item(lines, line, &comments, seg);
            return at + n;
        }
    }
    // 2. Продолжение строки, начатой раньше и не дорисованной там.
    if let Some((s, off)) = data.string_containing(at) {
        let unit = DataIndex::unit(s);
        let text_bytes = DataIndex::text_bytes(s);
        let full = data.full_bytes(s);
        if off.is_multiple_of(unit) && off < text_bytes {
            let end = readable_end(image, at, at.saturating_add(full - off).min(stop));
            let n = end - at;
            if n > 0
                && let Some(bytes) = image.bytes_at(at, n as usize)
            {
                let from = (off / unit) as usize;
                let to = ((off + n).min(text_bytes) / unit) as usize;
                let terminated = off + n == full && data.terminated(s);
                lines.push(line_build::string_row(
                    at,
                    None,
                    unit == 2,
                    &s.text[from..to],
                    terminated,
                    bytes,
                    seg,
                    None,
                ));
                return at + n;
            }
        }
    }
    // 3. Слот импорта.
    if let Some((short, full)) = data.import_at(at)
        && at + ptr as u64 <= bound
        && let Some(bytes) = image.bytes_at(at, ptr)
    {
        let value = data.value_at(at, ptr).unwrap_or(0);
        let xref = data.xref_text(at);
        let label = ctx.names.get(&at).map_or(short, String::as_str);
        lines.push(line_build::import_row(
            at,
            label,
            full,
            ptr,
            value,
            seg,
            bytes,
            xref.as_deref(),
        ));
        return at + ptr as u64;
    }
    // 4. Структура RTTI и `UNWIND_INFO`: заголовок и поля.
    // Структура с известным концом рисуется целиком (как строка, за конец
    // чанка); без него — до конца чанка.
    let struct_stop = if struct_end(ctx, at).is_some() { struct_extent(ctx, at) } else { stop };
    if let Some(next) = struct_item(ctx, at, struct_stop, seg, lines) {
        return next;
    }
    if let Some(next) = unwind_item(ctx, at, struct_stop, seg, lines) {
        return next;
    }
    // 5. Указатель.
    if let Some((value, target)) = pointer_slot(ctx, at, bound)
        && let Some(bytes) = image.bytes_at(at, ptr)
    {
        let label = wants_label(ctx, at).then(|| label_at(ctx, at));
        let comments = data.item_comments(at, None);
        let line =
            line_build::pointer_row(at, label.as_deref(), ptr, value, &target, seg, bytes, None);
        push_item(lines, line, &comments, seg);
        return at + ptr as u64;
    }
    // 5b. Слот таблицы RVA (x64 `switch`) в коде.
    if executable
        && ptr == 8
        && at.is_multiple_of(4)
        && at + 4 <= bound
        && let Some(rva) = data.value_at(at, 4)
        && rva != 0
    {
        let target = image.base().saturating_add(rva);
        if (ctx.labels.contains(&target) || data.code_labels.contains(&target))
            && let Some(bytes) = image.bytes_at(at, 4)
        {
            let name = TargetName::Label(format!("loc_{target:X}"));
            lines.push(line_build::rva_row(at, target, &name, seg, bytes));
            return at + 4;
        }
    }
    // 6. Запись `.pdata` (x64).
    if let Some(line) = pdata_item(ctx, at, bound, seg) {
        lines.push(line);
        return at + 12;
    }
    // 7. Данные, на которые ссылаются (или названные).
    if wants_label(ctx, at) {
        let comments = data.item_comments(at, None);
        let label = label_at(ctx, at);
        if let Some(w) = data.access_width(at).filter(|&w| at + w as u64 <= bound)
            && let Some(bytes) = image.bytes_at(at, w)
        {
            let value = data.value_at(at, w).unwrap_or(0);
            let line = line_build::value_row(at, Some(&label), w, value, seg, bytes, None);
            push_item(lines, line, &comments, seg);
            return at + w as u64;
        }
        let n = (bound - at).min(DATA_ROW);
        if let Some(bytes) = image.bytes_at(at, n as usize) {
            let first = comments.first().map(String::as_str);
            let line = line_build::labelled_bytes_row(at, &label, bytes, seg, first);
            // Первый комментарий уже в строке — `push_item` добавит остальные.
            push_item(lines, line, &comments, seg);
            return at + n;
        }
    }
    // 8. Повтор заполнителя.
    if let Some(next) = fill_item(ctx, at, bound, executable, seg, lines) {
        return next;
    }
    // 9. Код вне функций — линейная развёртка до границы элемента.
    if executable {
        let want = usize::try_from(bound - at).unwrap_or(usize::MAX);
        let Some(bytes) =
            image.bytes_at(at, want.min(ctx.dis.max_insn_len())).or_else(|| image.bytes_at(at, 1))
        else {
            lines.push(line_build::gap(at, stop, seg));
            return stop;
        };
        let d = ctx.dis.decode_at(bytes, at);
        let len = usize::from(d.len).clamp(1, bytes.len());
        if at + len as u64 > bound {
            // Инструкция вылезла за границу — это не инструкция, а байты.
            let n = want.min(bytes.len());
            lines.push(line_build::data_row(at, &bytes[..n], seg));
            return at + n as u64;
        }
        let mut line = line_build::instruction(&d, &bytes[..len], seg, &name_ctx(ctx));
        // Код, до которого discovery не дошла, — приглушённым (тема:
        // `ListingTheme::dim_mix`).
        line.dim = ctx.dim_gaps;
        lines.push(line);
        arrows.extend(line_build::arrow_of(&d));
        return at + len as u64;
    }
    // 10. Данные без типа — `db` до 16 байт, не дальше границы элемента и
    // не дальше следующего слота, похожего на указатель.
    let mut n = (bound - at).min(DATA_ROW - at % DATA_ROW);
    let mut slot = at.next_multiple_of(ptr as u64);
    while slot < at + n {
        if slot > at && pointer_slot(ctx, slot, bound).is_some() {
            n = slot - at;
            break;
        }
        slot += ptr as u64;
    }
    match image.bytes_at(at, n as usize) {
        Some(bytes) => {
            lines.push(line_build::data_row(at, bytes, seg));
            at + n
        }
        None => {
            lines.push(line_build::gap(at, stop, seg));
            stop
        }
    }
}

/// Слот-указатель на `at` (выровнен, помещается до `bound`) и имя его
/// цели. Указатель — слот по релокации в данных (цель названа ссылкой,
/// [`DataIndex::data_name`]), слот vftable, или слот, чья цель уже
/// названа (функция, метка, строка, импорт, данные со ссылкой).
fn pointer_slot(ctx: &ChunkCtx<'_>, at: u64, bound: u64) -> Option<(u64, TargetName)> {
    let data = ctx.data;
    let ptr = data.ptr;
    if !at.is_multiple_of(ptr as u64) || at + ptr as u64 > bound {
        return None;
    }
    let value = data.value_at(at, ptr)?;
    if value == 0 {
        return None;
    }
    if ctx.labels.contains(&value) && ctx.names.get(&value).is_none() {
        return Some((value, TargetName::Label(format!("loc_{value:X}"))));
    }
    if let Some(t) = data.pointer_target(value) {
        return Some((value, t));
    }
    // Слот vftable или указатель на COL перед его точкой адреса.
    let in_vtable = data.layout.is_some_and(|l| {
        l.at(at)
            .or_else(|| l.containing(at))
            .or_else(|| l.at(at + ptr as u64))
            .is_some_and(|x| x.kind == LayoutKind::VTable)
    });
    // Релокации — только слоты в неисполняемых секциях модуля (по его
    // таблице секций), см. `vect_image::Image::pointer_relocations`.
    let relocated = data.is_reloc(at);
    ((relocated || in_vtable) && data.in_sections(value))
        .then(|| (value, TargetName::Data(data.data_label(value))))
}

/// `RUNTIME_FUNCTION` в `.pdata` x64: 12 байт `{begin, end, unwind}`.
fn pdata_item(ctx: &ChunkCtx<'_>, at: u64, bound: u64, seg: &str) -> Option<Line> {
    let sec = ctx.data.section_of(at)?;
    if sec.name != ".pdata" || !(at - sec.start).is_multiple_of(12) || at + 12 > bound {
        return None;
    }
    let bytes = ctx.image.bytes_at(at, 12)?;
    runtime_function(ctx, at, bytes, seg)
}

fn runtime_function(ctx: &ChunkCtx<'_>, at: u64, bytes: &[u8], seg: &str) -> Option<Line> {
    let rd = |i: usize| {
        u64::from(u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]))
    };
    let base = module_base(ctx, at);
    let begin = base.saturating_add(rd(0));
    let end = base.saturating_add(rd(4));
    let unwind = base.saturating_add(rd(8));
    if end <= begin || !ctx.data.in_sections(begin) {
        return None;
    }
    let name = ctx.names.get(&begin).cloned().unwrap_or_else(|| format!("sub_{begin:X}"));
    Some(line_build::runtime_function_row(at, begin, &name, end, unwind, seg, bytes))
}

/// База модуля адреса (RVA-поля структур x64 — от неё).
fn module_base(ctx: &ChunkCtx<'_>, at: u64) -> u64 {
    vect_db::module_base_of(ctx.image, at).unwrap_or_else(|| ctx.image.base())
}

/// Поле структуры RTTI.
#[derive(Clone, Copy)]
enum Field {
    /// `dd` число.
    U32(&'static str),
    /// Ссылка на другую структуру: абсолютный адрес у x86, RVA у x64.
    Ref(&'static str),
    /// Указатель ширины образа (`TypeDescriptor.pVFTable`).
    Ptr(&'static str),
    /// Число ширины образа (`TypeDescriptor.spare`).
    Word(&'static str),
    /// Имя (`TypeDescriptor.name`) — строка до конца структуры.
    Name,
}

/// Заголовок и поля структуры RTTI MSVC на `at` (раскладка — ABI MSVC;
/// что это за структура и где она кончается — rdex).
fn struct_item(
    ctx: &ChunkCtx<'_>,
    at: u64,
    stop: u64,
    seg: &str,
    lines: &mut Vec<Line>,
) -> Option<u64> {
    use Field::{Name, Ptr, Ref, U32, Word};
    let data = ctx.data;
    let item = data.layout?.at(at)?;
    let x64 = data.ptr == 8;
    let (type_name, fields, default_len): (&str, Vec<Field>, u64) = match item.kind {
        LayoutKind::CompleteObjectLocator => {
            let mut f = vec![
                U32("signature"),
                U32("offset"),
                U32("cdOffset"),
                Ref("pTypeDescriptor"),
                Ref("pClassDescriptor"),
            ];
            if x64 {
                f.push(Ref("pSelf"));
            }
            ("RTTICompleteObjectLocator", f, if x64 { 24 } else { 20 })
        }
        LayoutKind::ClassHierarchyDescriptor => (
            "RTTIClassHierarchyDescriptor",
            vec![
                U32("signature"),
                U32("attributes"),
                U32("numBaseClasses"),
                Ref("pBaseClassArray"),
            ],
            16,
        ),
        LayoutKind::BaseClassDescriptor => (
            "RTTIBaseClassDescriptor",
            vec![
                Ref("pTypeDescriptor"),
                U32("numContainedBases"),
                U32("PMD.mdisp"),
                U32("PMD.pdisp"),
                U32("PMD.vdisp"),
                U32("attributes"),
                Ref("pClassDescriptor"),
            ],
            28,
        ),
        LayoutKind::BaseClassArray => {
            let n = item.end.map_or(1, |e| (e.saturating_sub(at) / 4).max(1));
            ("RTTIBaseClassArray", vec![Ref("pBaseClassDescriptor"); n as usize], n * 4)
        }
        LayoutKind::TypeDescriptor => {
            ("TypeDescriptor", vec![Ptr("pVFTable"), Word("spare"), Name], 2 * data.ptr as u64)
        }
        LayoutKind::VTable | LayoutKind::Other => return None,
    };
    let end = item.end.unwrap_or(at + default_len).min(stop);
    if end <= at {
        return None;
    }
    let comments = data.item_comments(at, None);
    let header = line_build::struct_header(at, &item.symbol, type_name, seg, None);
    push_item(lines, header, &comments, seg);
    let base = module_base(ctx, at);
    let mut p = at;
    for f in fields {
        let (w, rva) = match f {
            U32(_) => (4usize, false),
            Ref(_) => (4, x64),
            Ptr(_) | Word(_) => (data.ptr, false),
            Name => {
                // До терминатора (или конца структуры).
                let len = end.saturating_sub(p);
                let Some(bytes) = ctx.image.bytes_at(p, len as usize) else { break };
                let text_len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let n = (text_len + 1).min(bytes.len());
                let text: String = bytes[..text_len]
                    .iter()
                    .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
                    .collect();
                let mut line = line_build::string_row(
                    p,
                    None,
                    false,
                    &text,
                    n > text_len,
                    &bytes[..n],
                    seg,
                    None,
                );
                line_build::set_comment(&mut line, "name");
                lines.push(line);
                p += n as u64;
                continue;
            }
        };
        if p + w as u64 > end {
            break;
        }
        let Some(bytes) = ctx.image.bytes_at(p, w) else { break };
        let value = data.value_at(p, w).unwrap_or(0);
        let line = match f {
            U32(name) | Word(name) => line_build::field_row(p, w, value, seg, bytes, name),
            Ref(name) | Ptr(name) => {
                let target_addr = if rva { base.saturating_add(value) } else { value };
                let target = (value != 0).then(|| data.pointer_target(target_addr)).flatten();
                if value == 0 {
                    line_build::field_row(p, w, 0, seg, bytes, name)
                } else {
                    line_build::ref_field_row(
                        p,
                        rva,
                        w,
                        target_addr,
                        target.as_ref(),
                        seg,
                        bytes,
                        name,
                    )
                }
            }
            Name => unreachable!("handled above"),
        };
        lines.push(line);
        p += w as u64;
    }
    // Остаток экстента, не покрытый полями, — байтами.
    if p < end
        && let Some(bytes) = ctx.image.bytes_at(p, (end - p) as usize)
    {
        for (i, chunk) in bytes.chunks(DATA_ROW as usize).enumerate() {
            lines.push(line_build::data_row(p + (i as u64) * DATA_ROW, chunk, seg));
        }
        p = end;
    }
    (p > at).then_some(p)
}

/// Регистры x64 в порядке кодировки `UNWIND_CODE`.
const REG64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// Операция `UNWIND_CODE` и сколько слотов она занимает (с собой).
fn unwind_op(op: u8, info: u8) -> (String, usize) {
    let reg = REG64[usize::from(info & 15)];
    match op {
        0 => (format!("UWOP_PUSH_NONVOL {reg}"), 1),
        1 => ("UWOP_ALLOC_LARGE".into(), if info == 0 { 2 } else { 3 }),
        2 => (format!("UWOP_ALLOC_SMALL {}h", u32::from(info) * 8 + 8), 1),
        3 => ("UWOP_SET_FPREG".into(), 1),
        4 => (format!("UWOP_SAVE_NONVOL {reg}"), 2),
        5 => (format!("UWOP_SAVE_NONVOL_FAR {reg}"), 3),
        6 => ("UWOP_EPILOG".into(), 1),
        7 => ("UWOP_SPARE_CODE".into(), 2),
        8 => (format!("UWOP_SAVE_XMM128 xmm{info}"), 2),
        9 => (format!("UWOP_SAVE_XMM128_FAR xmm{info}"), 3),
        10 => ("UWOP_PUSH_MACHFRAME".into(), 1),
        _ => (format!("UWOP_{op}"), 1),
    }
}

/// Длина `UNWIND_INFO` на `at` в байтах: заголовок, слоты кодов (чётное
/// число), обработчик (`dd rva`) или цепная `RUNTIME_FUNCTION`.
fn unwind_len(ctx: &ChunkCtx<'_>, at: u64) -> Option<u64> {
    let hdr = ctx.image.bytes_at(at, 4)?;
    let count = u64::from(hdr[2]);
    let flags = hdr[0] >> 3;
    let tail = if flags & 4 != 0 {
        12
    } else if flags & 3 != 0 {
        4
    } else {
        0
    };
    Some(4 + 2 * (count + (count & 1)) + tail)
}

/// `UNWIND_INFO` x64 на `at`: заголовок, четыре байта полей, коды
/// раскрутки по `dw`, затем обработчик (`dd rva`) или цепная запись
/// `RUNTIME_FUNCTION`.
fn unwind_item(
    ctx: &ChunkCtx<'_>,
    at: u64,
    stop: u64,
    seg: &str,
    lines: &mut Vec<Line>,
) -> Option<u64> {
    let data = ctx.data;
    if !data.is_unwind(at) || at + 4 > stop {
        return None;
    }
    let hdr = ctx.image.bytes_at(at, 4)?;
    let (b0, prolog, count, frame) = (hdr[0], hdr[1], hdr[2], hdr[3]);
    let (version, flags) = (b0 & 7, b0 >> 3);
    let mut flag_names = Vec::new();
    for (bit, name) in [(1, "EHANDLER"), (2, "UHANDLER"), (4, "CHAININFO")] {
        if flags & bit != 0 {
            flag_names.push(name);
        }
    }
    let comments = data.item_comments(at, None);
    let name = label_at(ctx, at);
    push_item(
        lines,
        line_build::struct_header(at, &name, "UNWIND_INFO", seg, None),
        &comments,
        seg,
    );
    let flag_text = if flag_names.is_empty() { "none".into() } else { flag_names.join("|") };
    let frame_text = if frame & 15 == 0 {
        "no frame register".to_owned()
    } else {
        format!("frame register {}, offset {}h", REG64[usize::from(frame & 15)], (frame >> 4) * 16)
    };
    let byte = |i: u64, text: &str| {
        line_build::field_row(
            at + i,
            1,
            u64::from(hdr[i as usize]),
            seg,
            &hdr[i as usize..=i as usize],
            text,
        )
    };
    lines.push(byte(0, &format!("version {version}, flags {flag_text}")));
    lines.push(byte(1, &format!("prolog size {prolog}")));
    lines.push(byte(2, &format!("{count} unwind code slots")));
    lines.push(byte(3, &frame_text));
    let mut p = at + 4;
    let slots = u64::from(count) + u64::from(count & 1);
    let codes_end = (p + 2 * slots).min(stop);
    let mut operand_left = 0usize;
    let mut i = 0u64;
    while p + 2 <= codes_end {
        let Some(b) = ctx.image.bytes_at(p, 2) else { break };
        let value = u64::from(u16::from_le_bytes([b[0], b[1]]));
        let text = if i >= u64::from(count) {
            "padding".to_owned()
        } else if operand_left > 0 {
            operand_left -= 1;
            "operand".to_owned()
        } else {
            let (op, n) = unwind_op(b[1] & 15, b[1] >> 4);
            operand_left = n - 1;
            format!("prolog+{:X}h: {op}", b[0])
        };
        lines.push(line_build::field_row(p, 2, value, seg, b, &text));
        p += 2;
        i += 1;
    }
    if p < codes_end {
        return Some(p);
    }
    if flags & 4 != 0 {
        if p + 12 <= stop
            && let Some(bytes) = ctx.image.bytes_at(p, 12)
            && let Some(line) = runtime_function(ctx, p, bytes, seg)
        {
            lines.push(line);
            p += 12;
        }
    } else if flags & 3 != 0
        && p + 4 <= stop
        && let Some(bytes) = ctx.image.bytes_at(p, 4)
    {
        let rva = data.value_at(p, 4).unwrap_or(0);
        let target = module_base(ctx, p).saturating_add(rva);
        let name = data.pointer_target(target);
        lines.push(line_build::ref_field_row(
            p,
            true,
            4,
            target,
            name.as_ref(),
            seg,
            bytes,
            "exception handler",
        ));
        p += 4;
    }
    Some(p)
}

/// Повтор `00`/`CC` с `at` до `bound`: `align N`, если он добивает до
/// выровненного адреса, где начинается что-то ещё, иначе `db N dup(X)`.
fn fill_item(
    ctx: &ChunkCtx<'_>,
    at: u64,
    bound: u64,
    executable: bool,
    seg: &str,
    lines: &mut Vec<Line>,
) -> Option<u64> {
    let first = *ctx.image.bytes_at(at, 1)?.first()?;
    if first != 0 && first != 0xCC {
        return None;
    }
    let want = readable_end(ctx.image, at, bound) - at;
    let bytes = ctx.image.bytes_at(at, usize::try_from(want).ok()?)?;
    let mut run = bytes.iter().take_while(|&&b| b == first).count() as u64;
    // Нулевые младшие байты указателя (`00 20 00 10`) — не набивка: run
    // кончается перед слотом, который он задевает.
    let ptr = ctx.data.ptr as u64;
    let slot = (at + run) / ptr * ptr;
    if slot >= at && slot < at + run && pointer_slot(ctx, slot, bound).is_some() {
        run = slot - at;
    }
    let min = if executable { FILL_MIN_EXEC } else { FILL_MIN_DATA };
    if run < min {
        return None;
    }
    let end = at + run;
    // `align`: набивка короче шага, кончается на выровненном адресе, и за
    // ней — не продолжение того же заполнителя (граница элемента или
    // другой байт).
    let align = [16u64, 8, 4].into_iter().find(|&a| end.is_multiple_of(a) && run < a);
    lines.push(line_build::fill_row(at, first, &bytes[..run as usize], align, seg));
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::line_build::{code_text, data_directive};
    use crate::listing_doc::ListingDoc;
    use crate::worker::ChunkProbe;
    use egui_listing::TokenClass;
    use vect_db::LayoutKind;

    const BASE: u64 = 0x1000_0000;
    const TEXT: u64 = BASE + 0x1000;
    const RDATA: u64 = BASE + 0x2000;
    const WIDE: &str = "CClientSocket::OnUserConnect";

    /// PE32 x86: `.text` (RX) по RVA 0x1000 и `.rdata` (R) по 0x2000, по
    /// странице каждая; вход — начало `.text`.
    fn pe32(text: &[u8], rdata: &[u8]) -> Vec<u8> {
        pe32_with(text, rdata, 0x1000, None)
    }

    /// Секция образа-образца: имя, RVA, размер (виртуальный = сырой),
    /// характеристики, байты.
    type SampleSection<'a> = (&'a [u8], u32, u32, u32, &'a [u8]);

    /// [`pe32`] с `.rdata` размером `rdata_size` и, если дана, таблицей
    /// base relocations в секции `.reloc` сразу за `.rdata`.
    fn pe32_with(text: &[u8], rdata: &[u8], rdata_size: u32, reloc: Option<&[u8]>) -> Vec<u8> {
        let reloc_rva = 0x2000 + rdata_size;
        let mut sections: Vec<SampleSection<'_>> = vec![
            (b".text", 0x1000, 0x1000, 0x6000_0020, text),
            (b".rdata", 0x2000, rdata_size, 0x4000_0040, rdata),
        ];
        if let Some(r) = reloc {
            sections.push((b".reloc", reloc_rva, 0x1000, 0x4200_0040, r));
        }
        let w16 = |f: &mut [u8], at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |f: &mut [u8], at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let image_end = sections.iter().map(|s| s.1 + s.2).max().unwrap_or(0x1000);
        let mut f = vec![0u8; 0x400 + (image_end - 0x1000) as usize];
        f[0..2].copy_from_slice(b"MZ");
        w32(&mut f, 0x3C, 0x80);
        f[0x80..0x84].copy_from_slice(b"PE\0\0");
        let fh = 0x84;
        w16(&mut f, fh, 0x014C);
        w16(&mut f, fh + 2, sections.len() as u16);
        w16(&mut f, fh + 16, 0xE0);
        w16(&mut f, fh + 18, 0x0102);
        let oh = fh + 20;
        w16(&mut f, oh, 0x010B);
        w32(&mut f, oh + 0x04, 0x1000);
        w32(&mut f, oh + 0x10, 0x1000);
        w32(&mut f, oh + 0x14, 0x1000);
        w32(&mut f, oh + 0x1C, BASE as u32);
        w32(&mut f, oh + 0x20, 0x1000);
        w32(&mut f, oh + 0x24, 0x200);
        w16(&mut f, oh + 0x28, 6);
        w16(&mut f, oh + 0x30, 6);
        w32(&mut f, oh + 0x38, image_end);
        w32(&mut f, oh + 0x3C, 0x400);
        w16(&mut f, oh + 0x44, 3);
        w32(&mut f, oh + 0x5C, 16);
        if let Some(r) = reloc {
            w32(&mut f, oh + 0x60 + 5 * 8, reloc_rva);
            w32(&mut f, oh + 0x60 + 5 * 8 + 4, r.len() as u32);
        }
        let sh = oh + 0xE0;
        for (i, (name, rva, size, chars, bytes)) in sections.into_iter().enumerate() {
            let at = sh + i * 40;
            let raw = 0x400 + (rva - 0x1000);
            f[at..at + name.len()].copy_from_slice(name);
            w32(&mut f, at + 8, size);
            w32(&mut f, at + 12, rva);
            w32(&mut f, at + 16, size);
            w32(&mut f, at + 20, raw);
            w32(&mut f, at + 36, chars);
            f[raw as usize..raw as usize + bytes.len()].copy_from_slice(bytes);
        }
        f
    }

    /// `main` со строкой в `.rdata`, строкой UTF-16 в `.text` за функцией,
    /// кодом, похожим на ASCII, чтением `dword` из `.rdata` и `switch` на
    /// три случая через таблицу в `.text`.
    ///
    /// ```text
    /// 00 push 10002000h        ; "Hello, world"
    /// 05 push 10001100h        ; UTF-16 (вне функции)
    /// 0A push 44434241h        ; 'hABCDhEFGHj',0 — ASCII-подобный код
    /// 0F push 48474645h
    /// 14 push 0
    /// 16 mov eax,[10002010h]   ; dword_10002010
    /// 1B mov eax,[esp+4]
    /// 1F cmp eax,2
    /// 22 ja 3A
    /// 24 jmp [eax*4+10001080h]
    /// 2B xor eax,eax / ret     ; case 0
    /// 2E mov eax,1 / ret       ; case 1
    /// 34 mov eax,2 / ret       ; case 2
    /// 3A or eax,-1 / ret       ; default
    /// 3E int3 × 42
    /// 80 dd 1000102Bh, 1000102Eh, 10001034h
    /// 100 du 'CClientSocket::OnUserConnect',0
    /// ```
    fn sample() -> std::path::PathBuf {
        let mut text = vec![0u8; 0x1000];
        let code: Vec<u8> = [
            &[0x68, 0x00, 0x20, 0x00, 0x10][..],
            &[0x68, 0x00, 0x11, 0x00, 0x10],
            &[0x68, 0x41, 0x42, 0x43, 0x44],
            &[0x68, 0x45, 0x46, 0x47, 0x48],
            &[0x6A, 0x00],
            &[0xA1, 0x10, 0x20, 0x00, 0x10],
            &[0x8B, 0x44, 0x24, 0x04],
            &[0x83, 0xF8, 0x02],
            &[0x77, 0x16],
            &[0xFF, 0x24, 0x85, 0x80, 0x10, 0x00, 0x10],
            &[0x31, 0xC0, 0xC3],
            &[0xB8, 0x01, 0, 0, 0, 0xC3],
            &[0xB8, 0x02, 0, 0, 0, 0xC3],
            &[0x83, 0xC8, 0xFF, 0xC3],
        ]
        .concat();
        assert_eq!(code.len(), 0x3E);
        text[..code.len()].copy_from_slice(&code);
        text[0x3E..0x80].fill(0xCC);
        for (i, t) in [0x1000_102Bu32, 0x1000_102E, 0x1000_1034].into_iter().enumerate() {
            text[0x80 + i * 4..0x84 + i * 4].copy_from_slice(&t.to_le_bytes());
        }
        for (i, c) in WIDE.bytes().enumerate() {
            text[0x100 + i * 2] = c;
        }
        let mut rdata = vec![0u8; 0x20];
        rdata[..12].copy_from_slice(b"Hello, world");
        rdata[0x10..0x14].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let path = std::env::temp_dir().join(format!(
            "vect-ui-chunk-data-{}-{:?}.dll",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, pe32(&text, &rdata)).expect("write the sample");
        path
    }

    fn at(lines: &[Line], addr: u64, kind: LineKind) -> &Line {
        lines
            .iter()
            .find(|l| l.address == Some(addr) && l.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?} line at {addr:#x}: {lines:#?}"))
    }

    fn comment(l: &Line) -> &str {
        l.comment.as_ref().map_or("", |c| c.text.as_str())
    }

    /// Каждый байт чанка — ровно в одной строке `Instruction`/`Data`, и
    /// строки идут подряд без дыр и перекрытий.
    fn assert_covers(lines: &[Line], start: u64, end: u64) {
        let mut next = start;
        for l in lines.iter().filter(|l| matches!(l.kind, LineKind::Instruction | LineKind::Data)) {
            assert_eq!(l.address, Some(next), "gap or overlap before {l:?}");
            next += l.bytes.len() as u64;
        }
        assert_eq!(next, end, "the chunk is covered to its end");
    }

    #[test]
    fn a_utf16_string_outside_any_function_is_one_du_line_with_its_label() {
        let path = sample();
        let probe = ChunkProbe::open(&path);
        let funcs = probe.finish_discovery();
        assert_eq!(funcs, vec![TEXT], "one function; the string is not code: {funcs:x?}");
        let (lines, _) = probe.chunk(TEXT);
        assert_covers(&lines, TEXT, TEXT + 0x1000);

        let s = at(&lines, TEXT + 0x100, LineKind::Data);
        assert_eq!(data_directive(s), "du", "{s:?}");
        assert_eq!(s.label_token().map(|t| t.text.as_str()), Some("aCclientsocketO"));
        let lit = s.operands.iter().find(|t| t.class == TokenClass::String).expect("literal");
        assert_eq!(lit.text, format!("'{WIDE}'"));
        assert_eq!(s.bytes.len(), WIDE.len() * 2 + 2, "text and the terminator, one line");
        assert!(code_text(s).ends_with(",0"), "{}", code_text(s));
        assert!(comment(s).starts_with("DATA XREF: sub_10001000+5h"), "{}", comment(s));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn push_offset_of_a_string_shows_its_name_and_text() {
        let path = sample();
        let probe = ChunkProbe::open(&path);
        probe.finish_discovery();
        let (lines, _) = probe.chunk(TEXT);
        let p = at(&lines, TEXT, LineKind::Instruction);
        assert_eq!(code_text(p), "push aHelloWorld");
        assert_eq!(comment(p), "\"Hello, world\"");
        let p = at(&lines, TEXT + 5, LineKind::Instruction);
        assert_eq!(code_text(p), "push aCclientsocketO");
        assert_eq!(comment(p), format!("\"{WIDE}\""));
        let m = at(&lines, TEXT + 0x16, LineKind::Instruction);
        assert_eq!(code_text(m), "mov eax,[dword_10002010]");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_jump_table_renders_as_offsets_of_labels() {
        let path = sample();
        let probe = ChunkProbe::open(&path);
        probe.finish_discovery();
        let (lines, _) = probe.chunk(TEXT);
        let jmp = at(&lines, TEXT + 0x24, LineKind::Instruction);
        assert_eq!(code_text(jmp), "jmp dword [eax*4+off_10001080]");
        for (i, case) in [0x2Bu64, 0x2E, 0x34].into_iter().enumerate() {
            let slot = at(&lines, TEXT + 0x80 + i as u64 * 4, LineKind::Data);
            assert_eq!(data_directive(slot), "dd");
            let target = format!("loc_{:X}", TEXT + case);
            assert!(code_text(slot).ends_with(&format!("offset {target}")), "{}", code_text(slot));
            let t = slot.operands.iter().find(|t| t.text == target).expect("target token");
            assert_eq!(t.class, TokenClass::Label);
            // Метка-определение есть: переход по ней встаёт на строку `loc_X:`.
            at(&lines, TEXT + case, LineKind::BlockLabel);
        }
        let first = at(&lines, TEXT + 0x80, LineKind::Data);
        assert_eq!(first.label_token().map(|t| t.text.as_str()), Some("off_10001080"));
        let pad = at(&lines, TEXT + 0x3E, LineKind::Data);
        assert_eq!(code_text(pad), "db 42h dup(0CCh)");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn code_inside_a_function_is_never_data_even_when_it_reads_as_a_string() {
        let path = sample();
        let probe = ChunkProbe::open(&path);
        // До discovery код не доказан: `hABCDhEFGHj`,0 — строка.
        let (linear, _) = probe.chunk(TEXT);
        assert_covers(&linear, TEXT, TEXT + 0x1000);
        let s = at(&linear, TEXT + 0x0A, LineKind::Data);
        assert_eq!(data_directive(s), "db");
        // UTF-16 — строка и до discovery: это факт о байтах.
        assert_eq!(data_directive(at(&linear, TEXT + 0x100, LineKind::Data)), "du");

        probe.finish_discovery();
        let (lines, _) = probe.chunk(TEXT);
        for (addr, text) in [(0x0A, "push 44434241h"), (0x0F, "push 48474645h"), (0x14, "push 0")] {
            let l = at(&lines, TEXT + addr, LineKind::Instruction);
            assert_eq!(code_text(l), text);
        }
        assert!(
            !lines
                .iter()
                .any(|l| l.kind == LineKind::Data && l.address.is_some_and(|a| a < TEXT + 0x3E)),
            "no data inside main's instructions"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn referenced_data_gets_a_sized_label_and_its_xref() {
        let path = sample();
        let probe = ChunkProbe::open(&path);
        probe.finish_discovery();
        let (lines, _) = probe.chunk(RDATA);
        assert_covers(&lines, RDATA, RDATA + 0x1000);
        let s = at(&lines, RDATA, LineKind::Data);
        assert_eq!(code_text(s), "aHelloWorld     db 'Hello, world',0");
        let d = at(&lines, RDATA + 0x10, LineKind::Data);
        assert_eq!(code_text(d), "dword_10002010  dd 12345678h");
        assert!(comment(d).starts_with("DATA XREF: sub_10001000+16h"), "{}", comment(d));
        let zeros = at(&lines, RDATA + 0x14, LineKind::Data);
        assert_eq!(code_text(zeros), "db 0FECh dup(0)");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn the_document_version_moves_when_discovery_changes_the_classification() {
        let path = sample();
        let probe = ChunkProbe::open(&path);
        let mut doc = ListingDoc::new(probe.sections(), "…".into());
        let (linear, arrows) = probe.chunk(TEXT);
        doc.insert_chunk(TEXT, linear.clone(), arrows);
        let before = doc.version();
        let line_before = doc.line_of_addr(TEXT + 0x0A).and_then(|i| doc.line(i)).expect("line");
        assert_eq!(line_before.kind, LineKind::Data);

        // Как `Msg::Functions` в app.rs: чанки забыты и пересобраны.
        probe.finish_discovery();
        doc.clear_chunks();
        let (full, arrows) = probe.chunk(TEXT);
        assert_ne!(full, linear, "discovery changed what the chunk shows");
        doc.insert_chunk(TEXT, full, arrows);
        assert!(doc.version() > before);
        let line_after = doc.line_of_addr(TEXT + 0x0A).and_then(|i| doc.line(i)).expect("line");
        assert_eq!(line_after.kind, LineKind::Instruction);
        let _ = std::fs::remove_file(path);
    }

    /// Записать образец во временный файл с уникальным именем.
    fn write_sample(tag: &str, file: Vec<u8>) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vect-ui-chunk-{tag}-{}-{:?}.dll",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, file).expect("write the sample");
        path
    }

    /// Блок base relocations `HIGHLOW` страницы `page` со смещениями `offs`.
    fn reloc_block(page: u32, offs: &[u16]) -> Vec<u8> {
        let mut b = page.to_le_bytes().to_vec();
        b.extend(((8 + 2 * offs.len()) as u32).to_le_bytes());
        for &o in offs {
            b.extend(((3u16 << 12) | o).to_le_bytes());
        }
        b
    }

    /// Строки листинга с адресом `addr`, кроме строк без комментария.
    fn comments_at(lines: &[Line], addr: u64) -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.address == Some(addr))
            .filter_map(|l| l.comment.as_ref().map(|c| c.text.to_string()))
            .collect()
    }

    /// Пункты 1, 4, 5: слот по релокации в `.rdata` — указатель, даже когда
    /// цель ничем не названа; цель получает строку-метку с тем же именем,
    /// что у операнда, и IDA-список `DATA XREF` по строке на ссылку (не
    /// больше `XREF_LINES`, у последней — ` ...`). Всё это — факты о байтах:
    /// видно и до discovery.
    #[test]
    fn a_relocated_slot_points_at_unnamed_data_which_gets_the_same_label_and_its_xrefs() {
        let mut rdata = vec![0u8; 0x1000];
        for i in 0..9 {
            rdata[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&0x1000_2200u32.to_le_bytes());
        }
        rdata[0x200..0x204].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        let offs: Vec<u16> = (0..9).map(|i| 0x100 + i * 4).collect();
        let reloc = reloc_block(0x2000, &offs);
        let path = write_sample("reloc", pe32_with(&[0xC3], &rdata, 0x1000, Some(&reloc)));
        let probe = ChunkProbe::open(&path);
        let (lines, _) = probe.chunk(RDATA);
        assert_covers(&lines, RDATA, RDATA + 0x1000);

        for i in 0..9u64 {
            let p = at(&lines, RDATA + 0x100 + i * 4, LineKind::Data);
            assert_eq!(code_text(p), "dd offset unk_10002200", "slot {i}");
            let t = p.operands.iter().find(|t| t.text == "unk_10002200").expect("target");
            assert_eq!(t.link, Some(egui_listing::LinkTarget::Address(RDATA + 0x200)));
        }
        let target = at(&lines, RDATA + 0x200, LineKind::Data);
        assert_eq!(target.label_token().map(|t| t.text.as_str()), Some("unk_10002200"));
        let xrefs = comments_at(&lines, RDATA + 0x200);
        assert_eq!(xrefs.len(), crate::data_items::XREF_LINES, "{xrefs:#?}");
        assert_eq!(xrefs[0], "DATA XREF: .rdata:10002100 \u{2191}o");
        assert_eq!(xrefs[1], ".rdata:10002104 \u{2191}o");
        assert!(xrefs[7].ends_with(" ..."), "nine refs, eight shown: {xrefs:#?}");
        // Продолжения — в колонке комментариев, за строкой элемента.
        let i = lines.iter().position(|l| std::ptr::eq(l, target)).expect("target line");
        assert!(lines[i + 1..i + 8].iter().all(|l| l.kind == LineKind::Comment
            && l.address == Some(RDATA + 0x200)
            && l.has_code()));
        let _ = std::fs::remove_file(path);
    }

    /// Пункт 2: строка, пересекающая границу чанков, — одна строка листинга
    /// в чанке её начала; следующий чанк начинается за ней, байты покрыты
    /// ровно по разу, и адрес внутри хвоста ведёт на её строку.
    #[test]
    fn a_string_across_a_chunk_boundary_is_one_line_and_the_next_chunk_starts_after_it() {
        let text = "A long string that crosses the chunk boundary";
        let mut rdata = vec![0u8; 0x2000];
        rdata[0xFF0..0xFF0 + text.len()].copy_from_slice(text.as_bytes());
        let path = write_sample("seam", pe32_with(&[0xC3], &rdata, 0x2000, None));
        let probe = ChunkProbe::open(&path);
        let start = RDATA + 0xFF0;
        let end = start + text.len() as u64 + 1;
        let (a, arrows_a) = probe.chunk(RDATA);
        let (b, arrows_b) = probe.chunk(RDATA + 0x1000);
        assert_covers(&a, RDATA, end);
        assert_covers(&b, end, RDATA + 0x2000);
        let s = at(&a, start, LineKind::Data);
        assert_eq!(code_text(s), format!("aALongStringTha db '{text}',0"));
        assert_eq!(s.bytes.len(), text.len() + 1);

        let mut doc = ListingDoc::new(probe.sections(), "…".into());
        doc.insert_chunk(RDATA, a, arrows_a);
        doc.insert_chunk(RDATA + 0x1000, b, arrows_b);
        let line = doc.line_of_addr(start).expect("the string line");
        assert_eq!(doc.line_of_addr(RDATA + 0x1005), Some(line), "the tail is the string");
        assert_eq!(
            doc.line_of_addr(end).and_then(|i| doc.line(i)).and_then(|l| l.address),
            Some(end)
        );
        let _ = std::fs::remove_file(path);
    }

    /// Пункт 2, край секции (у дампа секция — захваченный регион): строка
    /// у конца секции кончается с ней, даже если терминатор — в следующей.
    #[test]
    fn a_string_at_the_end_of_a_section_stays_inside_it() {
        let mut rdata = vec![0u8; 0x1000];
        rdata[0xFF8..].copy_from_slice(b"ABCDEFGH");
        let reloc = reloc_block(0x2000, &[]);
        let path = write_sample("edge", pe32_with(&[0xC3], &rdata, 0x1000, Some(&reloc)));
        let probe = ChunkProbe::open(&path);
        let (lines, _) = probe.chunk(RDATA);
        assert_covers(&lines, RDATA, RDATA + 0x1000);
        let s = at(&lines, RDATA + 0xFF8, LineKind::Data);
        assert_eq!(
            code_text(s).split_whitespace().collect::<Vec<_>>(),
            ["aAbcdefgh", "db", "'ABCDEFGH'"],
            "no terminator: it lies in .reloc"
        );
        let (next, _) = probe.chunk(RDATA + 0x1000);
        assert_eq!(next.iter().find_map(|l| l.address), Some(RDATA + 0x1000), "{next:#?}");
        let _ = std::fs::remove_file(path);
    }

    /// Пункты 1 и 7: инструкция внутри функции, на которую указывает слот
    /// данных, получает метку `loc_X:` — ту же, что в операнде слота; код
    /// в промежутке, до которого discovery не дошла, после неё приглушён.
    #[test]
    fn a_data_pointer_into_a_function_labels_the_instruction_and_gap_code_is_dimmed() {
        let mut text = vec![0u8; 0x1000];
        let code: Vec<u8> = [&[0x31, 0xC0][..], &[0x90; 9], &[0x40], &[0xC3]].concat();
        text[..code.len()].copy_from_slice(&code);
        text[0x40..0x45].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x5D, 0xC3]);
        let mut rdata = vec![0u8; 0x1000];
        rdata[0x10..0x14].copy_from_slice(&0x1000_100Bu32.to_le_bytes());
        let reloc = reloc_block(0x2000, &[0x10]);
        let path = write_sample("valref", pe32_with(&text, &rdata, 0x1000, Some(&reloc)));
        let probe = ChunkProbe::open(&path);
        let (linear, _) = probe.chunk(TEXT);
        assert!(!at(&linear, TEXT + 0x40, LineKind::Instruction).dim, "nothing is proven yet");
        let funcs = probe.finish_discovery();
        assert_eq!(funcs, vec![TEXT], "the slot is not a function start: {funcs:x?}");
        let (lines, _) = probe.chunk(TEXT);
        assert_covers(&lines, TEXT, TEXT + 0x1000);
        let label = at(&lines, TEXT + 0x0B, LineKind::BlockLabel);
        assert_eq!(code_text(label), "loc_1000100B:");
        assert!(!at(&lines, TEXT + 0x0B, LineKind::Instruction).dim);
        let gap = at(&lines, TEXT + 0x40, LineKind::Instruction);
        assert_eq!(code_text(gap), "push ebp");
        assert!(gap.dim, "code outside every function is dimmed");
        let (data, _) = probe.chunk(RDATA);
        assert_eq!(code_text(at(&data, RDATA + 0x10, LineKind::Data)), "dd offset loc_1000100B");
        let _ = std::fs::remove_file(path);
    }

    /// Пункт 6 на настоящем образе (есть на каждой Windows):
    /// `msvcp140.dll` x64 — vftable `off … dq offset sub_…` с именем класса,
    /// указатель на COL перед ним, COL/TypeDescriptor заголовком и полями,
    /// `UNWIND_INFO` по записи `.pdata`. Нет файла — пропуск через
    /// `test_input` (в строгом режиме xtask — падение).
    #[test]
    fn msvc_rtti_vftables_and_unwind_info_render_as_named_structures() {
        let path = std::path::Path::new(r"C:\Windows\System32\msvcp140.dll");
        if !vect_image::test_input::present(path) {
            return;
        }
        let probe = ChunkProbe::open(path);
        let funcs = probe.finish_discovery();
        let layout = probe.layout_at(funcs[0]);
        let find = |kind: LayoutKind| {
            layout.iter().find(|x| x.1 == kind).map(|x| (x.0, x.2.clone())).expect("present")
        };
        let lines_of = |addr: u64| {
            let (mut lines, _) = probe.chunk(ListingDoc::chunk_key(addr));
            // Структура у конца чанка может начаться в прошлом.
            let (prev, _) = probe.chunk(ListingDoc::chunk_key(addr) - CHUNK);
            lines.extend(prev);
            lines
        };

        let (vft, symbol) = find(LayoutKind::VTable);
        let lines = lines_of(vft);
        let first = at(&lines, vft, LineKind::Data);
        assert_eq!(first.label_token().map(|t| t.text.as_str()), Some(symbol.as_str()));
        assert!(code_text(first).contains("dq offset sub_"), "{}", code_text(first));
        assert!(comment(first).ends_with("::`vftable'"), "{}", comment(first));
        let col = at(&lines, vft - 8, LineKind::Data);
        assert!(code_text(col).starts_with("dq offset ??_R4"), "{}", code_text(col));

        let (col, symbol) = find(LayoutKind::CompleteObjectLocator);
        let lines = lines_of(col);
        let header = at(&lines, col, LineKind::BlockLabel);
        assert_eq!(
            code_text(header).split_whitespace().collect::<Vec<_>>(),
            [symbol.as_str(), "RTTICompleteObjectLocator"]
        );
        assert!(comment(header).contains("RTTI Complete Object Locator"), "{}", comment(header));
        assert_eq!(comment(at(&lines, col, LineKind::Data)), "signature");
        let td = at(&lines, col + 12, LineKind::Data);
        assert!(code_text(td).starts_with("dd rva ??_R0"), "{}", code_text(td));
        // Пункт 3: поле-RVA — ссылка: у дескриптора `DATA XREF` на это поле.
        let target = td
            .operands
            .iter()
            .find_map(|t| match t.link {
                Some(egui_listing::LinkTarget::Address(a)) => Some(a),
                _ => None,
            })
            .expect("the field links its target");
        let xrefs = comments_at(&lines_of(target), target).join("\n");
        assert!(xrefs.contains(&format!("{:X} ", col + 12)), "{xrefs}");

        let (td, _) = find(LayoutKind::TypeDescriptor);
        let lines = lines_of(td);
        assert!(code_text(at(&lines, td, LineKind::BlockLabel)).contains("TypeDescriptor"));
        let name = at(&lines, td + 16, LineKind::Data);
        assert!(code_text(name).starts_with("db '.?AV"), "{}", code_text(name));

        let unwind = probe.unwind_infos();
        let u = *unwind.first().expect("x64 has UNWIND_INFO");
        let lines = lines_of(u);
        let header = at(&lines, u, LineKind::BlockLabel);
        assert_eq!(code_text(header).split_whitespace().nth(1), Some("UNWIND_INFO"));
        assert!(comment(at(&lines, u, LineKind::Data)).starts_with("version 1"));
        let xrefs = comments_at(&lines, u).join("\n");
        assert!(xrefs.contains("DATA XREF: .pdata:"), "the .pdata entry refers to it: {xrefs}");
    }
}

/// Живая проверка на образе владельца (opt-in): `VECTRE_PROBE=<путь>`
/// `VECTRE_PROBE_ADDR=<hex>` [`VECTRE_PROBE_FULL=1`] [`VECTRE_PROBE_SPAN=<n>`]
/// `cargo test -p vect-ui --release probe_listing_at -- --ignored
/// --nocapture` печатает строки чанка вокруг адреса — до discovery и (с
/// `FULL`) после, время открытия и сборки чанков, и проверяет стыки `SPAN`
/// соседних чанков (по умолчанию 16): байты покрыты ровно по разу, и
/// элемент данных не режется границей.
#[cfg(test)]
mod probe {
    use crate::line_build::code_text;
    use crate::listing_doc::{CHUNK, ListingDoc};
    use crate::worker::ChunkProbe;
    use egui_listing::LineKind;

    #[test]
    #[ignore = "needs a real image: VECTRE_PROBE, VECTRE_PROBE_ADDR"]
    fn probe_listing_at() {
        // `VECTRE_PROBE_STACK_MB`: стек потока пробы (запросы salsa на
        // большом образе бывают глубокими).
        let mb: usize =
            std::env::var("VECTRE_PROBE_STACK_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        if mb > 0 {
            std::thread::Builder::new()
                .stack_size(mb << 20)
                .spawn(probe_body)
                .expect("probe thread")
                .join()
                .expect("probe");
        } else {
            probe_body();
        }
    }

    fn probe_body() {
        let (Ok(path), Ok(addr)) =
            (std::env::var("VECTRE_PROBE"), std::env::var("VECTRE_PROBE_ADDR"))
        else {
            return;
        };
        let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16).expect("hex address");
        let span: u64 =
            std::env::var("VECTRE_PROBE_SPAN").ok().and_then(|s| s.parse().ok()).unwrap_or(16);
        let t = std::time::Instant::now();
        let probe = ChunkProbe::open(std::path::Path::new(&path));
        eprintln!("open: {:?}", t.elapsed());
        if std::env::var("VECTRE_PROBE_LAYOUT").is_ok() {
            let t = std::time::Instant::now();
            let (sites, refs) = probe.pointer_counts();
            eprintln!(
                "relocations: {sites} pointer slots, {refs} data->data refs in {:?}",
                t.elapsed()
            );
            let t = std::time::Instant::now();
            let items = probe.layout_at(addr);
            eprintln!("layout: {} items in {:?}", items.len(), t.elapsed());
            for kind in [
                vect_db::LayoutKind::VTable,
                vect_db::LayoutKind::CompleteObjectLocator,
                vect_db::LayoutKind::TypeDescriptor,
            ] {
                for (a, k, s) in items.iter().filter(|x| x.1 == kind).take(2) {
                    eprintln!("  {a:X} {k:?} {s}");
                }
            }
        }
        let mut passes = vec![("linear", false)];
        if std::env::var("VECTRE_PROBE_FULL").is_ok() {
            passes.push(("full", true));
        }
        for (name, full) in passes {
            if full {
                let t = std::time::Instant::now();
                let n = probe.finish_discovery().len();
                eprintln!("discovery: {n} functions in {:?}", t.elapsed());
                let t = std::time::Instant::now();
                let refs = probe.code_refs();
                eprintln!("data_refs: {refs} code references in {:?}", t.elapsed());
            }
            let key = ListingDoc::chunk_key(addr);
            let t = std::time::Instant::now();
            let (lines, _) = probe.chunk(key);
            eprintln!("--- {name} --- first chunk {:?}", t.elapsed());
            let i = lines.iter().position(|l| l.address.is_some_and(|a| a >= addr)).unwrap_or(0);
            for l in &lines[i.saturating_sub(4)..(i + 8).min(lines.len())] {
                let c = l.comment.as_ref().map_or(String::new(), |c| format!("  ; {}", c.text));
                eprintln!("{}:{:08X}  {}{c}", l.segment, l.address.unwrap_or(0), code_text(l));
            }
            // Соседние чанки: время и стыки.
            let t = std::time::Instant::now();
            let mut next: Option<u64> = None;
            let mut prev_tail: Vec<egui_listing::Line> = Vec::new();
            let mut worst = std::time::Duration::ZERO;
            for k in 0..span {
                let key = key + k * CHUNK;
                let c = std::time::Instant::now();
                let (lines, _) = probe.chunk(key);
                worst = worst.max(c.elapsed());
                if c.elapsed() > std::time::Duration::from_millis(20) {
                    eprintln!("slow chunk {key:#x}: {:?}", c.elapsed());
                }
                let covered: Vec<(u64, u64)> = lines
                    .iter()
                    .filter(|l| matches!(l.kind, LineKind::Instruction | LineKind::Data))
                    .filter_map(|l| Some((l.address?, l.bytes.len() as u64)))
                    .collect();
                for w in covered.windows(2) {
                    assert!(w[0].0 + w[0].1 <= w[1].0, "overlap inside chunk {key:#x}: {w:x?}");
                }
                if let (Some(n), Some(&(first, _))) = (next, covered.first())
                    && n != first
                    && lines.iter().all(|l| l.kind != LineKind::Comment || l.address != Some(n))
                {
                    eprintln!(
                        "seam {key:#x}: previous chunk ended at {n:#x}, this one starts at {first:#x}"
                    );
                    if full {
                        eprintln!("    crossing at {key:#x}: {:x?}", probe.crossing(key));
                    }
                    for l in prev_tail.iter().chain(lines.iter().take(4)) {
                        eprintln!(
                            "    {:?} {:08X} {} [{}]",
                            l.kind,
                            l.address.unwrap_or(0),
                            code_text(l),
                            l.bytes.len()
                        );
                    }
                }
                next = covered.last().map(|&(a, n)| a + n);
                prev_tail = lines[lines.len().saturating_sub(3)..].to_vec();
            }
            eprintln!("{span} chunks from {key:#x}: {:?} total, worst {worst:?}", t.elapsed());
            // Второй проход: запросы salsa (кадр, сигнатуры, ссылки) уже
            // посчитаны — это цена сборки чанка как такового.
            let t = std::time::Instant::now();
            let mut worst = std::time::Duration::ZERO;
            for k in 0..span {
                let c = std::time::Instant::now();
                let _ = probe.chunk(key + k * CHUNK);
                worst = worst.max(c.elapsed());
            }
            eprintln!("again (memoized): {:?} total, worst {worst:?}", t.elapsed());
        }
    }
}
