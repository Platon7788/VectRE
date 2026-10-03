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
                    lines.push(line_build::data_row(at, &b, seg));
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
        lines.push(line_build::data_row(at, &b, segment_of(at)));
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
///
/// F12: обход кусков образа (`Image::readable_len`), не двоичный поиск по
/// `bytes_at` — тот у PE собирал бы копию на каждую пробу через край
/// сырых данных секции.
fn readable_end(image: &Image, at: u64, end: u64) -> u64 {
    at + image.readable_len(at, end.saturating_sub(at))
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
                &bytes,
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
                    &bytes,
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
            &bytes,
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
            line_build::pointer_row(at, label.as_deref(), ptr, value, &target, seg, &bytes, None);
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
            lines.push(line_build::rva_row(at, target, &name, seg, &bytes));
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
            let line = line_build::value_row(at, Some(&label), w, value, seg, &bytes, None);
            push_item(lines, line, &comments, seg);
            return at + w as u64;
        }
        let n = (bound - at).min(DATA_ROW);
        if let Some(bytes) = image.bytes_at(at, n as usize) {
            let first = comments.first().map(String::as_str);
            let line = line_build::labelled_bytes_row(at, &label, &bytes, seg, first);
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
        let d = ctx.dis.decode_at(&bytes, at);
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
            lines.push(line_build::data_row(at, &bytes, seg));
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
    runtime_function(ctx, at, &bytes, seg)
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
            U32(name) | Word(name) => line_build::field_row(p, w, value, seg, &bytes, name),
            Ref(name) | Ptr(name) => {
                let target_addr = if rva { base.saturating_add(value) } else { value };
                let target = (value != 0).then(|| data.pointer_target(target_addr)).flatten();
                if value == 0 {
                    line_build::field_row(p, w, 0, seg, &bytes, name)
                } else {
                    line_build::ref_field_row(
                        p,
                        rva,
                        w,
                        target_addr,
                        target.as_ref(),
                        seg,
                        &bytes,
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
        lines.push(line_build::field_row(p, 2, value, seg, &b, &text));
        p += 2;
        i += 1;
    }
    if p < codes_end {
        return Some(p);
    }
    if flags & 4 != 0 {
        if p + 12 <= stop
            && let Some(bytes) = ctx.image.bytes_at(p, 12)
            && let Some(line) = runtime_function(ctx, p, &bytes, seg)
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
            &bytes,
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
mod tests;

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
