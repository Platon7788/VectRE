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

mod gap;
/// Живая проверка на образе владельца (opt-in): `VECTRE_PROBE=<путь>`
/// `VECTRE_PROBE_ADDR=<hex>` [`VECTRE_PROBE_FULL=1`] [`VECTRE_PROBE_SPAN=<n>`]
/// `cargo test -p vect-ui --release probe_listing_at -- --ignored
/// --nocapture` печатает строки чанка вокруг адреса — до discovery и (с
/// `FULL`) после, время открытия и сборки чанков, и проверяет стыки `SPAN`
/// соседних чанков (по умолчанию 16): байты покрыты ровно по разу, и
/// элемент данных не режется границей.
#[cfg(test)]
mod probe;
mod structs;
#[cfg(test)]
mod tests;
mod typed;

use std::collections::{BTreeMap, BTreeSet};

use egui_listing::{Line, LineKind};
use vect_db::LayoutKind;
use vect_disasm::Disassembler;
use vect_image::Image;

use crate::data_items::{DataIndex, ItemComment, TargetName, XrefRef, section_in, xref_comments};
use crate::line_build::{self, NameCtx};
use crate::listing_doc::{CHUNK, ChunkArrow, DocSection, ListingDoc};

use gap::gap_item;
use structs::unwind_len;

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
    /// LST-2: операнды стека с именем кадра по адресу инструкции.
    pub frame: &'a BTreeMap<u64, vect_db::FrameOperand>,
    /// LST-2: откуда прыгают на метку `loc_X` (`CODE XREF: f+52↑j`) — места
    /// переходов и косвенного `jmp` таблицы `switch`, по возрастанию.
    pub jumps: &'a BTreeMap<u64, Vec<u64>>,
    /// LST-2: последняя инструкция функции → её начало (`sub_X endp`).
    pub ends: &'a BTreeMap<u64, u64>,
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
                push_label(ctx, &mut lines, line_build::named_block_label(at, &name, seg), seg);
            } else if !is_func && !is_entry && data.is_ref_target(at) {
                // Цель ссылки-значения (`push offset`, слот данных) внутри
                // функции: метка с тем именем, что видит ссылка.
                let name = match data.data_name(at) {
                    Some(TargetName::Label(n) | TargetName::Data(n)) => n,
                    _ => format!("loc_{at:X}"),
                };
                push_label(ctx, &mut lines, line_build::named_block_label(at, &name, seg), seg);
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
            // LST-2: конец функции — `sub_X endp` и пустая строка (IDA).
            if let Some(&start) = ctx.ends.get(&at) {
                let name =
                    ctx.names.get(&start).cloned().unwrap_or_else(|| format!("sub_{start:X}"));
                lines.push(line_build::function_end(at, start, &name, seg));
                lines.push(line_build::blank(at, seg));
            }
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
    // если перед инструкцией стоит метка, блок открывает она. Между меткой
    // и инструкцией — продолжения её `CODE XREF` (строка на вторую и
    // следующие ссылки, с адресом метки): метка от них не перестаёт быть
    // «перед инструкцией».
    let targets: BTreeSet<u64> = arrows.iter().map(|a| a.to).collect();
    for i in 0..lines.len() {
        let l = &lines[i];
        if l.kind != LineKind::Instruction || !l.address.is_some_and(|a| targets.contains(&a)) {
            continue;
        }
        let before = lines[..i]
            .iter()
            .rev()
            .find(|p| !(p.kind == LineKind::Comment && p.address == l.address));
        let labelled =
            before.is_some_and(|p| p.kind == LineKind::BlockLabel && p.address == l.address);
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
        frame: ctx.frame,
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
    // F21: глобалы и структуры заголовка из карты данных.
    if let Some(types) = data.data_types {
        let from = types.rows.partition_point(|r| r.start < start);
        out.extend(
            types.rows[from..]
                .iter()
                .take_while(|r| r.start < end)
                .filter(|r| data.typed_at(r.start).is_some())
                .map(|r| r.start),
        );
    }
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
        || data.typed_at(at).is_some()
        || data.is_unwind(at)
}

/// Метка строки данных на `at` — то же имя, что видят ссылки.
fn label_at(ctx: &ChunkCtx<'_>, at: u64) -> String {
    ctx.data.item_label(at).unwrap_or_else(|| ctx.data.data_label(at))
}

/// Строка элемента и её комментарии: первый — в строку, остальные —
/// строками-продолжениями (`DATA XREF` по одной на ссылку, как у IDA);
/// комментарий-ссылка ведёт к месту ссылки.
fn push_item(lines: &mut Vec<Line>, mut line: Line, comments: &[ItemComment], seg: &str) {
    let addr = line.address.unwrap_or(0);
    if let Some(first) = comments.first() {
        match line.comment.as_mut() {
            None => line_build::set_item_comment(&mut line, first),
            // Строка уже несёт этот комментарий (`labelled_bytes_row`) —
            // дать ему ссылку.
            Some(t) if t.text == first.text => {
                t.link = first.link.map(egui_listing::LinkTarget::Address);
            }
            Some(_) => {}
        }
    }
    lines.push(line);
    for c in comments.iter().skip(1) {
        lines.push(line_build::linked_continuation(addr, seg, c));
    }
}

/// LST-2: метка в коде и её перекрёстные ссылки, как у IDA: переходы на
/// неё (`CODE XREF: f+52↑j`), затем ссылки как на данные (`DATA XREF:
/// .rdata:X↑o` — слот таблицы `switch`, `push offset`); первая — в строке
/// метки, остальные — ниже, до первой инструкции.
fn push_label(ctx: &ChunkCtx<'_>, lines: &mut Vec<Line>, mut label: Line, seg: &str) {
    let data = ctx.data;
    let at = label.address.unwrap_or(0);
    let code: Vec<XrefRef> = ctx.jumps.get(&at).map_or_else(Vec::new, |froms| {
        froms
            .iter()
            .map(|&from| XrefRef { from, place: data.code_place(from), kind: 'j' })
            .collect()
    });
    let refs = if data.is_ref_target(at) { data.data_xrefs(at) } else { Vec::new() };
    let comments = xref_comments(at, &code, &refs, data.xref_cap);
    if let Some(first) = comments.first() {
        line_build::set_label_comment(&mut label, first);
    }
    lines.push(label);
    for c in comments.iter().skip(1) {
        lines.push(line_build::linked_continuation(at, seg, c));
    }
}
