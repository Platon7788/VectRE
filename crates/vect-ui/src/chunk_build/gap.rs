//! Байты между элементами: дыра (код линейной развёртки или db) и повтор заполнителя.

use egui_listing::Line;

use crate::data_items::{DataIndex, TargetName};
use crate::line_build;
use crate::listing_doc::ChunkArrow;

use super::structs::{pdata_item, pointer_slot, struct_item, unwind_item};
use super::typed::typed_item;
use super::{
    ChunkCtx, DATA_ROW, FILL_MIN_DATA, FILL_MIN_EXEC, boundary, label_at, name_ctx, push_item,
    readable_end, string_extent, struct_end, struct_extent, wants_label,
};

/// Одна строка (или несколько) промежутка `[at, stop)`; возвращает адрес
/// за покрытым (строка может уйти за `stop` — до [`string_extent`]).
#[allow(clippy::too_many_lines)]
pub(super) fn gap_item(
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
            let shown = text_in_bytes(s, 0, n.min(DataIndex::text_bytes(s)));
            let terminated = n == data.full_bytes(s) && data.terminated(s);
            let label = ctx.names.get(&at).cloned().unwrap_or_else(|| data.string_name(s));
            let comments = data.item_comments(at, Some(&s.text));
            let line = line_build::string_row(
                at,
                Some(&label),
                unit == 2,
                shown,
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
                let shown = text_in_bytes(s, off, (off + n).min(text_bytes));
                let terminated = off + n == full && data.terminated(s);
                lines.push(line_build::string_row(
                    at,
                    None,
                    unit == 2,
                    shown,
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
            xref.as_ref().map(|c| c.text.as_str()),
        ));
        // Комментарий ведёт к первой ссылке (LST-2).
        if let Some(a) = xref.and_then(|c| c.link)
            && let Some(comment) = lines.last_mut().and_then(|l| l.comment.as_mut())
        {
            comment.link = Some(egui_listing::LinkTarget::Address(a));
        }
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
    // 4b. F21: глобал или структура заголовка из карты данных — с типом.
    if let Some(next) = typed_item(ctx, at, bound, seg, lines) {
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
            let first = comments.first().map(|c| c.text.as_str());
            let line = line_build::labelled_bytes_row(at, &label, &bytes, seg, first);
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

/// Часть текста строки, чьи байты кодировки лежат в `[from, to)` от её
/// начала: строка, разрезанная чанком, показывается по своим байтам, а
/// не «байт ÷ ширина» символов (кириллица UTF-8, иероглифы, суррогаты —
/// больше байт на знак; срез по такому счёту — паника на границе знака).
fn text_in_bytes(s: &vect_db::FoundString, from: u64, to: u64) -> &str {
    let mut at = 0u64;
    let (mut lo, mut hi) = (None, s.text.len());
    for (i, c) in s.text.char_indices() {
        if lo.is_none() && at >= from {
            lo = Some(i);
        }
        let len = s.kind.encode(c.encode_utf8(&mut [0; 4])).len() as u64;
        if at + len > to {
            hi = i;
            break;
        }
        at += len;
    }
    let lo = lo.unwrap_or(s.text.len()).min(hi);
    &s.text[lo..hi]
}

#[cfg(test)]
mod tests {
    use vect_db::{FoundString, StringKind};

    #[test]
    fn a_string_cut_by_the_chunk_is_cut_at_its_bytes() {
        let s = |kind: StringKind, text: &str| FoundString {
            addr: 0,
            kind,
            bytes: kind.encode(text).len() as u32,
            text: text.into(),
        };
        // UTF-8: «か» — три байта; пять байт — один знак, не срез посреди
        // второго.
        let u8s = s(StringKind::Utf8, "かなcd");
        assert_eq!(super::text_in_bytes(&u8s, 0, 5), "か");
        assert_eq!(super::text_in_bytes(&u8s, 0, 6), "かな");
        assert_eq!(super::text_in_bytes(&u8s, 6, 8), "cd");
        // UTF-16: суррогатная пара — четыре байта.
        let w = s(StringKind::Utf16Le, "a😀b");
        assert_eq!(super::text_in_bytes(&w, 0, 6), "a😀");
        assert_eq!(super::text_in_bytes(&w, 6, 8), "b");
    }
}
