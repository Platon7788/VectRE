//! F21: строки данных с типом из карты данных модуля (rdex K3) — глобал
//! (`__security_cookie dq …  ; uintptr_t`) или структура заголовка
//! (`_tls_used IMAGE_TLS_DIRECTORY <…>` и байты до её конца). Имя — из
//! артефакта или по соглашению MSVC CRT ([`vect_db::DataTypeRow::label`]);
//! без имени — автоимя адреса, как у прочих данных. Доказательство — в
//! подсказке строки (`worker::chunk`, `ListingDoc::tip_at`).

use egui_listing::Line;

use crate::line_build;

use super::{ChunkCtx, DATA_ROW, label_at, push_item};

/// Строки элемента карты на `at`, не дальше `bound` (граница следующего
/// элемента или чанка); возвращает адрес за нарисованным. `None` — на `at`
/// нет глобала или структуры с типом, или байт нет.
pub(super) fn typed_item(
    ctx: &ChunkCtx<'_>,
    at: u64,
    bound: u64,
    seg: &str,
    lines: &mut Vec<Line>,
) -> Option<u64> {
    let data = ctx.data;
    let row = data.typed_at(at)?;
    let end = row.end.min(bound);
    if end <= at {
        return None;
    }
    let width = row.end - at;
    let label =
        ctx.names.get(&at).cloned().or_else(|| row.label().map(|n| data.shown(n))).unwrap_or_else(
            || {
                if row.kind == "structure" { format!("stru_{at:X}") } else { label_at(ctx, at) }
            },
        );
    let ty = row.ty.as_deref().unwrap_or(row.kind);
    let mut comments = data.item_comments(at, None);
    let head = format!("{ty} · {}", row.tier);
    // UI-4: тип и ступень — в начале первого комментария элемента, а не
    // отдельной строкой перед ним: иначе первая `DATA XREF` уезжала на
    // строку-продолжение, и элемент занимал на строку больше любого другого
    // элемента данных (ссылка первого комментария остаётся его ссылкой).
    match comments.first_mut() {
        Some(first) => first.text = format!("{head} · {}", first.text),
        None => comments.push(crate::data_items::ItemComment::plain(head)),
    }
    // Скаляр ширины директивы — одной строкой `dd`/`dq`.
    if row.kind == "global" && matches!(width, 1 | 2 | 4 | 8) && at + width <= bound {
        let w = width as usize;
        let bytes = ctx.image.bytes_at(at, w)?;
        let value = data.value_at(at, w).unwrap_or(0);
        let line = line_build::value_row(at, Some(&label), w, value, seg, &bytes, None);
        push_item(lines, line, &comments, seg);
        return Some(at + width);
    }
    // Структура или большой глобал — заголовок и байты по 16 до конца
    // элемента (не дальше границы следующего).
    let bytes = ctx.image.bytes_at(at, usize::try_from(end - at).ok()?)?;
    push_item(lines, line_build::struct_header(at, &label, ty, seg, None), &comments, seg);
    for (i, chunk) in bytes.chunks(DATA_ROW as usize).enumerate() {
        lines.push(line_build::data_row(at + (i as u64) * DATA_ROW, chunk, seg));
    }
    Some(end)
}
