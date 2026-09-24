//! Обход адресов одного чанка листинга: инструкции функций, данные между
//! ними, заголовки и разделители секций. Каждый байт `[start, end)` чанка
//! покрыт ровно одной строкой `Instruction` / `Data` / дыры, и `bytes`
//! строки — ровно эти байты.
//!
//! Правило классификации — IDA-подобное:
//!
//! 1. **Код, доказанный discovery**, — инструкции CFG функций (`owned`) —
//!    всегда инструкции.
//! 2. **Между ними** — по порядку: строка (`vect_db::strings`, правило
//!    для исполняемых секций — в [`crate::data_items`]), продолжение строки
//!    из прошлого чанка, слот импорта, указатель на известную цель
//!    (`dd offset loc_X` — таблица `switch`), слот RVA x64 (`dd rva
//!    loc_X`), запись `.pdata`, данные со ссылкой кода (`dword_X dd …`,
//!    `unk_X db …`), повтор заполнителя (`align 10h` / `db N dup(0)`).
//! 3. **Остальное** — в исполняемой секции линейная развёртка, в данных —
//!    `db` по 16 байт. Ни то ни другое не перешагивает начала элемента из
//!    п. 2 (строки, цели ссылки, слота импорта): инструкция, наехавшая на
//!    строку, становится `db` своих байт до неё.
//!
//! До конца discovery (`funcs`/`owned` пусты, ссылок нет) работают только
//! факты о байтах: строки, импорты, заполнители.

use std::collections::{BTreeMap, BTreeSet};

use egui_listing::{Line, LineKind};
use vect_disasm::Disassembler;
use vect_image::Image;

use crate::data_items::{DataIndex, TargetName};
use crate::line_build::{self, NameCtx};
use crate::listing_doc::{ChunkArrow, DocSection};

/// Всё, что обход берёт у образа и анализа.
pub(crate) struct ChunkCtx<'a> {
    pub image: &'a Image,
    pub sections: &'a [DocSection],
    pub dis: &'a Disassembler,
    pub names: &'a BTreeMap<u64, String>,
    /// Начала всех функций, по возрастанию.
    pub funcs: &'a [u64],
    /// Инструкции CFG функций в чанке — `(адрес, байты)` по возрастанию.
    pub owned: &'a [(u64, Vec<u8>)],
    /// Метки `loc_X:` чанка.
    pub labels: &'a BTreeSet<u64>,
    pub data: &'a DataIndex<'a>,
    /// Пользовательские комментарии по адресу.
    pub comments: &'a BTreeMap<u64, String>,
}

/// Наименьший повтор заполнителя (`00`/`CC`), который становится одной
/// строкой, — в исполняемой секции (`00 00` — `add [eax],al`, `CC` —
/// `int3`: оба — не код, а набивка) и в данных.
const FILL_MIN_EXEC: u64 = 2;
const FILL_MIN_DATA: u64 = 8;
/// Байт в строке `db` без типа.
const DATA_ROW: u64 = 16;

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
    let segment_of = |addr: u64| {
        ctx.sections
            .iter()
            .find(|s| (s.start..s.end).contains(&addr))
            .map_or("", |s| s.name.as_str())
    };
    let items = item_starts(ctx, start, end);
    let mut lines = prefix;
    let mut arrows = Vec::new();
    let mut at = start;
    let mut oi = 0usize;
    let mut fi = ctx.funcs.partition_point(|&a| a < start);
    while at < end {
        for s in ctx.sections {
            if s.start == at {
                lines.extend(line_build::section_banner(s));
            }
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
            if ctx.labels.contains(&at) {
                lines.push(line_build::block_label(at, segment_of(at)));
            }
            let d = ctx.dis.decode_at(bytes, at);
            lines.push(line_build::instruction(&d, bytes, segment_of(at), &name_ctx(ctx)));
            arrows.extend(line_build::arrow_of(&d));
            at = at.saturating_add((bytes.len() as u64).max(1)).min(end);
            oi += 1;
            continue;
        }

        // Промежуток до ближайшей границы: следующая инструкция функции,
        // начало секции, точка входа, начало функции, конец чанка.
        let mut stop = end.min(ctx.owned.get(oi).map_or(end, |o| o.0));
        if let Some(s) = ctx.sections.iter().map(|s| s.start).filter(|&x| x > at).min() {
            stop = stop.min(s);
        }
        if let Some(e) = entry.filter(|&e| e > at) {
            stop = stop.min(e);
        }
        if fi < ctx.funcs.len() && ctx.funcs[fi] > at {
            stop = stop.min(ctx.funcs[fi]);
        }
        let next = gap_item(ctx, &items, at, stop, segment_of(at), &mut lines, &mut arrows);
        debug_assert!(next > at, "gap_item must advance");
        at = next.max(at + 1);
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

/// Начала элементов данных в чанке, через которые не шагает ни `db`, ни
/// линейная развёртка: строки, цели ссылок кода, слоты импортов.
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

/// Имя данных по адресу: пользовательское (overlay) — главнее.
fn label_for(ctx: &ChunkCtx<'_>, addr: u64, generated: String) -> String {
    ctx.names.get(&addr).cloned().unwrap_or(generated)
}

/// Одна строка (или несколько) промежутка `[at, stop)`; возвращает адрес
/// за покрытым.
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
    let executable = data.section_of(at).is_some_and(|s| s.executable);
    let room = stop - at;

    // 1. Строка с начала.
    if let Some(s) = data.string_at(at) {
        let full = data.full_bytes(s);
        let n = full.min(room);
        if let Some(bytes) = image.bytes_at(at, n as usize) {
            let unit = DataIndex::unit(s);
            let chars = (n.min(DataIndex::text_bytes(s)) / unit) as usize;
            let terminated = n == full && data.terminated(s);
            let label = label_for(ctx, at, data.string_name(s));
            let comment = data.item_comment(at, Some(&s.text));
            lines.push(line_build::string_row(
                at,
                Some(&label),
                unit == 2,
                &s.text[..chars],
                terminated,
                bytes,
                seg,
                comment.as_deref(),
            ));
            return at + n;
        }
    }
    // 2. Продолжение строки, начатой раньше (прошлый чанк).
    if let Some((s, off)) = data.string_containing(at) {
        let unit = DataIndex::unit(s);
        let text_bytes = DataIndex::text_bytes(s);
        let full = data.full_bytes(s);
        if off.is_multiple_of(unit) && off < text_bytes {
            let n = (full - off).min(room);
            if let Some(bytes) = image.bytes_at(at, n as usize) {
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
        && room >= ptr as u64
        && let Some(bytes) = image.bytes_at(at, ptr)
    {
        let value = data.value_at(at, ptr).unwrap_or(0);
        let xref = data.xref_text(at);
        lines.push(line_build::import_row(
            at,
            short,
            full,
            ptr,
            value,
            seg,
            bytes,
            xref.as_deref(),
        ));
        return at + ptr as u64;
    }
    // 4. Указатель на известную цель.
    if let Some(line) = pointer_item(ctx, at, room, seg) {
        lines.push(line);
        return at + ptr as u64;
    }
    // 4b. Слот таблицы RVA (x64 `switch`) в коде.
    if executable
        && ptr == 8
        && at.is_multiple_of(4)
        && room >= 4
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
    // 5. Запись `.pdata` (x64).
    if let Some(line) = pdata_item(ctx, at, room, seg) {
        lines.push(line);
        return at + 12;
    }
    // 6. Данные, на которые ссылается код.
    if data.is_ref_target(at) {
        let comment = data.item_comment(at, None);
        let label = label_for(ctx, at, data.data_label(at));
        if let Some(w) = data.access_width(at).filter(|&w| w as u64 <= room)
            && let Some(bytes) = image.bytes_at(at, w)
        {
            let value = data.value_at(at, w).unwrap_or(0);
            lines.push(line_build::value_row(
                at,
                Some(&label),
                w,
                value,
                seg,
                bytes,
                comment.as_deref(),
            ));
            return at + w as u64;
        }
        let bound = boundary(items, at, stop);
        let n = (bound - at).min(DATA_ROW);
        if let Some(bytes) = image.bytes_at(at, n as usize) {
            lines.push(line_build::labelled_bytes_row(at, &label, bytes, seg, comment.as_deref()));
            return at + n;
        }
    }
    let bound = boundary(items, at, stop);
    // 7. Повтор заполнителя.
    if let Some(next) = fill_item(ctx, at, bound, executable, seg, lines) {
        return next;
    }
    // 8. Код вне функций — линейная развёртка до границы элемента.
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
        lines.push(line_build::instruction(&d, &bytes[..len], seg, &name_ctx(ctx)));
        arrows.extend(line_build::arrow_of(&d));
        return at + len as u64;
    }
    // 9. Данные без типа — `db` до 16 байт, не дальше границы элемента и
    // не дальше следующего слота, похожего на указатель.
    let mut n = (bound - at).min(DATA_ROW - at % DATA_ROW);
    let mut slot = at.next_multiple_of(ptr as u64);
    while slot < at + n {
        if slot > at && pointer_item(ctx, slot, stop - slot, seg).is_some() {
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

/// `dd offset name` на `at`, если слот выровнен и указывает на известную
/// цель.
fn pointer_item(ctx: &ChunkCtx<'_>, at: u64, room: u64, seg: &str) -> Option<Line> {
    let data = ctx.data;
    let ptr = data.ptr;
    if !at.is_multiple_of(ptr as u64) || room < ptr as u64 {
        return None;
    }
    let value = data.value_at(at, ptr)?;
    let target = if ctx.labels.contains(&value) && ctx.names.get(&value).is_none() {
        TargetName::Label(format!("loc_{value:X}"))
    } else {
        data.pointer_target(value)?
    };
    let bytes = ctx.image.bytes_at(at, ptr)?;
    let label = data.is_ref_target(at).then(|| label_for(ctx, at, data.data_label(at)));
    let comment = data.item_comment(at, None);
    Some(line_build::pointer_row(
        at,
        label.as_deref(),
        ptr,
        value,
        &target,
        seg,
        bytes,
        comment.as_deref(),
    ))
}

/// `RUNTIME_FUNCTION` в `.pdata` x64: 12 байт `{begin, end, unwind}`.
fn pdata_item(ctx: &ChunkCtx<'_>, at: u64, room: u64, seg: &str) -> Option<Line> {
    let sec = ctx.data.section_of(at)?;
    if sec.name != ".pdata" || !(at - sec.start).is_multiple_of(12) || room < 12 {
        return None;
    }
    let bytes = ctx.image.bytes_at(at, 12)?;
    let rd = |i: usize| {
        u64::from(u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]))
    };
    let base = ctx.image.base();
    let begin = base.saturating_add(rd(0));
    let end = base.saturating_add(rd(4));
    let unwind = base.saturating_add(rd(8));
    if end <= begin || !ctx.data.in_sections(begin) {
        return None;
    }
    let name = ctx.names.get(&begin).cloned().unwrap_or_else(|| format!("sub_{begin:X}"));
    Some(line_build::runtime_function_row(at, begin, &name, end, unwind, seg, bytes))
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
    let want = usize::try_from(bound - at).unwrap_or(usize::MAX);
    let bytes = ctx.image.bytes_at(at, want)?;
    let run = bytes.iter().take_while(|&&b| b == first).count() as u64;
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

    const BASE: u64 = 0x1000_0000;
    const TEXT: u64 = BASE + 0x1000;
    const RDATA: u64 = BASE + 0x2000;
    const WIDE: &str = "CClientSocket::OnUserConnect";

    /// PE32 x86: `.text` (RX) по RVA 0x1000 и `.rdata` (R) по 0x2000, по
    /// странице каждая; вход — начало `.text`.
    fn pe32(text: &[u8], rdata: &[u8]) -> Vec<u8> {
        let w16 = |f: &mut [u8], at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |f: &mut [u8], at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let mut f = vec![0u8; 0x400 + 0x2000];
        f[0..2].copy_from_slice(b"MZ");
        w32(&mut f, 0x3C, 0x80);
        f[0x80..0x84].copy_from_slice(b"PE\0\0");
        let fh = 0x84;
        w16(&mut f, fh, 0x014C);
        w16(&mut f, fh + 2, 2);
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
        w32(&mut f, oh + 0x38, 0x3000);
        w32(&mut f, oh + 0x3C, 0x400);
        w16(&mut f, oh + 0x44, 3);
        w32(&mut f, oh + 0x5C, 16);
        let sh = oh + 0xE0;
        let table: [(&[u8], u32, u32, u32); 2] =
            [(b".text", 0x1000, 0x400, 0x6000_0020), (b".rdata", 0x2000, 0x1400, 0x4000_0040)];
        for (i, (name, rva, raw, chars)) in table.into_iter().enumerate() {
            let at = sh + i * 40;
            f[at..at + name.len()].copy_from_slice(name);
            w32(&mut f, at + 8, 0x1000);
            w32(&mut f, at + 12, rva);
            w32(&mut f, at + 16, 0x1000);
            w32(&mut f, at + 20, raw);
            w32(&mut f, at + 36, chars);
        }
        f[0x400..0x400 + text.len()].copy_from_slice(text);
        f[0x1400..0x1400 + rdata.len()].copy_from_slice(rdata);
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
}

/// Живая проверка на образе владельца (opt-in): `VECTRE_PROBE=<путь>`
/// `VECTRE_PROBE_ADDR=<hex>` [`VECTRE_PROBE_FULL=1`] `cargo test -p vect-ui
/// probe_listing_at -- --ignored --nocapture` печатает строки чанка вокруг
/// адреса — до discovery и (с `FULL`) после.
#[cfg(test)]
mod probe {
    use crate::line_build::code_text;
    use crate::listing_doc::ListingDoc;
    use crate::worker::ChunkProbe;

    #[test]
    #[ignore = "needs a real image: VECTRE_PROBE, VECTRE_PROBE_ADDR"]
    fn probe_listing_at() {
        let (Ok(path), Ok(addr)) =
            (std::env::var("VECTRE_PROBE"), std::env::var("VECTRE_PROBE_ADDR"))
        else {
            return;
        };
        let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16).expect("hex address");
        let probe = ChunkProbe::open(std::path::Path::new(&path));
        let mut passes = vec![("linear", false)];
        if std::env::var("VECTRE_PROBE_FULL").is_ok() {
            passes.push(("full", true));
        }
        for (name, full) in passes {
            if full {
                let t = std::time::Instant::now();
                let n = probe.finish_discovery().len();
                eprintln!("discovery: {n} functions in {:?}", t.elapsed());
            }
            let (lines, _) = probe.chunk(ListingDoc::chunk_key(addr));
            eprintln!("--- {name} ---");
            let i = lines.iter().position(|l| l.address.is_some_and(|a| a >= addr)).unwrap_or(0);
            for l in &lines[i.saturating_sub(4)..(i + 8).min(lines.len())] {
                let c = l.comment.as_ref().map_or(String::new(), |c| format!("  ; {}", c.text));
                eprintln!("{}:{:08X}  {}{c}", l.segment, l.address.unwrap_or(0), code_text(l));
            }
        }
    }
}
