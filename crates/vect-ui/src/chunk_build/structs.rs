//! Структуры в данных: слоты указателей, .pdata/RUNTIME_FUNCTION, структуры RTTI, UNWIND_INFO x64.

use egui_listing::Line;
use rdex::facts::{UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UnwindCode};
use vect_db::LayoutKind;

#[cfg(doc)]
use crate::data_items::DataIndex;
use crate::data_items::TargetName;
use crate::line_build;

use super::{ChunkCtx, DATA_ROW, label_at, push_item};

/// Слот-указатель на `at` (выровнен, помещается до `bound`) и имя его
/// цели. Указатель — слот по релокации в данных (цель названа ссылкой,
/// [`DataIndex::data_name`]), слот vftable, или слот, чья цель уже
/// названа (функция, метка, строка, импорт, данные со ссылкой).
pub(super) fn pointer_slot(ctx: &ChunkCtx<'_>, at: u64, bound: u64) -> Option<(u64, TargetName)> {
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

/// `RUNTIME_FUNCTION` директории исключений x64: 12 байт `{begin, end,
/// unwind}`. Где директория — из заголовков модуля
/// (`Image::exception_directory_at`, F30), не по имени секции `.pdata`.
pub(super) fn pdata_item(ctx: &ChunkCtx<'_>, at: u64, bound: u64, seg: &str) -> Option<Line> {
    let (start, end) = ctx.image.exception_directory_at(at)?;
    if at < start || !(at - start).is_multiple_of(12) || at + 12 > bound.min(end) {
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
pub(super) fn struct_item(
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
    let header = line_build::struct_header(at, &data.shown(&item.symbol), type_name, seg, None);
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

/// Текст кода раскрутки, разобранного rdex, и сколько слотов он занимает.
/// Число слотов — раскладка, не смысл: у `ALLOC_LARGE` его говорит `OpInfo`
/// первого слота (0 — размер/8 в одном слоте, 1 — 32 бита в двух), у
/// `SAVE_*` — чётность кода операции (`_FAR` — нечётный, три слота).
fn unwind_code_text(code: &UnwindCode, raw: [u8; 2]) -> (String, usize) {
    let (op, info) = (raw[1] & 15, raw[1] >> 4);
    let reg = |r: u8| REG64[usize::from(r & 15)];
    let far = |near: usize| if op & 1 == 1 { near + 1 } else { near };
    match *code {
        UnwindCode::PushNonvol { reg: r, .. } => (format!("UWOP_PUSH_NONVOL {}", reg(r)), 1),
        UnwindCode::AllocLarge { size, .. } => {
            (format!("UWOP_ALLOC_LARGE {size:X}h"), if info == 0 { 2 } else { 3 })
        }
        UnwindCode::AllocSmall { size, .. } => (format!("UWOP_ALLOC_SMALL {size:X}h"), 1),
        UnwindCode::SetFpreg { .. } => ("UWOP_SET_FPREG".into(), 1),
        UnwindCode::SaveNonvol { reg: r, disp, .. } => {
            let name = if op & 1 == 1 { "UWOP_SAVE_NONVOL_FAR" } else { "UWOP_SAVE_NONVOL" };
            (format!("{name} {}, [frame+{disp:X}h]", reg(r)), far(2))
        }
        UnwindCode::SaveXmm128 { reg: r, disp, .. } => {
            let name = if op & 1 == 1 { "UWOP_SAVE_XMM128_FAR" } else { "UWOP_SAVE_XMM128" };
            (format!("{name} xmm{r}, [frame+{disp:X}h]"), far(2))
        }
        UnwindCode::PushMachframe { error_code, .. } => {
            let tail = if error_code { " (error code)" } else { "" };
            (format!("UWOP_PUSH_MACHFRAME{tail}"), 1)
        }
        UnwindCode::Epilog { offset, info, operand } => {
            let at_end = if info & 1 == 1 { ", at end" } else { "" };
            (format!("UWOP_EPILOG size {offset:X}h{at_end}, next {operand:X}h"), 2)
        }
    }
}

/// Длина `UNWIND_INFO` на `at` в байтах: заголовок, слоты кодов (чётное
/// число), обработчик (`dd rva`) или цепная `RUNTIME_FUNCTION`.
pub(super) fn unwind_len(ctx: &ChunkCtx<'_>, at: u64) -> Option<u64> {
    let hdr = ctx.image.bytes_at(at, 4)?;
    let count = u64::from(hdr[2]);
    let flags = hdr[0] >> 3;
    let tail = if flags & UNW_FLAG_CHAININFO != 0 {
        12
    } else if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
        4
    } else {
        0
    };
    Some(4 + 2 * (count + (count & 1)) + tail)
}

/// `UNWIND_INFO` x64 на `at`: заголовок, четыре байта полей, коды
/// раскрутки по `dw`, затем обработчик (`dd rva`) или цепная запись
/// `RUNTIME_FUNCTION`.
pub(super) fn unwind_item(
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
    let count = hdr[2];
    let flags = hdr[0] >> 3;
    // F30 (rdex FACTS 27): смысл полей и кодов — `read_unwind_info_typed`
    // (через `Image::unwind_info`), свой декодер `UWOP_*` удалён. Отказ
    // rdex — в строке версии, слоты тогда без расшифровки.
    let info = ctx.image.unwind_info(module_base(ctx, at), at);
    let comments = data.item_comments(at, None);
    let name = label_at(ctx, at);
    push_item(
        lines,
        line_build::struct_header(at, &name, "UNWIND_INFO", seg, None),
        &comments,
        seg,
    );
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
    match &info {
        Ok(u) => {
            let mut flag_names = Vec::new();
            for (bit, name) in [
                (UNW_FLAG_EHANDLER, "EHANDLER"),
                (UNW_FLAG_UHANDLER, "UHANDLER"),
                (UNW_FLAG_CHAININFO, "CHAININFO"),
            ] {
                if u.flags & bit != 0 {
                    flag_names.push(name);
                }
            }
            let flag_text =
                if flag_names.is_empty() { "none".into() } else { flag_names.join("|") };
            let frame_text = match u.frame_register {
                None => "no frame register".to_owned(),
                Some((r, off)) => format!(
                    "frame register {}, offset {}h",
                    REG64[usize::from(r & 15)],
                    u32::from(off) * 16
                ),
            };
            lines.push(byte(0, &format!("version {}, flags {flag_text}", u.version)));
            lines.push(byte(1, &format!("prolog size {}", u.size_of_prolog)));
            lines.push(byte(2, &format!("{count} unwind code slots")));
            lines.push(byte(3, &frame_text));
        }
        Err(e) => {
            lines.push(byte(0, &format!("refused: {e}")));
            lines.push(byte(1, "prolog size"));
            lines.push(byte(2, &format!("{count} unwind code slots")));
            lines.push(byte(3, "frame register and offset"));
        }
    }
    let codes = info.as_ref().map(|u| u.codes.as_slice()).unwrap_or(&[]);
    let mut next_code = codes.iter();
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
        } else if let Some(code) = next_code.next() {
            let (op, n) = unwind_code_text(code, [b[0], b[1]]);
            operand_left = n - 1;
            format!("prolog+{:X}h: {op}", code.offset())
        } else {
            "unwind code".to_owned()
        };
        lines.push(line_build::field_row(p, 2, value, seg, &b, &text));
        p += 2;
        i += 1;
    }
    if p < codes_end {
        return Some(p);
    }
    if flags & UNW_FLAG_CHAININFO != 0 {
        if p + 12 <= stop
            && let Some(bytes) = ctx.image.bytes_at(p, 12)
            && let Some(line) = runtime_function(ctx, p, &bytes, seg)
        {
            lines.push(line);
            p += 12;
        }
    } else if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0
        && p + 4 <= stop
        && let Some(bytes) = ctx.image.bytes_at(p, 4)
    {
        // Обработчик — `UnwindInfo::handler_rva` rdex; отказ rdex — поле без
        // ссылки (его причина уже в строке версии).
        match info.as_ref().ok().and_then(|u| u.handler_rva) {
            Some(rva) => {
                let target = module_base(ctx, p).saturating_add(u64::from(rva));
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
            }
            None => {
                let value = data.value_at(p, 4).unwrap_or(0);
                lines.push(line_build::field_row(p, 4, value, seg, &bytes, "exception handler"));
            }
        }
        p += 4;
    }
    Some(p)
}
