//! Строки по ссылке (STR-2, дизайн 2026-10-05 §6.3): начало строки даёт
//! ссылка — инструкция (`push offset s`, `lea rdx, [s]`, `mov ecx, s`,
//! обращение `movups xmm0, [s]`) или слот-указатель по релокации (`dd
//! offset s`), — и строгость скана, нужная там, где начала никто не знает,
//! здесь снимается: строка от одного знака, без буквы и цифры (`"\n"`),
//! иероглифы и хангыль без каны и пробела, UTF-16BE не только ASCII, в
//! исполняемой секции (`.ncg0` `Engine.dll`). Остаются: выравнивание вида,
//! терминатор (длина «из использования» — поток значений, не здесь) и
//! признаки шума, которые о начале не говорят (узкий набор байт у
//! иероглифов, латиница со сдвигом, узкий текст парами, смесь письмён).
//!
//! Скан главнее: цель внутри строки скана — не новая строка; начало
//! функции и байты её кода — не строка; строка по ссылке, задевшая строку
//! скана, выпадает.

use std::collections::BTreeMap;

use super::plausible::{Rules, ascii_text, byte_poor_ideographs, plausible, text_char};
use super::scan::{Try, at, utf8_seq, utf16_at, utf32_text};
use super::{FoundString, MIN_LEN, StringKind};

/// Сколько байт читается от цели ссылки: строки длиннее не бывают (у
/// длиннее нет терминатора в окне — не строка).
pub(super) const READ_MAX: u64 = 1 << 16;

/// Что известно о цели по ссылкам.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Evidence {
    /// Адрес взят как значение (`offset`) или лежит в слоте-указателе:
    /// строка от одного знака.
    pub taken: bool,
    /// Наибольшая ширина обращения к памяти по адресу (`0` — не было).
    pub access: u8,
}

/// Цели ссылок с тем, что о них известно.
pub(super) fn targets(refs: &[&[crate::DataRef]]) -> BTreeMap<u64, Evidence> {
    use crate::DataRefKind as K;
    let mut out: BTreeMap<u64, Evidence> = BTreeMap::new();
    for r in refs.iter().flat_map(|r| r.iter()) {
        let e = out.entry(r.to).or_default();
        match r.kind {
            K::Offset | K::Pointer => e.taken = true,
            K::Access => e.access = e.access.max(r.size),
            K::Rva => {}
        }
    }
    out.retain(|_, e| e.taken || e.access > 0);
    out
}

/// 8-битная строка с начала `bytes`: текст, байты без терминатора, есть ли
/// многобайтные UTF-8.
fn narrow(bytes: &[u8], zero_after: bool) -> Option<(String, usize, bool)> {
    let (mut i, mut multi) = (0usize, false);
    loop {
        // ESC — только в начале или перед `[` (CSI), и в строке не короче
        // четырёх байт: `` `\x1b `` — байты RVA таблицы SafeSEH.
        if bytes.get(i) == Some(&0x1b) && i != 0 && bytes.get(i + 1) != Some(&b'[') {
            return None;
        }
        match bytes.get(i) {
            // ESC (литерал Lua с ESC в начале, управляющие последовательности
            // терминала) — по ссылке тоже текст.
            Some(&b) if ascii_text(b) || b == 0x1b => i += 1,
            Some(&b) if b >= 0x80 => match utf8_seq(bytes, i) {
                Some((n, c)) if text_char(c) => {
                    i += n;
                    multi = true;
                }
                _ => return None,
            },
            _ => break,
        }
    }
    let esc = bytes[..i].contains(&0x1b);
    (i > 0 && at(bytes, zero_after, i) == Some(0) && (!esc || i >= 4))
        .then(|| (String::from_utf8_lossy(&bytes[..i]).into_owned(), i, multi))
}

/// Короткая строка (меньше [`MIN_LEN`] знаков) — в пуле литералов: за её
/// терминатором и нулями выравнивания (не дальше 16 байт) идёт текст —
/// следующий литерал (`"r\0\0\0" "\x1bLua"`). Поле структуры за ним не
/// текст: `UNICODE_STRING` (`4\06\0` — длины, затем адрес буфера), счётчик
/// `0x30` с нулями — «строки» `46` и `0` на System32.
fn in_literal_pool(bytes: &[u8], full: usize) -> bool {
    // Нули выравнивания — меньше восьми; затем текст с терминатором.
    let Some(pad) = bytes.iter().skip(full).take(8).position(|&b| b != 0) else {
        return false;
    };
    // Следующий литерал — узкий (ASCII, UTF-8) или широкий (`"r\0…"` и за
    // ним `L"中文…"`).
    let at = full + pad;
    let next = &bytes[at.min(bytes.len())..];
    narrow(next, false).is_some()
        || matches!(utf16_at(next, false, 0, false, &Rules::referenced(2)), Try::Found(..))
}

/// Строка по ссылке с адреса `base` (= начало `bytes`); `None` — не строка.
///
/// Толкования: узкое (ASCII / UTF-8), UTF-16LE и BE (адрес чётный), UTF-32LE
/// (кратный 4). Узкое главнее, если в нём хотя бы два знака (у широкой
/// строки второй байт — ноль, и узкое толкование — один знак); широкое —
/// если в нём два знака и больше. BE — только где LE не прочёлся. Короткая
/// строка (меньше [`MIN_LEN`] знаков), которую код читает шире, чем она
/// длиной с терминатором (`mov eax, dword [x]` у `"A\0"`), — число, не
/// строка.
pub(super) fn decode_at(
    base: u64,
    bytes: &[u8],
    zero_after: bool,
    ev: Evidence,
) -> Option<FoundString> {
    // Побайтное чтение (`cmp al, byte [aPp]` — встроенный `strchr` по
    // набору `"pP"`) — от двух знаков: один печатный байт с нулём за ним —
    // и флаг-переменная.
    let min_len = match ev {
        Evidence { taken: true, .. } => 1,
        Evidence { access: 1 | 2, .. } => 2,
        _ => MIN_LEN,
    };
    // Иероглифы без каны и пробела — только у адреса, который код берёт, но
    // не читает: текст передают адресом (`lea rdx, [s]`), а массив `float`
    // (`movss xmm0, [x]`) читается `U+4000 U+461C …`.
    let r = Rules { bare_east_asian: ev.access == 0, ..Rules::referenced(min_len) };
    // BE и UTF-32 в образах Windows редки, а их толкование чисел (RVA ячеек
    // IAT, `__security_cookie`) — правдоподобные иероглифы и знаки: им —
    // строгость скана, кроме длины и начала.
    let rare = Rules { bare_east_asian: false, symbols_only: false, ..r };
    let found = |kind: StringKind, text: String, n: usize| {
        let chars = text.chars().count();
        let full = n as u64 + kind.unit();
        let scalar = chars < MIN_LEN && u64::from(ev.access) > full;
        // Только чтение ровно своей ширины (`movsd xmm0, [x]` у `33333SP@` —
        // `65.3`): число. Встроенный memcpy литерала копирует его вместе с
        // терминатором — строка короче ширины чтения на байт и больше.
        let number = !ev.taken && ev.access >= 4 && n as u64 == u64::from(ev.access);
        let short_ok = chars >= MIN_LEN || in_literal_pool(bytes, full as usize);
        (chars >= min_len && !scalar && !number && short_ok).then_some(FoundString {
            addr: base,
            kind,
            bytes: n as u32,
            text,
        })
    };
    let le_raw = base.is_multiple_of(2).then(|| utf16_at(bytes, zero_after, 0, false, &r));
    let le_text = match &le_raw {
        Some(Try::Found(text, _)) => text.chars().count(),
        _ => 0,
    };
    let narrow = narrow(bytes, zero_after).and_then(|(text, n, multi)| {
        let ok = !multi || plausible(&text, false, &r);
        let kind = if multi { StringKind::Utf8 } else { StringKind::Ascii };
        ok.then(|| found(kind, text, n)).flatten()
    });
    if narrow.as_ref().is_some_and(|s| s.text.chars().count() >= 2) {
        return narrow;
    }
    // Один узкий знак там, где те же байты — широкая строка из двух знаков
    // и больше (`T\0M\0P\0\0\0`): узкого прочтения нет, даже если широкое не
    // прошло само.
    let narrow = narrow.filter(|_| le_text < 2);
    let wide2 = |s: &FoundString| s.text.chars().count() >= 2;
    if let Some(le_raw) = le_raw {
        let le = match le_raw {
            Try::Found(text, n) => found(StringKind::Utf16Le, text, n),
            Try::Skip(_) => None,
        };
        if let Some(le) = le {
            if wide2(&le) {
                return Some(le);
            }
        } else if le_text < 2
            && let Try::Found(text, n) = utf16_at(bytes, zero_after, 0, true, &rare)
            && be_text(&text)
            && let Some(be) = found(StringKind::Utf16Be, text, n).filter(wide2)
        {
            return Some(be);
        }
    }
    if base.is_multiple_of(4)
        && let Ok((text, n)) = utf32_text(bytes, zero_after, 0)
        && plausible(&text, true, &rare)
        && !byte_poor_ideographs(&text)
        && let Some(s) = found(StringKind::Utf32Le, text, n).filter(wide2)
    {
        return Some(s);
    }
    narrow
}

/// UTF-16BE по ссылке: без иероглифов, хангыля и латиницы с диакритикой —
/// ими читаются числа в обратном порядке байт (`仦䂻` — `__security_cookie`,
/// `ťȉȁ…` — таблица малых чисел); кириллица, греческий, ASCII — текст.
fn be_text(text: &str) -> bool {
    text.chars().all(|c| {
        let u = u32::from(c);
        c.is_ascii()
            || !(matches!(
                super::plausible::script(c),
                Some(super::plausible::CJK | super::plausible::HANGUL)
            ) || (0x00C0..=0x024F).contains(&u)
                || (0x1E00..=0x1EFF).contains(&u))
    })
}

/// Тело [`super::referenced_strings`] — без кэша (CAS-1).
pub(crate) fn referenced_compute(db: &dyn crate::Db, img: crate::ImageInput) -> Vec<FoundString> {
    let _prof = prof_core::profile_scope!("db::referenced_strings", category = "db");
    let image = img.parsed(db);
    let scan = super::all_strings(db, img);
    let code_refs = crate::data_refs(db, img);
    let ptr_refs = crate::data_pointer_refs(db, img);
    let targets = targets(&[code_refs.all(), ptr_refs.all()]);
    let index = crate::layout_query::section_index(db, img);
    let funcs = crate::queries::functions(db, img);
    let mut starts: Vec<u64> = funcs.clone();
    starts.sort_unstable();
    // Блоки кода функций — только если есть цели в исполняемых секциях.
    let exec_targets = targets
        .keys()
        .any(|&t| crate::layout_query::section_at(index, t).is_some_and(|s| s.executable));
    let code = if exec_targets { code_ranges(db, img, funcs) } else { Vec::new() };
    let in_code = |a: u64| {
        let i = code.partition_point(|&(s, _)| s <= a);
        i > 0 && a < code[i - 1].1
    };
    // Строка скана, в которой лежит адрес (с терминатором).
    let scan_at = |a: u64| {
        let i = scan.partition_point(|s| s.addr <= a);
        i.checked_sub(1).map(|i| &scan[i]).filter(|s| a < s.addr + s.full_bytes())
    };
    // Слоты указателей: по релокации и ячейки IAT. Их байты — адрес (RVA у
    // IAT в файле), и строка, задевшая слот, — прочтение числа.
    let ptr = u64::from(image.bits() / 8);
    let mut slots: Vec<u64> = crate::pointer_relocations(db, img).sites.clone();
    slots.extend(image.imports_slice().iter().map(|i| i.iat_addr));
    slots.sort_unstable();
    let touches_slot = |lo: u64, hi: u64| {
        let i = slots.partition_point(|&s| s + ptr <= lo);
        slots.get(i).is_some_and(|&s| s < hi)
    };
    let mut out = Vec::new();
    for (n, (&t, &ev)) in targets.iter().enumerate() {
        if n % 4096 == 0 {
            crate::cancel::poll(db);
        }
        let Some(sec) = crate::layout_query::section_at(index, t) else { continue };
        if starts.binary_search(&t).is_ok() || (sec.executable && in_code(t)) {
            continue;
        }
        // Цель внутри строки скана — её часть, кроме хвоста строки, на
        // начало которой не ссылается никто (`(w@variable '%s' …`: три
        // байта числа перед литералом): начало строки — там, куда ссылается
        // код, а голова — данные ([`superseded`]).
        let host = scan_at(t);
        if host.is_some_and(|h| h.addr == t || targets.contains_key(&h.addr)) {
            continue;
        }
        let len = READ_MAX.min(sec.end - t);
        let Some(stretch) = image.stretches(t, len).into_iter().next().filter(|s| s.addr == t)
        else {
            continue;
        };
        let Some(s) = decode_at(t, &stretch.bytes, stretch.zero_after > 0, ev) else { continue };
        let end = s.addr + s.full_bytes();
        let tail = host.is_none_or(|h| h.addr + h.full_bytes() == end && h.kind == s.kind);
        // Короткая «строка» со слотом указателя рядом (16 байт от начала) —
        // поле структуры: `UNICODE_STRING` {длина, ёмкость, буфер} читается
        // `L"46"`, у литералов пула слотов нет.
        let near = if s.text.chars().count() < MIN_LEN { end.max(s.addr + 16) } else { end };
        if tail && !touches_slot(s.addr, near) {
            out.push(s);
        }
    }
    // Цели внутри строки, найденной по другой ссылке, — её часть; строка,
    // задевшая строку скана не хвостом, — не строка (скан главнее).
    super::scan::drop_contained(&mut out);
    out.retain(|s| {
        let end = s.addr + s.full_bytes();
        match scan_at(s.addr) {
            Some(_) => true,
            None => {
                let i = scan.partition_point(|x| x.addr < end);
                !(i > 0 && scan[i - 1].addr + scan[i - 1].full_bytes() > s.addr)
            }
        }
    });
    out
}

/// Строка с начала `addr`, который код берёт как значение (`push offset s`,
/// `lea rdx, [s]`): правила строк по ссылке (`decode_at`) для одного
/// адреса в неисполняемой секции — без скана и ссылок всего образа (печать
/// C одной функции не должна их строить). `None` — там не строка.
pub fn string_at_reference(
    db: &dyn crate::Db,
    img: crate::ImageInput,
    addr: u64,
) -> Option<FoundString> {
    let index = crate::layout_query::section_index(db, img);
    let sec = crate::layout_query::section_at(index, addr).filter(|s| !s.executable)?;
    let len = READ_MAX.min(sec.end - addr);
    let image = img.parsed(db);
    let stretch = image.stretches(addr, len).into_iter().next().filter(|s| s.addr == addr)?;
    let taken = Evidence { taken: true, access: 0 };
    decode_at(addr, &stretch.bytes, stretch.zero_after > 0, taken)
}

/// Строки скана, которые вытесняет хвост по ссылке (см. цикл
/// [`referenced_compute`]): `true` у строки `scan[i]`, внутри которой
/// начинается строка из `refs`. Оба списка — по адресу.
pub(super) fn superseded(scan: &[FoundString], refs: &[FoundString]) -> Vec<bool> {
    let mut out = vec![false; scan.len()];
    for r in refs {
        let i = scan.partition_point(|s| s.addr < r.addr);
        if let Some(j) = i.checked_sub(1)
            && r.addr < scan[j].addr + scan[j].full_bytes()
        {
            out[j] = true;
        }
    }
    out
}

/// Блоки кода всех функций, слитые и по возрастанию.
fn code_ranges(db: &dyn crate::Db, img: crate::ImageInput, funcs: &[u64]) -> Vec<(u64, u64)> {
    let mut code: Vec<(u64, u64)> = Vec::new();
    for &f in funcs {
        crate::cancel::poll(db);
        let f = crate::queries::Function::new(db, f);
        code.extend(crate::queries::cfg(db, img, f).blocks().map(|(_, b)| (b.start, b.end)));
    }
    code.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(code.len());
    for (s, e) in code {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}
