//! Сканер строк STR-1: виды, терминатор, выравнивание, правдоподобность,
//! линейность.

use super::by_ref::{Evidence, decode_at};
use super::scan::{drop_contained, resolve, scan_8bit, scan_utf16, scan_utf32};
use super::{FoundString, StringKind, scan_stretch};

fn all(base: u64, bytes: &[u8]) -> Vec<(u64, StringKind, String)> {
    let mut out = Vec::new();
    scan_stretch(base, bytes, false, &mut out);
    resolve(&mut out);
    out.into_iter().map(|s| (s.addr, s.kind, s.text)).collect()
}

fn found(addr: u64, kind: StringKind, text: &str) -> (u64, StringKind, String) {
    (addr, kind, text.to_owned())
}

#[test]
fn an_8bit_string_needs_its_terminator_and_four_characters() {
    let mut out = Vec::new();
    scan_8bit(0x1000, b"abc\0hello\0wor\x01ld!!\xff", false, &mut out);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!((out[0].addr, out[0].text.as_str(), out[0].bytes), (0x1004, "hello", 5));
    // `ld!!` без `\0` — не строка скана (STR-2 найдёт по ссылке).
}

#[test]
fn tabs_and_newlines_stay_inside_the_string() {
    let got = all(0x1000, b"\x01%s\tline one\r\nline two\n\0");
    assert_eq!(got, [found(0x1001, StringKind::Ascii, "%s\tline one\r\nline two\n")]);
}

#[test]
fn utf8_with_multibyte_letters_is_one_utf8_string() {
    let text = "Привет, мир — 日本 😀";
    let mut bytes = vec![0xffu8];
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    assert_eq!(all(0x2000, &bytes), [found(0x2001, StringKind::Utf8, text)]);
}

#[test]
fn ansi_bytes_and_broken_utf8_end_the_8bit_string() {
    // CP1251 «Привет» — не UTF-8: строки нет (ANSI — STR-2); overlong
    // `C0 80` и суррогат `ED A0 80` — тоже.
    for junk in [&b"\xcf\xf0\xe8\xe2\xe5\xf2\0"[..], b"ab\xc0\x80cdef\0", b"ab\xed\xa0\x80cdef\0"] {
        let mut out = Vec::new();
        scan_8bit(0, junk, false, &mut out);
        assert!(out.iter().all(|s| s.kind == StringKind::Ascii), "{junk:?}: {out:?}");
    }
}

#[test]
fn utf16le_finds_cyrillic_cjk_and_surrogates_at_even_addresses() {
    for text in ["Notepad", "Широкая строка", "漢字かな交じり文", "pair 😀 here"]
    {
        let mut bytes = vec![0u8, 0];
        bytes.extend(StringKind::Utf16Le.encode(text));
        bytes.extend([0, 0]);
        assert_eq!(all(0x3000, &bytes), [found(0x3002, StringKind::Utf16Le, text)], "{text}");
    }
}

#[test]
fn utf16_at_an_odd_address_is_not_a_string() {
    let mut bytes = vec![0x41u8];
    bytes.extend(StringKind::Utf16Le.encode("Notepad"));
    bytes.extend([0, 0]);
    let mut out = Vec::new();
    scan_utf16(0x3000, &bytes, false, &mut out);
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn utf16be_wins_only_where_it_reads_as_more_ascii() {
    // Латиница BE: `00 4E 00 6F …` — в LE те же байты читаются CJK
    // (U+4E00 …); правдоподобнее ASCII-толкование.
    let mut be = StringKind::Utf16Be.encode("Notepad++");
    be.extend([0, 0]);
    assert_eq!(all(0x4000, &be), [found(0x4000, StringKind::Utf16Be, "Notepad++")]);
    // Обратный случай: латиница LE остаётся LE.
    let mut le = StringKind::Utf16Le.encode("Notepad++");
    le.extend([0, 0]);
    assert_eq!(all(0x4000, &le), [found(0x4000, StringKind::Utf16Le, "Notepad++")]);
}

#[test]
fn utf32le_at_a_multiple_of_four() {
    let text = "wide 😀 четыре";
    let mut bytes = vec![0u8; 4];
    bytes.extend(StringKind::Utf32Le.encode(text));
    bytes.extend([0; 4]);
    assert_eq!(all(0x5000, &bytes), [found(0x5004, StringKind::Utf32Le, text)]);
    // Тот же текст по адресу 0x5006 (не кратен 4) — не UTF-32.
    let mut out = Vec::new();
    scan_utf32(0x5002, &bytes, false, &mut out);
    assert!(out.is_empty(), "misaligned: {out:?}");
}

#[test]
fn a_terminator_may_lie_in_the_zeros_past_the_stretch() {
    let mut out = Vec::new();
    scan_stretch(0x6000, b"tail", true, &mut out);
    assert_eq!(out.iter().map(|s| s.text.as_str()).collect::<Vec<_>>(), ["tail"]);
    let mut out = Vec::new();
    scan_stretch(0x6000, b"tail", false, &mut out);
    assert!(out.is_empty(), "no zeros after the stretch — no terminator");
}

#[test]
fn three_scripts_in_one_string_are_noise() {
    let mut bytes = StringKind::Utf16Le.encode("Жא漢ก");
    bytes.extend([0, 0]);
    let mut out = Vec::new();
    scan_utf16(0, &bytes, false, &mut out);
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn control_and_private_use_characters_are_not_text() {
    for text in ["ab\u{0007}cd", "ab\u{E000}cd", "ab\u{FFFE}cd", "ab\u{0085}cd"] {
        let mut bytes = StringKind::Utf16Le.encode(text);
        bytes.extend([0, 0]);
        let mut out = Vec::new();
        scan_utf16(0, &bytes, false, &mut out);
        assert!(out.is_empty(), "{text:?}: {out:?}");
    }
}

#[test]
fn the_encoded_bytes_of_a_found_string_are_the_scanned_bytes() {
    let mut bytes = Vec::new();
    for (kind, text) in [
        (StringKind::Utf8, "смесь ascii и кириллицы"),
        (StringKind::Utf16Le, "широко"),
        (StringKind::Utf32Le, "очень широко"),
    ] {
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes.extend(kind.encode(text));
        bytes.extend(std::iter::repeat_n(0, kind.unit() as usize));
    }
    let mut out = Vec::new();
    scan_stretch(0, &bytes, false, &mut out);
    drop_contained(&mut out);
    for s in &out {
        let at = s.addr as usize;
        assert_eq!(s.kind.encode(&s.text), bytes[at..at + s.bytes as usize], "{s:?}");
        let end = at + s.full_bytes() as usize;
        assert!(bytes[at + s.bytes as usize..end].iter().all(|&b| b == 0), "{s:?}");
    }
    assert_eq!(out.len(), 3, "{out:?}");
}

#[test]
fn one_byte_range_is_one_string() {
    let mut v = vec![
        FoundString { addr: 10, kind: StringKind::Ascii, bytes: 6, text: "abcdef".into() },
        FoundString { addr: 12, kind: StringKind::Ascii, bytes: 4, text: "cdef".into() },
        FoundString { addr: 20, kind: StringKind::Utf16Le, bytes: 8, text: "wxyz".into() },
    ];
    drop_contained(&mut v);
    assert_eq!(v.iter().map(|s| s.addr).collect::<Vec<_>>(), [10, 20]);
}

/// Мегабайт «текста» без терминатора (UTF-16 `A\0` и UTF-32 `A\0\0\0`) —
/// скан линейный: ни одной строки и не секунды на каждый байт.
#[test]
fn text_without_a_terminator_is_scanned_in_linear_time() {
    let bytes: Vec<u8> = std::iter::repeat_n([b'A', 0, 0, 0], 1 << 18).flatten().collect();
    let t = std::time::Instant::now();
    let mut out = Vec::new();
    scan_stretch(0, &bytes, false, &mut out);
    assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
    assert!(out.is_empty(), "{}", out.len());
    let pairs: Vec<u8> = std::iter::repeat_n([b'A', 0], 1 << 19).flatten().collect();
    let t = std::time::Instant::now();
    scan_stretch(0, &pairs, false, &mut out);
    assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
}

/// Случайные байты: широких строк почти нет, 8-битных — не больше, чем
/// даёт сама вероятность (детерминированный xorshift, 4 МиБ).
#[test]
fn random_bytes_give_almost_no_strings() {
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    let bytes: Vec<u8> = (0..(4 << 20))
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let mut out = Vec::new();
    scan_stretch(0, &bytes, false, &mut out);
    drop_contained(&mut out);
    // 8-битные: четыре печатных и ноль в равномерном шуме — около
    // Σ_{k≥4} (98/256)^k / 256 ≈ 1,4·10⁻⁴ на позицию, ~570 на 4 МиБ (без
    // правила «есть буква или цифра»); широкие — единицы. Пороги — с запасом.
    let wide = out.iter().filter(|s| s.kind.unit() > 1).count();
    assert!(out.len() - wide <= 700, "{} 8-bit strings in noise", out.len() - wide);
    let w: Vec<_> = out.iter().filter(|s| s.kind.unit() > 1).collect();
    assert!(wide <= 5, "{wide} wide strings in noise: {w:?}");
}

/// Сверка с System32 (STR-1): настоящие не-ASCII строки kernel32/shell32
/// находятся, мусор их таблиц и картинок — нет. Каждая строка — UTF-16LE
/// с терминатором по чётному адресу, как в образе.
#[test]
fn real_wide_strings_pass_and_table_noise_does_not() {
    let wide = |text: &str| {
        let mut bytes = vec![0u8, 0];
        bytes.extend(StringKind::Utf16Le.encode(text));
        bytes.extend([0, 0]);
        let mut out = Vec::new();
        scan_utf16(0, &bytes, false, &mut out);
        out.into_iter().map(|s| s.text).collect::<Vec<_>>()
    };
    for real in [
        "InstallShield 自動抽出 Exe",
        "PackageForTheWeb ｴﾗｰ",
        "InstallShield Selbstausführbares Programm EXE",
        "Microsoft® Windows® Operating System",
        "смесь ascii и кириллицы",
        "café au lait",
        "© 2024 Contoso",
    ] {
        assert_eq!(wide(real), [real], "{real}");
    }
    for noise in [
        "ZĄiJ",
        "Z†ir",
        "Z௰iB",
        "HHHHHHHHظ",
        "袈袈躈辇ゆ",
        "裸纈衷蝸碈",
        "ЀЀЫЫ",
        "ԃԅԅԅ",
        "āĀĀā",
        "琚k㐚jĚh個",
        "꒰0退ウ",
        "1!s!\u{202c}",
        "ċN瀄怃。",
        "⬅2\u{3000}ԫ",
    ] {
        assert!(wide(noise).is_empty(), "{noise:?}: {:?}", wide(noise));
    }
}

/// STR-2: письменности вне прежней таблицы (тамильский, эфиопский,
/// сингальский, кхмерский, грузинский) — те же правила, что у тайского.
#[test]
fn scripts_beyond_the_old_table_are_text() {
    for text in ["தமிழ் உரை", "ሰላም ዓለም", "සිංහල අකුරු", "ភាសាខ្មែរ", "ქართული ენა", "हिन्दी पाठ"]
    {
        let mut bytes = vec![0u8, 0];
        bytes.extend(StringKind::Utf16Le.encode(text));
        bytes.extend([0, 0]);
        assert_eq!(all(0x7000, &bytes), [found(0x7002, StringKind::Utf16Le, text)], "{text}");
    }
}

fn by_ref(addr: u64, bytes: &[u8], ev: Evidence) -> Option<(StringKind, String)> {
    decode_at(addr, bytes, false, ev).map(|s| (s.kind, s.text))
}

const TAKEN: Evidence = Evidence { taken: true, access: 0 };

#[test]
fn by_reference_a_string_may_be_one_character_or_symbols_only() {
    assert_eq!(by_ref(0x10, b"r\0\0\0next\0", TAKEN), Some((StringKind::Ascii, "r".into())));
    assert_eq!(by_ref(0x10, b"\n\0next\0", TAKEN), Some((StringKind::Ascii, "\n".into())));
    assert_eq!(by_ref(0x10, b", \0next\0", TAKEN), Some((StringKind::Ascii, ", ".into())));
    // Счётчик `0x30` с нулями — не литерал: за ним не следующий литерал
    // (`UNICODE_STRING` и прочие поля рядом со слотом указателя отсекает
    // `referenced_compute`).
    assert_eq!(by_ref(0x10, b"0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", TAKEN), None);
    // Без терминатора — не строка и по ссылке.
    assert_eq!(by_ref(0x10, b"point", TAKEN), None);
    // Только обращение к памяти: от четырёх знаков, как у скана.
    let read = Evidence { taken: false, access: 16 };
    assert_eq!(by_ref(0x10, b"abc\0", read), None);
    assert_eq!(by_ref(0x10, b"abcd\0", read), Some((StringKind::Ascii, "abcd".into())));
}

#[test]
fn a_short_string_read_wider_than_itself_is_a_number() {
    // `mov eax, dword [x]` у `"A\0\0\0"` — число 0x41.
    let both = Evidence { taken: true, access: 4 };
    assert_eq!(by_ref(0x10, b"A\0\0\0", both), None);
    // `"abc\0"` целиком читает `mov eax, dword` (встроенный memcpy) — строка.
    assert_eq!(by_ref(0x10, b"abc\0next\0", both), Some((StringKind::Ascii, "abc".into())));
}

#[test]
fn by_reference_bare_east_asian_text_is_a_string() {
    for text in ["中文字符串测试", "한국어문자열"] {
        let mut bytes = StringKind::Utf16Le.encode(text);
        bytes.extend([0, 0]);
        // Скан такое не берёт (ни каны, ни пробела) ...
        assert!(all(0x20, &bytes).is_empty(), "{text}");
        // ... а по ссылке — да.
        assert_eq!(by_ref(0x20, &bytes, TAKEN), Some((StringKind::Utf16Le, text.into())), "{text}");
    }
    // Узкий набор байт — шум и по ссылке.
    let mut noise = StringKind::Utf16Le.encode("袈袈躈辇");
    noise.extend([0, 0]);
    assert_eq!(by_ref(0x20, &noise, TAKEN), None);
}

#[test]
fn by_reference_utf16be_may_be_non_latin() {
    let text = "Кириллица BE";
    let mut bytes = StringKind::Utf16Be.encode(text);
    bytes.extend([0, 0]);
    assert_eq!(by_ref(0x30, &bytes, TAKEN), Some((StringKind::Utf16Be, text.into())));
    // LE главнее, если читается.
    let mut le = StringKind::Utf16Le.encode("Кириллица LE");
    le.extend([0, 0]);
    assert_eq!(by_ref(0x30, &le, TAKEN), Some((StringKind::Utf16Le, "Кириллица LE".into())));
}

#[test]
fn by_reference_narrow_and_wide_readings_of_the_same_bytes() {
    // `L"ab"`: узкое толкование — один знак, широкое — два.
    assert_eq!(by_ref(0x40, b"a\0b\0\0\0next\0", TAKEN), Some((StringKind::Utf16Le, "ab".into())));
    // `"ab"`: узкое — два знака, главнее.
    assert_eq!(by_ref(0x40, b"ab\0\0next\0", TAKEN), Some((StringKind::Ascii, "ab".into())));
    // `U"ab"` по адресу, кратному 4.
    assert_eq!(
        by_ref(0x40, b"a\0\0\0b\0\0\0\0\0\0\0next\0", TAKEN),
        Some((StringKind::Utf32Le, "ab".into()))
    );
    // Нечётный адрес — только узкое.
    assert_eq!(by_ref(0x41, b"a\0b\0\0\0next\0", TAKEN), Some((StringKind::Ascii, "a".into())));
}
