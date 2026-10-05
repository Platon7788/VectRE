//! Имена `std::` в короткой форме — как их показывает IDA (LST-4, сверка
//! LST-3 на `Engine.dll`): специализация потоков и строк стандарта — её
//! `typedef` (`std::basic_ios<wchar_t,std::char_traits<wchar_t>>` →
//! `std::wios`, `std::basic_string<char,std::char_traits<char>,
//! std::allocator<char>>` → `std::string`), аргумент `std::char_traits<T>`
//! по умолчанию у итераторов потоков опускается
//! (`std::ostreambuf_iterator<char>`).
//!
//! Без потерь: `typedef` стандарта — тот же тип, опущенный аргумент — его
//! значение по умолчанию; правило срабатывает только на точном совпадении
//! аргументов. Полная форма не меняется — она точная и видна в подсказке
//! имени («Полностью: …»). Только короткая форма, только MSVC.

/// `typedef` потоков: `basic_<имя><T,std::char_traits<T>>`.
const STREAMS: [&str; 9] = [
    "ios",
    "streambuf",
    "istream",
    "ostream",
    "iostream",
    "filebuf",
    "fstream",
    "ifstream",
    "ofstream",
];
/// `typedef` строк: `basic_<имя><T,std::char_traits<T>,std::allocator<T>>`.
const STRINGS: [&str; 5] =
    ["string", "stringbuf", "stringstream", "istringstream", "ostringstream"];
/// Шаблоны, у которых IDA опускает `std::char_traits<T>` по умолчанию.
const TRAITS_DEFAULT: [&str; 2] = ["istreambuf_iterator", "ostreambuf_iterator"];

/// Короткая форма с именами `std::` как у IDA; текст без шаблонов `std::` —
/// как есть.
pub(super) fn std_short(text: &str) -> String {
    if !text.contains("std::") {
        return text.to_owned();
    }
    simplify(text)
}

fn simplify(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap_or(' ');
        if ch == '<'
            && let Some(start) = template_name_start(&out)
            && let Some((args, end)) = split_args(s, i)
        {
            let args: Vec<String> = args.iter().map(|a| simplify(a)).collect();
            match rewrite(&out[start..], &args) {
                Some(name) => {
                    out.truncate(start);
                    out.push_str(&name);
                }
                None => {
                    out.push('<');
                    out.push_str(&args.join(","));
                    out.push('>');
                }
            }
            i = end + 1;
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Начало имени шаблона в конце `out` (`std::basic_ios`); `None` — перед `<`
/// не имя (`operator<`, `<<`, пусто).
fn template_name_start(out: &str) -> Option<usize> {
    let start = out
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '$'))
        .last()
        .map(|(i, _)| i)?;
    let name = &out[start..];
    (!name.ends_with("operator") && !name.ends_with(':')).then_some(start)
}

/// Аргументы шаблона, открытого `<` на `open`, верхнего уровня, и индекс его
/// `>`; `None` — скобка не закрыта.
fn split_args(s: &str, open: usize) -> Option<(Vec<&str>, usize)> {
    let mut depth = 0usize;
    let mut args = Vec::new();
    let mut from = open + 1;
    for (i, c) in s.char_indices().skip_while(|(i, _)| *i < open) {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    if c != '>' {
                        return None;
                    }
                    args.push(&s[from..i]);
                    return Some((args, i));
                }
            }
            ',' if depth == 1 => {
                args.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// Имя специализации `name<args>` как у IDA; `None` — правила нет.
fn rewrite(name: &str, args: &[String]) -> Option<String> {
    let base = name.strip_prefix("std::")?;
    let t = args.first()?;
    let traits = format!("std::char_traits<{t}>");
    if args.get(1) != Some(&traits) {
        return None;
    }
    if TRAITS_DEFAULT.contains(&base) && args.len() == 2 {
        return Some(format!("{name}<{t}>"));
    }
    let family = base.strip_prefix("basic_")?;
    let w = match t.as_str() {
        "char" => "",
        "wchar_t" => "w",
        _ => return None,
    };
    let fits = if STREAMS.contains(&family) {
        args.len() == 2
    } else if STRINGS.contains(&family) {
        args.len() == 3 && args[2] == format!("std::allocator<{t}>")
    } else {
        false
    };
    fits.then(|| format!("std::{w}{family}"))
}
