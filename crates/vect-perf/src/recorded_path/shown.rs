//! Показ пути, который написал автор файла: он ничего не прячет, не занимает
//! больше места, чем ему дали, и не выдаёт себя за слова VectRE.

use std::borrow::Cow;
use std::path::Path;

use super::plain_file_name;

/// Сколько знаков пути показать с начала и с конца.
const HEAD: usize = 120;
const TAIL: usize = 80;
/// Самое длинное имя сервера DNS; у более длинного важен конец.
const HOST: usize = 255;

/// Знак, которого не видно или который меняет вид соседних: перевод строки,
/// нулевой ширины, направление письма, пустая буква.
fn is_hidden(c: char) -> bool {
    let blank = matches!(c, '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}');
    blank || !matches!(c, '\\' | '\'' | '"') && c.escape_debug().len() > 1
}

/// В пути есть знаки, которых не видно.
pub(crate) fn has_hidden_signs(path: &Path) -> bool {
    path.to_str().is_none_or(|text| text.chars().any(is_hidden))
}

/// Путь ясен из своего вида: `D:\папка\файл` или `\\сервер\папка\файл` из
/// обычных имён, без приставок устройств, `.` и `..`. Только такой путь можно
/// предложить открыть. `\\?\UNC\сервер\…` — тоже: так VectRE сам записывает
/// файлы на сервере, а обычные имена в нём Windows читает точно так же.
#[must_use]
pub fn is_plain_place(path: &Path) -> bool {
    let Some(text) = path.to_str().filter(|_| !has_hidden_signs(path)) else {
        return false;
    };
    let on_server = text.strip_prefix(r"\\?\UNC\").or_else(|| text.strip_prefix(r"\\"));
    let names = match on_server {
        Some(rest) => {
            let Some((host, rest)) = rest.split_once('\\') else { return false };
            let sign = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
            let share = rest.split('\\').next().unwrap_or_default();
            // Каналы и почтовые ящики сервера — не файлы.
            let files = !["pipe", "mailslot", "ipc$"].iter().any(|s| share.eq_ignore_ascii_case(s));
            let host_ok = (1..=HOST).contains(&host.len()) && host.chars().all(sign);
            if !host_ok || host.ends_with('.') || !files {
                return false;
            }
            rest
        }
        None => match text.as_bytes() {
            [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => &text[3..],
            _ => return false,
        },
    };
    names.split('\\').all(|name| plain_file_name(name).is_some())
}

fn escaped(text: &str, plain: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if plain(c) {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// Путь одной ограниченной строкой; невидимые знаки — кодами, середина
/// длинного — многоточием.
#[must_use]
pub fn shown_path(path: &Path) -> String {
    let text = escaped(&path.to_string_lossy(), |c| !is_hidden(c));
    let count = text.chars().count();
    if count <= HEAD + TAIL {
        return text;
    }
    let head: String = text.chars().take(HEAD).collect();
    let tail: String = text.chars().skip(count - TAIL).collect();
    format!("{head} … {tail}")
}

/// Куда путь ведёт: сервер или диск. Имя сервера — целиком и только
/// латиницей: похожая буква другого письма видна кодом.
#[must_use]
pub fn destination(path: &Path) -> String {
    let path = as_opened(path);
    let text = path.to_string_lossy();
    if let Some(host) = server(&text) {
        return format!(r"\\{}", shown_host(&host));
    }
    let bare = text.trim_start_matches(['\\', '/', '?', '.']);
    let root = bare.split(['\\', '/']).next().unwrap_or_default();
    let mapped = || server(&crate::sys::dos_device(root)?);
    match mapped() {
        Some(host) => format!(r"{root} → \\{}", shown_host(&host)),
        None => shown_path(Path::new(root)),
    }
}

/// Путь, который откроет Windows: она сперва снимает `.` и `..`, и впереди
/// оказывается другой сервер. Путь с `\\?\` и `\??\` она берёт как есть.
fn as_opened(path: &Path) -> Cow<'_, Path> {
    let text = path.to_string_lossy();
    if text.starts_with(r"\\?\") || text.starts_with(r"\??\") {
        return Cow::Borrowed(path);
    }
    std::path::absolute(path).map_or(Cow::Borrowed(path), Cow::Owned)
}

fn shown_host(host: &str) -> String {
    let text = escaped(host, |c| c.is_ascii_graphic());
    let skip = text.len().saturating_sub(HOST);
    if skip == 0 { text } else { format!("…{}", &text[skip..]) }
}

/// Сервер, к которому обратится Windows, открыв этот путь: `\\host\…`,
/// `\\?\UNC\host\…`, `\??\UNC\host\…`, `\Device\Mup\host\…`.
pub(super) fn server(text: &str) -> Option<String> {
    let text = text.replace('/', r"\");
    let mut parts = text.split('\\').filter(|part| !part.is_empty()).peekable();
    let object = [r"\\?\", r"\\.\", r"\??\", r"\Device\"].iter().any(|p| text.starts_with(p));
    if !object {
        return text.starts_with(r"\\").then(|| parts.next().unwrap_or_default().to_owned());
    }
    let skipped = ["?", ".", "??", "GLOBALROOT", "GLOBAL", "GLOBAL??", "Device"];
    while parts.next_if(|part| skipped.iter().any(|s| part.eq_ignore_ascii_case(s))).is_some() {}
    let redirectors = ["UNC", "Mup", "LanmanRedirector", "WebDavRedirector"];
    let network = parts.next()?;
    if !redirectors.iter().any(|r| network.eq_ignore_ascii_case(r)) {
        return None;
    }
    // `\;Z:000000000001\` — чья это буква, пишет перенаправитель.
    parts.find(|part| !part.starts_with(';')).map(str::to_owned)
}
