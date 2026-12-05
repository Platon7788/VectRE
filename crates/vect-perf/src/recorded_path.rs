//! Пути, записанные в файле, который мог сделать кто-то другой: проект,
//! дамп, пакет сигнатур. Такой путь — данные автора файла. Открыть его, даже
//! спросить, есть ли он, — уже обращение к серверу из этого пути, и Windows
//! отдаст туда ответ NTLM пользователя.
//!
//! Правило — список разрешённого, не запрещённого: путь проходит, только если
//! это файл на диске этой машины, написанный обычным образом. Сначала — текст
//! пути и то, куда ведёт буква диска (таблица имён системы, не том), потом —
//! ссылки на нём (`links`): обычный с виду путь может вести на сервер.
//!
//! Путь, который пользователь назвал сам (диалог, командная строка,
//! перетаскивание), сюда не попадает: он открывается где угодно, и в сети
//! ([`crate::chosen_paths`]).

mod links;
mod own;
mod shown;

use std::ops::Deref;
use std::path::{Path, PathBuf};

pub use own::{is_own_dir, is_own_file, open_own, read_own, read_own_text};
pub(crate) use shown::has_hidden_signs;
pub use shown::{destination, is_plain_place, shown_path};

/// Почему записанный путь не открывается.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathRefusal {
    /// Сетевая папка: `\\host\share`.
    Share,
    /// Буква диска, которая ведёт не на диск этой машины.
    Drive,
    /// Устройство или путь диспетчера объектов: `\\.\…`, `\??\…`, `NUL`.
    Device,
    /// Не полный путь с буквой диска.
    NotAbsolute,
    /// `..`, поток файла, запрещённый знак, точка или пробел в конце имени.
    Spelling,
    /// Ссылка или папка на пути, о которой не узнать, куда она ведёт.
    Link,
    /// Путь обычный, но файла по нему нет: образец переехал.
    Missing,
}

impl std::fmt::Display for PathRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Share => "it is on the network",
            Self::Drive => "its drive is not a disk of this machine",
            Self::Device => "it is a device, not a file",
            Self::NotAbsolute => "it is not a full path with a drive letter",
            Self::Spelling => "it is not written as a plain file path",
            Self::Link => "a link or folder on its way cannot be checked",
            Self::Missing => "there is no file at it",
        })
    }
}

/// Отказ: причина и путь, к которому она относится, — сам записанный или
/// тот, куда привела ссылка на нём.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub why: PathRefusal,
    pub leads_to: PathBuf,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.why.fmt(f)
    }
}

impl std::error::Error for Refused {}

/// Проверенный путь: тот самый текст, который проверен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPath(PathBuf);

impl Deref for LocalPath {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for LocalPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// Путь из чужого файла — файл на диске этой машины? Спрашивает диск об
/// именах пути; в кадре UI — [`is_plain_text`].
///
/// # Errors
/// Почему путь не открывается.
pub fn recorded_path(path: &Path) -> Result<LocalPath, Refused> {
    checked(path, &THIS)
}

/// То же для пути проекта, который пользователь открыл сам: образец в папке
/// этого проекта (`folder`) лежит там же, где и проект, — и в сети.
///
/// # Errors
/// Почему путь не открывается.
pub fn recorded_path_in(path: &Path, folder: &Path) -> Result<LocalPath, Refused> {
    checked_in(path, folder, &THIS)
}

/// Путь, который назвал агент: относительный — от текущей папки.
/// Агент читает текст чужих файлов, поэтому сам путь — по тому же правилу.
///
/// # Errors
/// Почему путь не открывается.
pub fn asked_path(path: &Path) -> Result<LocalPath, Refused> {
    // `GetFullPathNameW` — работа с текстом.
    let full = std::path::absolute(path)
        .map_err(|_| Refused { why: PathRefusal::Spelling, leads_to: path.to_path_buf() })?;
    recorded_path(&full)
}

/// Только текст и буква диска, без обращения к диску: путь, который не прошёл
/// здесь, не пройдёт и [`recorded_path`].
#[must_use]
pub fn is_plain_text(path: &Path) -> bool {
    split(path, &THIS).is_ok()
}

/// Имя одного файла внутри известной папки: без разделителей, `..`, потока,
/// имени устройства, точки и пробела в конце. Иначе `None`.
#[must_use]
pub fn plain_file_name(name: &str) -> Option<&str> {
    let bad = |c: char| c.is_control() || r#"<>:"/\|?*"#.contains(c);
    // `.` и `..` кончаются точкой.
    let plain = !name.is_empty() && !name.ends_with(['.', ' ']) && !name.contains(bad);
    (plain && !is_device_name(name)).then_some(name)
}

/// Имя устройства DOS, с расширением или без: `NUL`, `con.txt`, `COM¹`.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str()) {
        return true;
    }
    let port = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    port.is_some_and(|n| {
        let mut chars = n.chars();
        matches!((chars.next(), chars.next()), (Some('1'..='9' | '¹' | '²' | '³'), None))
    })
}

/// Что правило спрашивает у машины; тесты отвечают сами.
struct Machine<'a> {
    /// Куда ведёт имя DOS (`D:`, `Volume{…}`): `\Device\HarddiskVolume3`.
    device: &'a dyn Fn(&str) -> Option<String>,
    /// Windows считает диск `D:` диском этой машины (съёмный, в памяти, …).
    own_disk: &'a dyn Fn(&str) -> bool,
    /// Цель ссылки, если последнее имя пути — ссылка; сама она не проходится.
    link: &'a dyn Fn(&Path) -> std::io::Result<Option<PathBuf>>,
    /// Настоящий путь папки, которую открыл пользователь.
    canonical: &'a dyn Fn(&Path) -> Option<PathBuf>,
}

const THIS: Machine<'static> = Machine {
    device: &crate::sys::dos_device,
    own_disk: &crate::sys::is_own_disk,
    link: &links::target,
    canonical: &|folder| std::fs::canonicalize(folder).ok(),
};

fn checked(path: &Path, m: &Machine<'_>) -> Result<LocalPath, Refused> {
    links::follow(path, m).map(|()| LocalPath(path.to_path_buf()))
}

fn checked_in(path: &Path, folder: &Path, m: &Machine<'_>) -> Result<LocalPath, Refused> {
    let refused = match checked(path, m) {
        Ok(local) => return Ok(local),
        Err(refused) => refused,
    };
    // Проект на диске этой машины не открывает ничего за её пределами.
    if folder.as_os_str().is_empty() || checked(folder, m).is_ok() {
        return Err(refused);
    }
    // Образец записан по настоящему пути, а проект открыт через букву диска.
    let names = names_inside(path, folder)
        .or_else(|| names_inside(path, &(m.canonical)(folder)?))
        .filter(|names| links::none_on_the_way(folder, names, m));
    names.map(|_| LocalPath(path.to_path_buf())).ok_or(refused)
}

/// Имена пути `path` после папки `folder`; `None` — он не в ней.
fn names_inside(path: &Path, folder: &Path) -> Option<Vec<String>> {
    let (path, folder) = (share_text(path)?, share_text(folder)?);
    let mut names = path.split('\\');
    for part in folder.trim_end_matches('\\').split('\\') {
        if !names.next()?.chars().map(upper).eq(part.chars().map(upper)) {
            return None;
        }
    }
    let names: Vec<String> = names.map(str::to_owned).collect();
    (!names.is_empty() && names.iter().all(|name| plain_file_name(name).is_some())).then_some(names)
}

/// Заглавная буква для сравнения путей. Буква другого письма никогда не равна
/// латинской: знак кельвина — не `K`, и сервер с ним — другой.
pub(crate) fn upper(c: char) -> char {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) if c.is_ascii() || !u.is_ascii() => u,
        _ => c,
    }
}

/// Текст пути для сравнения: `\\?\UNC\host` и `\\host` — одно.
pub(crate) fn share_text(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    match text.strip_prefix(r"\\?\") {
        // Здесь `/` — знак имени, а не разделитель.
        Some(rest) if rest.contains('/') => None,
        Some(rest) => {
            let host = rest.get(..4).filter(|head| head.eq_ignore_ascii_case(r"UNC\"));
            Some(host.map_or_else(|| rest.to_owned(), |_| format!(r"\\{}", &rest[4..])))
        }
        None => Some(text.replace('/', r"\")),
    }
}

/// Обычный путь диска этой машины: корень тома и имена от него.
fn split<'p>(path: &'p Path, m: &Machine<'_>) -> Result<(PathBuf, Vec<&'p str>), PathRefusal> {
    let text = path.to_str().ok_or(PathRefusal::Spelling)?;
    let verbatim = text.strip_prefix(r"\\?\");
    // После `\\?\` Windows берёт путь буквально: `/` — не разделитель.
    let separators: &[char] = if verbatim.is_some() { &['\\'] } else { &['\\', '/'] };
    let body = verbatim.unwrap_or(text);
    let (device, names) = body.split_once(separators).ok_or_else(|| refused_shape(text))?;
    let letter = matches!(device.as_bytes(), [drive, b':'] if drive.is_ascii_alphabetic());
    if !letter && !(verbatim.is_some() && is_volume(device)) {
        return Err(refused_shape(text));
    }
    let names = names.strip_suffix(separators).unwrap_or(names);
    let names: Vec<&str> = names.split(separators).filter(|_| !names.is_empty()).collect();
    for name in &names {
        if plain_file_name(name).is_none() {
            let device = is_device_name(name.split(':').next().unwrap_or_default());
            return Err(if device { PathRefusal::Device } else { PathRefusal::Spelling });
        }
    }
    if !on_local_disk(device, m) {
        return Err(PathRefusal::Drive);
    }
    let root = if letter { format!(r"{device}\") } else { format!(r"\\?\{device}\") };
    Ok((PathBuf::from(root), names))
}

/// `Volume{GUID}` — том без буквы: так записана папка, в которую он подключён.
fn is_volume(device: &str) -> bool {
    let guid = device.strip_prefix("Volume{").and_then(|rest| rest.strip_suffix('}'));
    guid.is_some_and(|g| g.len() == 36 && g.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
}

/// Чем оказался путь, который не начинается с диска, — только для объяснения.
fn refused_shape(text: &str) -> PathRefusal {
    let text = text.replace('/', r"\");
    if shown::server(&text).is_some() {
        PathRefusal::Share
    } else if text.starts_with(r"\\") || text.starts_with(r"\??\") {
        PathRefusal::Device
    } else {
        PathRefusal::NotAbsolute
    }
}

/// Тома этой машины в таблице имён системы.
const LOCAL_VOLUMES: [&str; 5] = [
    r"\Device\HarddiskVolume",
    r"\Device\CdRom",
    r"\Device\Floppy",
    r"\Device\ImDisk",
    r"\Device\VeraCryptVolume",
];

/// Имя ведёт на диск этой машины. `subst` ведёт на другую букву — по ней же.
fn on_local_disk(device: &str, m: &Machine<'_>) -> bool {
    let mut device = device.to_owned();
    for _ in 0..8 {
        let Some(to) = (m.device)(&device) else { return false };
        let Some(path) = to.strip_prefix(r"\??\") else {
            // `\;` пишет сетевой перенаправитель; о прочих томах (виртуальные
            // диски) отвечает Windows.
            return LOCAL_VOLUMES.iter().any(|volume| to.starts_with(volume))
                || !to.contains(r"\;") && (m.own_disk)(&device);
        };
        match path.as_bytes() {
            [drive, b':', ..] if drive.is_ascii_alphabetic() => device = path[..2].to_owned(),
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests;
