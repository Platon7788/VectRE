//! Ссылки на пути: каждое имя от корня тома спрашивается, ссылка ли оно, и ни
//! одна не проходится, пока не известно, что она ведёт на диск этой машины.
//! Ссылку (символическую или точку соединения) мог положить на свой том автор
//! файла; `exists`, `metadata` и `canonicalize` проходят её молча.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::{Machine, PathRefusal, Refused, split};

/// Сколько ссылок подряд проходит Windows.
const HOPS: usize = 63;

/// Цель ссылки, если последнее имя пути — ссылка. Сама она не проходится, а
/// ссылки до неё — да: путь проверяют по одному имени от корня.
pub(super) fn target(path: &Path) -> std::io::Result<Option<PathBuf>> {
    if std::fs::symlink_metadata(path)?.is_symlink() {
        std::fs::read_link(path).map(Some)
    } else {
        Ok(None)
    }
}

/// Путь и всё, куда ведут ссылки на нём, — на диске этой машины.
pub(super) fn follow(path: &Path, m: &Machine<'_>) -> Result<(), Refused> {
    let mut at = path.to_path_buf();
    for _ in 0..HOPS {
        match through_first_link(&at, m) {
            Ok(None) => return Ok(()),
            Ok(Some(next)) => at = next,
            Err(why) => return Err(Refused { why, leads_to: at }),
        }
    }
    Err(Refused { why: PathRefusal::Link, leads_to: at })
}

/// Тот же путь, где первая ссылка заменена её целью; `None` — ссылок нет.
fn through_first_link(path: &Path, m: &Machine<'_>) -> Result<Option<PathBuf>, PathRefusal> {
    let (mut at, names) = split(path, m)?;
    for (i, name) in names.iter().enumerate() {
        let next = at.join(name);
        match (m.link)(&next) {
            Ok(None) => at = next,
            Ok(Some(to)) => {
                let mut out = if to.has_root() { to } else { relative(&at, &to) };
                out.extend(&names[i + 1..]);
                return Ok(Some(out));
            }
            // Дальше ничего нет — и ссылок тоже.
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(PathRefusal::Link),
        }
    }
    Ok(None)
}

/// Цель относительной ссылки из папки `folder`: `..` снимается по тексту, как
/// это делает Windows.
fn relative(folder: &Path, to: &Path) -> PathBuf {
    let mut out = folder.to_path_buf();
    for part in to.to_string_lossy().split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            name => out.push(name),
        }
    }
    out
}

/// Ни одно из имён `names` внутри `folder` — не ссылка.
pub(super) fn none_on_the_way(folder: &Path, names: &[String], m: &Machine<'_>) -> bool {
    let mut at = folder.to_path_buf();
    for name in names {
        at.push(name);
        match (m.link)(&at) {
            Ok(None) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return true,
            _ => return false,
        }
    }
    true
}
