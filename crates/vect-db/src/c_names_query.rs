//! Имена данных образа для печати C функции ([`vect_decomp::DataSym`]):
//! по ссылкам самой функции ([`crate::function_data_refs`]), теми же
//! правилами, что у листинга.
//!
//! - Адрес, который код берёт как значение, и там строка (правила строк по
//!   ссылке, [`crate::string_at_reference`]) — имя строки по правилу IDA
//!   (`aFunctionS`, [`crate::string_label`]).
//! - Обращение к памяти ширины 1/2/4/8 в неисполняемой секции — ячейка:
//!   имя экспорта, имя rdex (`__security_cookie`, имя из артефакта), иначе
//!   по ширине (`dword_4400A0`, [`crate::sized_prefix`]).
//!
//! Только ссылки функции: печать одной функции не строит скан строк, ссылки
//! и строки всего образа.

use std::collections::{BTreeMap, HashSet};

use vect_decomp::{CellConstant, DataNames, DataSym};

use crate::queries::Function;
use crate::{DataRefKind, Db, ImageInput};

/// Имена данных, на которые ссылается функция `f`.
pub fn c_data_names(db: &dyn Db, img: ImageInput, f: Function<'_>) -> DataNames {
    let index = crate::layout_query::section_index(db, img);
    let image = img.parsed(db);
    let mut out: DataNames = BTreeMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    for r in crate::function_data_refs(db, img, f) {
        if out.contains_key(&r.to) {
            continue;
        }
        let Some(sec) = crate::layout_query::section_at(index, r.to) else { continue };
        let constant = constant(image, r.to, r.size, !sec.executable);
        if sec.executable {
            if constant.is_some() && r.kind == DataRefKind::Access {
                let sym = DataSym { name: String::new(), string: None, cell: None, constant };
                out.insert(r.to, sym);
            }
            continue;
        }
        let sym = match r.kind {
            DataRefKind::Offset => {
                let text = match crate::string_at_reference(db, img, r.to) {
                    Some(s) => s.text,
                    // Пустая строка `""`: адрес нулевого байта в
                    // неизменяемых данных (`lua_pushstring(L, "")`). В
                    // изменяемых — скорее буфер, не строка.
                    None if empty_string_at(image, r.to) => String::new(),
                    None => continue,
                };
                let name = unique(crate::string_label(&text, r.to), r.to, &mut taken);
                DataSym { name, string: Some(text), cell: None, constant: None }
            }
            DataRefKind::Access if matches!(r.size, 1 | 2 | 4 | 8) => {
                let size = u16::from(r.size);
                let named = image
                    .exports_slice()
                    .iter()
                    .find(|e| e.addr == r.to)
                    .map(|e| e.name.clone())
                    .or_else(|| rdex_name(db, img, r.to))
                    .filter(|n| c_identifier(n));
                let name =
                    named.unwrap_or_else(|| format!("{}{:X}", crate::sized_prefix(r.size), r.to));
                DataSym {
                    name: unique(name, r.to, &mut taken),
                    string: None,
                    cell: Some(size),
                    constant,
                }
            }
            _ => continue,
        };
        out.insert(r.to, sym);
    }
    out
}

/// The number at `addr`, where the image says the program does not write.
fn constant(image: &vect_image::Image, addr: u64, size: u8, data: bool) -> Option<CellConstant> {
    if !matches!(size, 4 | 8) || !image.is_read_only(addr, size.into()) {
        return None;
    }
    let bytes = image.bytes_at(addr, size.into())?;
    let bits = bytes.iter().rev().fold(0, |bits, b| bits << 8 | u64::from(*b));
    Some(CellConstant { bits, size: size.into(), fixed: data })
}

/// По `addr` — нулевой байт неизменяемых данных, перед которым тоже ноль
/// или граница выравнивания: начало пустой строки, а не хвост другой.
fn empty_string_at(image: &vect_image::Image, addr: u64) -> bool {
    image.is_read_only(addr, 1)
        && image.bytes_at(addr, 1).is_some_and(|b| b[0] == 0)
        && (addr.is_multiple_of(4) || image.bytes_at(addr - 1, 1).is_some_and(|b| b[0] == 0))
}

/// Имя элемента карты данных rdex, который начинается на `addr`.
fn rdex_name(db: &dyn Db, img: ImageInput, addr: u64) -> Option<String> {
    let types = crate::data_types_near(db, img, addr)?;
    types.starting_at(addr).iter().find_map(|r| r.label().map(str::to_owned))
}

/// Идентификатор C, который печать не спутает со своими именами
/// (`v12`, `s4`, `s_m8`, `a0` — локальные, параметры, слоты кадра).
fn c_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let head_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    head_ok
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !local_like(name)
        && !matches!(name, "if" | "do" | "for" | "int" | "char" | "void" | "return" | "while")
}

/// Похоже на имя печати: буква `v`/`s`/`a` и цифры, `s_m` и цифры.
fn local_like(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("s_m").is_some_and(digits)
        || ["v", "s", "a"].iter().any(|p| name.strip_prefix(p).is_some_and(digits))
}

/// Имя, ещё не занятое в функции (иначе — с адресом), и идентификатор C.
fn unique(name: String, addr: u64, taken: &mut HashSet<String>) -> String {
    let name = if c_identifier(&name) && !taken.contains(&name) {
        name
    } else {
        format!("{}_{addr:X}", if c_identifier(&name) { name.as_str() } else { "unk" })
    };
    taken.insert(name.clone());
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_never_look_like_the_printers_own_and_stay_unique() {
        assert!(!c_identifier("a12") && !c_identifier("v3") && !c_identifier("s_m8"));
        assert!(c_identifier("aFunctionS") && c_identifier("__security_cookie"));
        assert!(!c_identifier("??_R4Foo@@6B@"));
        let mut taken = HashSet::new();
        assert_eq!(unique("aHello".into(), 0x10, &mut taken), "aHello");
        assert_eq!(unique("aHello".into(), 0x20, &mut taken), "aHello_20");
        assert_eq!(unique("a1".into(), 0x30, &mut taken), "unk_30");
    }
}
