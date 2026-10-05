//! Что называет искажённое имя — код или данные (LST-4): экспорт символа
//! данных (`??_7X@@6B@` — vftable, `?g@@3HA` — переменная, `??_R4…` — RTTI)
//! не начало функции.

use rdex::facts::{MsvcSymbol, StructureRefusal, SymbolKind};

/// Чем назван адрес по одному имени.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymbolClass {
    /// Функция, метод, thunk, динамический инициализатор.
    Code,
    /// Переменная, vftable / vbtable, RTTI, строковый литерал, страж
    /// локальной статики.
    Data,
    /// Имя не говорит: не искажённое, отказ демангера, конструкция, которой
    /// структура rdex не знает.
    Unknown,
}

/// Слот экспорта с этими именами — символ данных: хоть одно имя —
/// [`SymbolClass::Data`] и ни одно — не [`SymbolClass::Code`] (имя без
/// искажения и отказ демангера ничего не решают).
pub fn export_names_data<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    let mut data = false;
    for name in names {
        match symbol_class(name) {
            SymbolClass::Code => return false,
            SymbolClass::Data => data = true,
            SymbolClass::Unknown => {}
        }
    }
    data
}

/// Класс символа по искажённому имени. MSVC — по структуре демангла rdex
/// (`msvc_structured`: функция / переменная / особый символ), Itanium — по
/// префиксам особых имён (`_ZTV` vtable, `_ZTI`/`_ZTS` typeinfo, `_ZTT` VTT).
/// Имя без искажения ничего не доказывает — [`SymbolClass::Unknown`].
#[must_use]
pub fn symbol_class(name: &str) -> SymbolClass {
    if !super::looks_mangled(name) {
        return SymbolClass::Unknown;
    }
    if name.starts_with(".?A") {
        return SymbolClass::Data;
    }
    if let Some(rest) = name.strip_prefix("_ZT") {
        return match rest.as_bytes().first() {
            Some(b'V' | b'I' | b'S' | b'T') => SymbolClass::Data,
            _ => SymbolClass::Unknown,
        };
    }
    if !name.starts_with('?') {
        return SymbolClass::Unknown;
    }
    let Ok(answer) = rdex::facts::msvc_structured(name) else { return SymbolClass::Unknown };
    match answer.structure {
        Ok(MsvcSymbol::Function(_)) => SymbolClass::Code,
        Ok(MsvcSymbol::Variable(_)) => SymbolClass::Data,
        Ok(_) => SymbolClass::Unknown,
        Err(StructureRefusal::NotAFunctionOrVariable { kind }) => match kind {
            SymbolKind::TypeDescriptor
            | SymbolKind::RttiOrTypeName
            | SymbolKind::SpecialTable
            | SymbolKind::LocalStaticGuard
            | SymbolKind::StringLiteral => SymbolClass::Data,
            SymbolKind::DynamicInitializer | SymbolKind::VcallThunk => SymbolClass::Code,
            _ => SymbolClass::Unknown,
        },
        Err(_) => SymbolClass::Unknown,
    }
}
