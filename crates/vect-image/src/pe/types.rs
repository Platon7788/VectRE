//! Типы модуля (RTTI и P2) и карта функций модуля дампа — двери rdex.

use rdex::facts::{
    FunctionMap, PeRttiError, TypeInfo, is_cancelled, recover_types_from_memory_with,
    recover_types_with,
};

use super::{Image, Inner};
use crate::cancel::{Cancel, Cancelled};
use crate::directories::NOT_THIS_MACHINE;

impl Image {
    /// Типы модуля с базой `module_base` — vftable'ы и объекты RTTI трёх ABI
    /// (`TypeInfo` rdex) **без карты функций** (R17.2): PE —
    /// `recover_types_with` над самим файлом (база — его), дамп —
    /// `recover_types_from_memory_with` над захваченными страницами модуля,
    /// без копии `SizeOfImage`. `None` — нет такого модуля или rdex отказал
    /// в восстановлении (заголовки, потолки): у прежней карты с RTTI это
    /// тоже было «без vtable'ов». Отмена (R8) — `Err(Cancelled)`, не `None`.
    ///
    /// Замер (release, 2026-09-27): mshtml.dll — 109 мс против 740 мс карты с
    /// восстановлением типов (`FunctionMap::of_with_type_recovery_with`),
    /// combase — 21 против 110. Кэш — у вызывающего (`vect_db::module_layout`).
    pub fn module_types(
        &self,
        module_base: u64,
        cancel: &Cancel,
    ) -> Result<Option<TypeInfo>, Cancelled> {
        Ok(self.module_types_or_refusal(module_base, cancel)?.and_then(Result::ok))
    }

    /// [`module_types`](Self::module_types) с отказом rdex (F22): `None` —
    /// нет такого модуля; `Some(Err(фраза))` — rdex отказал в
    /// восстановлении (заголовки, нечитаемая секция, машина), фраза — его
    /// `Display`. Отказ не молчит: строкой его показывает диагностика типов
    /// (`vect_db::module_types_answer`).
    pub fn module_types_or_refusal(
        &self,
        module_base: u64,
        cancel: &Cancel,
    ) -> Result<Option<Result<TypeInfo, String>>, Cancelled> {
        let options = cancel.recover_options();
        let recovered = match &self.inner {
            Inner::Pe(pe) => {
                if module_base != self.base() {
                    return Ok(None);
                }
                recover_types_with(pe, None, &options)
            }
            Inner::Dump(d) => {
                recover_types_from_memory_with(d.memory(), module_base, None, &options)
            }
        };
        match recovered {
            Ok(types) => Ok(Some(Ok(types))),
            Err(PeRttiError::Cancelled) => Err(Cancelled),
            // Не x86/AMD64 — не изъян модуля: фраза с уровнем Info (F22).
            Err(PeRttiError::UnsupportedMachine { machine, .. }) => Ok(Some(Err(format!(
                "{NOT_THIS_MACHINE} {machine:#06x} (rdex recovers the types of x86 and AMD64 modules)"
            )))),
            Err(e) => Ok(Some(Err(e.to_string()))),
        }
    }

    /// Карта функций rdex модуля дампа с базой `module_base` над его
    /// захваченными страницами, с уже восстановленными типами `types`
    /// ([`module_types`](Self::module_types)) — ради именованных структур
    /// без RTTI (конфигурация загрузки, таблицы Guard и SafeSEH, каталог
    /// TLS, каталог экспорта, экспортируемые данные): отдельной двери без
    /// карты у rdex для них нет (просьба R23). У PE те же структуры даёт общая
    /// карта `vect_db::function_map`, и эта функция отвечает `None`. Дорого
    /// (копия `SizeOfImage`, обход): кэш — у вызывающего. Отмена —
    /// `Err(Cancelled)`.
    pub fn dump_module_map(
        &self,
        module_base: u64,
        types: Option<&TypeInfo>,
        cancel: &Cancel,
    ) -> Result<Option<FunctionMap>, Cancelled> {
        let Inner::Dump(d) = &self.inner else { return Ok(None) };
        match FunctionMap::of_mapped_memory_with(
            d.memory(),
            module_base,
            types,
            &cancel.map_options(),
        ) {
            Ok(map) => Ok(Some(map)),
            Err(e) if is_cancelled(&e) => Err(Cancelled),
            Err(_) => Ok(None),
        }
    }
}
