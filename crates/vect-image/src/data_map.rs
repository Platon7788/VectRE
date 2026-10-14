//! Карта данных модуля (rdex K3, FACTS 21): каждый элемент секций данных —
//! вид, ступень доказательства и доказательства, имя только из артефакта.
//! Граница: rdex говорит, что за байты и чем это доказано; что из этого
//! следует для программы — `vect_db` (запрос `module_data_types`).
//!
//! Двери rdex — по виду образа, как rdex задумал:
//!
//! - **PE-файл** — `data_map` над уже прочитанными директориями
//!   ([`Image::parsed`]), с уже построенными типами и картой функций
//!   вызывающего (их держит `vect_db`), чтобы rdex не строил их второй раз;
//! - **модуль дампа из набора модулей rdex** — `data_map_of_dump_module`:
//!   модуль, каким его держал процесс (захваченные страницы, файл с диска
//!   только там, где страниц нет; расхождение — `PE0262`, побеждают
//!   захваченные байты), значения элементов против файла;
//! - **прочий модуль дампа** (его база не в наборе — скрытый модуль,
//!   найденный нашим поиском) — `data_map_of_memory` над памятью дампа.
//!
//! Отмена — проба [`Cancel`] (R8): rdex спрашивает её каждые 1024
//! заявки и элемента и на каждой секции; отменённая сборка — [`Cancelled`],
//! не карта по частям. Здесь ничего не кэшируется: раз на модуль считает
//! `vect_db`.

use rdex::facts::{
    DataMap, DataMapInputs, FunctionMap, ModuleSet, TypeInfo, data_map, data_map_of_dump_module,
    data_map_of_memory, is_cancelled,
};

use crate::cancel::{Cancel, Cancelled};
use crate::pe::{Image, Inner};

/// Какой дверью rdex построена карта ([`Image::module_data_map`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataMapDoor {
    /// `data_map`: PE-файл.
    File,
    /// `data_map_of_dump_module`: модуль из набора модулей дампа.
    DumpModule,
    /// `data_map_of_memory`: модуль дампа вне набора — по памяти.
    Memory,
}

impl DataMapDoor {
    /// Слово для текста и MCP.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            DataMapDoor::File => "file",
            DataMapDoor::DumpModule => "dump-module",
            DataMapDoor::Memory => "memory",
        }
    }
}

impl Image {
    /// Набор модулей дампа по rdex (`MinidumpLoader::module_set_with`, с
    /// пробой) — вход двери модуля дампа. PE — `Ok(None)`; отказ rdex —
    /// `Ok(Err(фраза))`: тогда модули дампа идут дверью по памяти. Кэш — у
    /// вызывающего (`vect_db`).
    pub fn dump_module_set(
        &self,
        cancel: &Cancel,
    ) -> Result<Option<Result<ModuleSet, String>>, Cancelled> {
        let Inner::Dump(dump) = &self.inner else { return Ok(None) };
        let Some(loader) = dump.loader() else {
            // RGN-1: у папки дампа нет загрузчика минидампа — модули идут
            // дверью по памяти; RGN-3: у сырого региона модулей нет вовсе.
            let why = if self.is_region() {
                crate::heaps::REGION_MODULE_SET
            } else {
                crate::heaps::FOLDER_MODULE_SET
            };
            return Ok(Some(Err(why.to_owned())));
        };
        match loader.module_set_with(&cancel.read_options()) {
            Ok(set) => Ok(Some(Ok(set))),
            Err(e) if is_cancelled(&e) => Err(Cancelled),
            Err(e) => Ok(Some(Err(format!("{e:#}")))),
        }
    }

    /// Карта данных модуля с базой `module_base` (модульный комментарий).
    /// `types`/`functions` — то, что вызывающий уже построил (PE и дверь по
    /// памяти; дверь модуля дампа строит своё сама). `set` — набор модулей
    /// дампа ([`dump_module_set`](Self::dump_module_set)); без него модуль
    /// дампа идёт дверью по памяти. `Ok(None)` — нет такого модуля (у PE —
    /// база не его). Отказ источника карта несёт сама (`PE0244`, статус
    /// «частично»); `Err` — только отмена.
    pub fn module_data_map(
        &self,
        module_base: u64,
        types: Option<&TypeInfo>,
        functions: Option<&FunctionMap>,
        set: Option<&ModuleSet>,
        cancel: &Cancel,
    ) -> Result<Option<(DataMap, DataMapDoor)>, Cancelled> {
        let mut inputs = DataMapInputs::new();
        if let Some(types) = types {
            inputs = inputs.types(types);
        }
        if let Some(functions) = functions {
            inputs = inputs.functions(functions);
        }
        let options = cancel.data_map_options();
        match &self.inner {
            Inner::Pe(_) => {
                if module_base != self.base() {
                    return Ok(None);
                }
                let Some(parsed) = self.parsed() else { return Ok(None) };
                Ok(Some((data_map(&parsed, &inputs, &options)?, DataMapDoor::File)))
            }
            Inner::Dump(dump) => {
                if self.module_at(module_base).is_none_or(|m| m.base != module_base) {
                    return Ok(None);
                }
                if let Some((module, loader)) =
                    set.and_then(|s| s.by_base(module_base)).zip(dump.loader())
                {
                    let map = data_map_of_dump_module(loader, module, None, &options)?;
                    return Ok(Some((map, DataMapDoor::DumpModule)));
                }
                let map = data_map_of_memory(dump.memory(), module_base, &inputs, &options)?;
                Ok(Some((map, DataMapDoor::Memory)))
            }
        }
    }
}
