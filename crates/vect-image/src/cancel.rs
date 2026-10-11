//! Остановка долгих чтений образа (rdex R8, план rdex-интеграции, раздел
//! «R8 (отмена)»).
//!
//! Открытие PE зовёт долгие двери rdex — таблицы указателей
//! (`pointer_tables_from_parsed`: 0,7 с на mshtml.dll, 11 с на msedge.dll),
//! семена scope/C++ EH; типы модуля ([`crate::Image::module_types`], R17.2)
//! и карта модуля дампа ([`crate::Image::dump_module_map`]). Без отмены
//! закрытая вкладка ждала их до конца. Здесь — одна проба на всё чтение:
//! [`Cancel`] несёт `rdex::facts::CancelProbe` в `_with`-двери rdex и
//! спрашивается между модулями дампа в наших собственных циклах.
//!
//! Контракт тот же, что у rdex: без пробы результат тот же, что у двери
//! без опций; поднятая проба — [`Cancelled`], а не частичный результат;
//! память отменённого вызова rdex освобождает на своём потоке
//! (`rdex-cancel-reaper`), не на нашем.

use std::fmt;

use rdex::facts::{
    CancelProbe, CensusOptions, DataMapOptions, FunctionMapOptions, HeapWalkOptions,
    PointerTableOptions, ReadOptions, RecoverOptions,
};

/// Чтение отменено пробой [`Cancel`]: частичного результата нет, и
/// принимать его за полный нельзя.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("cancelled")]
pub struct Cancelled;

impl From<rdex::facts::Cancelled> for Cancelled {
    fn from(_: rdex::facts::Cancelled) -> Self {
        Cancelled
    }
}

/// Что может остановить долгое чтение образа: проба rdex или ничего.
/// Владеющее значение (`Clone + Send + Sync + 'static`), как опции rdex.
#[derive(Clone, Default)]
pub struct Cancel(Option<CancelProbe>);

impl Cancel {
    /// Без пробы: чтение не останавливается, результат — как у двери rdex
    /// без опций.
    #[must_use]
    pub fn none() -> Self {
        Self(None)
    }

    /// С пробой: `true` из неё останавливает чтение ([`Cancelled`]).
    #[must_use]
    pub fn with_probe(probe: CancelProbe) -> Self {
        Self(Some(probe))
    }

    /// Проба, если есть.
    #[must_use]
    pub fn probe(&self) -> Option<&CancelProbe> {
        self.0.as_ref()
    }

    /// Проба ответила «стоп».
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.as_ref().is_some_and(|probe| probe())
    }

    /// `Err(Cancelled)`, если проба ответила «стоп», — для наших циклов
    /// между вызовами rdex (модули дампа).
    pub fn check(&self) -> Result<(), Cancelled> {
        if self.is_cancelled() { Err(Cancelled) } else { Ok(()) }
    }

    pub(crate) fn read_options(&self) -> ReadOptions {
        match &self.0 {
            Some(probe) => ReadOptions::new().with_cancel(probe.clone()),
            None => ReadOptions::new(),
        }
    }

    pub(crate) fn map_options(&self) -> FunctionMapOptions {
        match &self.0 {
            Some(probe) => FunctionMapOptions::new().with_cancel(probe.clone()),
            None => FunctionMapOptions::new(),
        }
    }

    pub(crate) fn recover_options(&self) -> RecoverOptions {
        match &self.0 {
            Some(probe) => RecoverOptions::new().with_cancel(probe.clone()),
            None => RecoverOptions::new(),
        }
    }

    /// Опции обхода куч дампа (K1): проба и потолки rdex по умолчанию
    /// (`rdex::limits::MAX_HEAP_*`).
    pub(crate) fn heap_options(&self) -> HeapWalkOptions {
        match &self.0 {
            Some(probe) => HeapWalkOptions::new().with_cancel(probe.clone()),
            None => HeapWalkOptions::new(),
        }
    }

    /// Опции карты данных модуля (K3, FACTS 21): проба и умолчания rdex —
    /// сертификаты эмуляции CRT включены, потолки `rdex::limits`.
    pub(crate) fn data_map_options(&self) -> DataMapOptions {
        match &self.0 {
            Some(probe) => DataMapOptions::new().cancel(probe.clone()),
            None => DataMapOptions::new(),
        }
    }

    /// Опции переписи объектов дампа (K2, UI-5): только проба.
    pub(crate) fn census_options(&self) -> CensusOptions {
        match &self.0 {
            Some(probe) => CensusOptions::new().with_cancel(probe.clone()),
            None => CensusOptions::new(),
        }
    }

    pub(crate) fn table_options(&self) -> PointerTableOptions {
        match &self.0 {
            Some(probe) => PointerTableOptions::new().with_cancel(probe.clone()),
            None => PointerTableOptions::new(),
        }
    }
}

impl fmt::Debug for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Cancel").field(&self.0.as_ref().map(|_| "probe")).finish()
    }
}
