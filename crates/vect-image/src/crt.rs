//! Помощники CRT образа по роли и поведению (rdex R22, FACTS 28): проба
//! стека, проба alloca, проверка куки /GS и её отчёт о сбое — где тело,
//! что решило роль и откуда эффект вызова на вызывающего (`Effect`:
//! наблюдён на прогонах сертификата, по имени или опровергнут).
//!
//! Потребитель берёт эффект только через `Effect::usable_abi` — у
//! опровергнутого его нет, и вызов такого помощника остаётся неизвестным.

use std::collections::HashMap;
use std::sync::Arc;

use rdex::facts::{CrtHelperOptions, CrtHelpers, FunctionMap, crt_helpers};

use crate::{Cancel, Cancelled};

impl crate::Image {
    /// Помощники CRT PE-файла над картой функций `map` (её даёт
    /// [`function_map`](Self::function_map)). `symbols` — символы,
    /// **начинающиеся** по адресу (PDB: процедуры и публичные), как
    /// `(VA, имя)`; пусто — без символов: роли решают имена образа и якоря
    /// с сертификатом. `Ok(None)` — дамп (помощники модулей дампа — вместе
    /// с их картами функций, P7.4); отмена — `Err(Cancelled)`.
    pub fn crt_helpers(
        &self,
        map: &FunctionMap,
        symbols: &[(u64, String)],
        cancel: &Cancel,
    ) -> Result<Option<CrtHelpers>, Cancelled> {
        let Some(parsed) = self.parsed() else { return Ok(None) };
        let mut options = CrtHelperOptions::new();
        if let Some(probe) = cancel.probe() {
            options = options.with_cancel(probe.clone());
        }
        if !symbols.is_empty() {
            let list: Arc<[(u64, String)]> = symbols.iter().cloned().collect();
            let by_va: HashMap<u64, String> = symbols.iter().cloned().collect();
            options = options
                .with_symbols(Arc::new(move |va| by_va.get(&va).cloned()))
                .with_symbol_list(list);
        }
        Ok(Some(crt_helpers(&parsed, map, &options)?))
    }
}
