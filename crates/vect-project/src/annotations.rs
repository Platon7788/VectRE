//! Аннотации образа: имена, комментарии, пользовательские seed'ы и undo.

use super::*;

impl Project {
    /// Пользовательский комментарий строки листинга (B9a). `text.trim()`
    /// пустой — снять комментарий (запись из таблицы удаляется). Одна
    /// write-транзакция: append op + upsert/remove comments.
    ///
    /// Undo восстанавливает предыдущее значение (Some — вернуть текст,
    /// None — снова снять). Формат OPS: `new = ""` — маркер удаления.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_comment(&self, image_id: u64, rva: u64, text: &str) -> Result<(), Error> {
        origin::as_plain(self.set_comment_by(image_id, rva, text, &Edit::human()))
    }

    /// Все комментарии проекта: `(image_id, rva) → text`. Нет таблицы —
    /// пустая карта (совместимо с проектами до B9a).
    pub fn comments(&self) -> Result<BTreeMap<(u64, u64), String>, Error> {
        self.text_rows(COMMENTS, None)
    }

    /// Комментарии одного образа: `rva → text`. Нет записей / нет таблицы —
    /// пустая карта. Читает только диапазон образа.
    pub fn comments_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        Ok(self
            .text_rows(COMMENTS, Some(image_id))?
            .into_iter()
            .map(|((_, rva), t)| (rva, t))
            .collect())
    }

    /// B9b «Make function here» (P в IDA): пометить `rva` образа началом
    /// функции. Одна write-транзакция: append op + upsert в
    /// `user_functions`. Повторный вызов на том же ключе — no-op с точки
    /// зрения состояния таблицы, но op всё равно записан (undo вернёт
    /// прошлое присутствие; для UI это позволяет toggle-семантику).
    ///
    /// Возвращает `Ok(true)`, если seed действительно был добавлен
    /// (раньше отсутствовал), `Ok(false)`, если уже был. UI использует
    /// это чтобы не двоить строку в таблице Функций.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn add_user_function(&self, image_id: u64, rva: u64) -> Result<bool, Error> {
        self.set_user_function(image_id, rva, true)
    }

    /// Обратная операция: снять пользовательский seed. `Ok(true)`, если
    /// присутствовал и удалён; `Ok(false)`, если и так не было.
    pub fn remove_user_function(&self, image_id: u64, rva: u64) -> Result<bool, Error> {
        self.set_user_function(image_id, rva, false)
    }

    fn set_user_function(&self, image_id: u64, rva: u64, present: bool) -> Result<bool, Error> {
        self.set_user_function_by(image_id, rva, present, origin::HUMAN)
    }

    /// «Сделать функцией» с происхождением `origin` (MCP-1) — как
    /// [`Self::add_user_function`].
    pub fn add_user_function_by(
        &self,
        image_id: u64,
        rva: u64,
        origin: &str,
    ) -> Result<bool, Error> {
        self.set_user_function_by(image_id, rva, true, origin)
    }

    /// Все пользовательские seed-адреса проекта: `image_id → Vec<rva>` по
    /// возрастанию `rva`. Нет таблицы — пустая карта (совместимо с
    /// проектами до B9b).
    pub fn user_functions(&self) -> Result<BTreeMap<u64, Vec<u64>>, Error> {
        let mut out: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        // Ключ кортежный, итерация по возрастанию (image_id, rva): `Vec<rva>`
        // каждого образа уже отсортирован.
        for (image_id, rva) in self.seed_rows(None)? {
            out.entry(image_id).or_default().push(rva);
        }
        Ok(out)
    }

    /// Пользовательские seed-адреса одного образа по возрастанию. Нет
    /// записей — пустой Vec. Читает только диапазон образа.
    pub fn user_functions_of_image(&self, image_id: u64) -> Result<Vec<u64>, Error> {
        Ok(self.seed_rows(Some(image_id))?.into_iter().map(|(_, rva)| rva).collect())
    }

    fn seed_rows(&self, image: Option<u64>) -> Result<Vec<(u64, u64)>, Error> {
        let txn = self.read()?;
        let live = Self::live_ids(&txn)?;
        if let Some(id) = image
            && !live.contains(&id)
        {
            return Ok(Vec::new());
        }
        let table = match txn.open_table(USER_FUNCTIONS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let range = match image {
            Some(id) => table.range(image_range(id)),
            None => table.iter(),
        }
        .map_err(Error::from_redb)?;
        let mut out = Vec::new();
        for entry in range {
            let key = entry.map_err(Error::from_redb)?.0.value();
            if live.contains(&key.0) {
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Строки `(image_id, rva) → text` таблицы: все или диапазон образа.
    /// Старая схема (открыта на чтение): без сирот; schema 1 — overlay
    /// `addr → name` единственного образа.
    pub(crate) fn text_rows(
        &self,
        def: TableDefinition<(u64, u64), &str>,
        image: Option<u64>,
    ) -> Result<BTreeMap<(u64, u64), String>, Error> {
        let txn = self.read()?;
        if self.schema == SCHEMA_V1 && def.name() == OVERLAY.name() {
            return v1_names(&txn, image);
        }
        let live = Self::live_ids(&txn)?;
        if let Some(id) = image
            && !live.contains(&id)
        {
            return Ok(BTreeMap::new());
        }
        let table = match txn.open_table(def) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let range = match image {
            Some(id) => table.range(image_range(id)),
            None => table.iter(),
        }
        .map_err(Error::from_redb)?;
        let mut out = BTreeMap::new();
        for entry in range {
            let (k, v) = entry.map_err(Error::from_redb)?;
            let key = k.value();
            if live.contains(&key.0) {
                out.insert(key, v.value().to_owned());
            }
        }
        Ok(out)
    }

    /// Overlay имя функции. Одна write-транзакция: append op + overlay.
    /// Пустое (после `trim`) имя — снять overlay (в журнале `new = ""`,
    /// undo вернёт прежнее имя).
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`], ничего не
    /// записано (RV-H H3).
    pub fn rename_function(&self, image_id: u64, rva: u64, name: &str) -> Result<(), Error> {
        origin::as_plain(self.rename_function_by(image_id, rva, name, &Edit::human()))
    }

    /// Вся overlay-таблица: `(image_id, rva) → name`. Нет таблицы — пустая карта.
    pub fn names(&self) -> Result<BTreeMap<(u64, u64), String>, Error> {
        self.text_rows(OVERLAY, None)
    }

    /// Overlay одного образа: rva → name. Нет записей / нет таблицы — пустая
    /// карта. Читает только диапазон образа.
    pub fn names_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        Ok(self
            .text_rows(OVERLAY, Some(image_id))?
            .into_iter()
            .map(|((_, rva), n)| (rva, n))
            .collect())
    }

    /// Имя из overlay, если задано. Нет записи / нет таблицы — None, не `sub_*`.
    pub fn name_of(&self, image_id: u64, rva: u64) -> Result<Option<String>, Error> {
        if self.schema < SCHEMA_VERSION {
            return Ok(self.names_of_image(image_id)?.remove(&rva));
        }
        let txn = self.read()?;
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(None);
        }
        let table = match txn.open_table(OVERLAY) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        Ok(table.get((image_id, rva)).map_err(Error::from_redb)?.map(|v| v.value().to_owned()))
    }

    /// Inverse последней op. Пустой журнал — ошибка, не паника.
    ///
    /// Неизвестный вид записи (битый файл) — запись снимается, возвращается
    /// [`Error::UnknownOp`]: журнал не застревает на ней навсегда.
    pub fn undo(&self) -> Result<(), Error> {
        let txn = self.write()?;
        let unknown;
        {
            let mut ops = match txn.open_table(OPS) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Err(Error::NothingToUndo),
                Err(e) => return Err(Error::from_redb(e)),
            };
            let live: BTreeSet<u64> = {
                let images = txn.open_table(IMAGES).map_err(Error::from_redb)?;
                let mut ids = BTreeSet::new();
                for entry in images.iter().map_err(Error::from_redb)? {
                    ids.insert(entry.map_err(Error::from_redb)?.0.value());
                }
                ids
            };
            // Запись журнала для образа, которого нет (сирота прежних сборок,
            // см. [`Self::live_ids`]), снимается без отката: её строки никому
            // не видны, и undo не должен тратиться на них.
            let (seq, kind, image_id, rva, old) = loop {
                let op = match ops.last().map_err(Error::from_redb)? {
                    Some((k, v)) => {
                        let (kind, image_id, rva, old, _new) = v.value();
                        (k.value(), kind.to_owned(), image_id, rva, old.map(str::to_owned))
                    }
                    None => return Err(Error::NothingToUndo),
                };
                ops.remove(op.0).map_err(Error::from_redb)?;
                if live.contains(&op.2) {
                    break op;
                }
                origin::forget(&txn, op.0)?;
            };
            drop(ops);
            unknown = origin::revert(&txn, seq, &kind, image_id, rva, old.as_deref())?;
        }
        txn.commit().map_err(Error::from_redb)?;
        match unknown {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}
