//! Происхождение правок (MCP-1, дизайн 2026-10-05 §4.4): кто — человек или
//! какой агент — поставил имя, комментарий, seed, когда и что было до него.
//!
//! **Таблицы аддитивные, схема та же (4).** Сборка без них их не читает и
//! не пишет: её правки в журнале остаются без строки происхождения и
//! считаются правками человека (так же — всё, что записано до MCP-1).
//! - `op_origins`: `seq` журнала `ops` → (происхождение, время мс,
//!   владелец элемента до правки, его время) — второе нужно отмене: откат
//!   правки возвращает и прежнего владельца.
//! - `owners`: `(вид, образ, rva)` → (происхождение, время мс) — кто
//!   поставил то, что лежит в элементе сейчас.
//!
//! **Правила записи** ([`Edit`]): агент не перезаписывает непустое имя или
//! комментарий человека ([`Refusal::HumanOwned`]), если запись не разрешает
//! этого явно (настройка GUI «агенты могут менять мои имена»); `expect` —
//! значение, которое видел пишущий: другое сейчас — [`Refusal::Conflict`]
//! (с тем, кто и когда поставил текущее). Человек сильнее всегда: его правка
//! не отказывается.
//!
//! **Отмена по происхождению** ([`Project::undo_origin`]): правки одного
//! происхождения откатываются в обратном порядке; элемент, который позже
//! менял кто-то другой, пропускается (и все прежние правки этого
//! происхождения по нему) — отчёт называет, сколько и кем.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{ReadableTable, TableDefinition, TableError, WriteTransaction};

use super::{
    COMMENTS, Error, FUNCTION_INDEX, IMAGES, KIND_COMMENT, KIND_RENAME, KIND_USER_FUNC, OPS,
    OVERLAY, Project, USER_FUNCTIONS, next_seq, require_image,
};

/// Происхождение правок человека (GUI, `vectre`).
pub const HUMAN: &str = "human";

/// Происхождение правок агента `name` (ключ агента или `clientInfo`).
#[must_use]
pub fn agent(name: &str) -> String {
    format!("agent:{name}")
}

/// Правка агента (не человека).
#[must_use]
pub fn is_agent(origin: &str) -> bool {
    origin.starts_with("agent:")
}

/// Происхождение правок, перенесённых импортом знаний (SCR-2,
/// [`Project::import_knowledge`](crate::Project::import_knowledge)): `import:sample:<sha256[..16]>` — из хранилища
/// образца в проект, `import:project:<имя файла>` — из проекта в хранилище.
#[must_use]
pub fn import(source: &str) -> String {
    format!("import:{source}")
}

/// Правка импорта знаний (не человека и не агента).
#[must_use]
pub fn is_import(origin: &str) -> bool {
    origin.starts_with("import:")
}

/// Подпись происхождения для людей: имя агента без префикса, `human` как
/// есть.
#[must_use]
pub fn label(origin: &str) -> &str {
    origin.strip_prefix("agent:").unwrap_or(origin)
}

/// Ответ записи с происхождением — в форму старого API без него: отказ —
/// [`Error::Refused`], прежнее значение отбрасывается.
pub(crate) fn as_plain(r: Result<Result<Option<String>, Refusal>, Error>) -> Result<(), Error> {
    r?.map(drop).map_err(Error::Refused)
}

/// `seq` → (происхождение, мс, прежний владелец, его мс).
type OpOriginRow = (&'static str, u64, Option<&'static str>, u64);
const OP_ORIGINS: TableDefinition<u64, OpOriginRow> = TableDefinition::new("op_origins");
/// `(вид, образ, rva)` → (происхождение, мс).
pub(crate) type OwnerKey = (u8, u64, u64);
const OWNERS: TableDefinition<OwnerKey, (&str, u64)> = TableDefinition::new("owners");

/// Завести таблицы происхождения (схема 5 заводит их явно).
pub(crate) fn create_tables(txn: &WriteTransaction) -> Result<(), Error> {
    txn.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
    txn.open_table(OWNERS).map_err(Error::from_redb)?;
    Ok(())
}

/// Вид элемента с владельцем.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemKind {
    /// Имя функции (overlay).
    Name,
    /// Комментарий к адресу.
    Comment,
    /// Пользовательский seed «Сделать функцией».
    Seed,
}

impl ItemKind {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Name => 1,
            Self::Comment => 2,
            Self::Seed => 3,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Name),
            2 => Some(Self::Comment),
            3 => Some(Self::Seed),
            _ => None,
        }
    }

    fn of_op(kind: &str) -> Option<Self> {
        match kind {
            KIND_RENAME => Some(Self::Name),
            KIND_COMMENT => Some(Self::Comment),
            KIND_USER_FUNC => Some(Self::Seed),
            _ => None,
        }
    }

    /// Слово для текстов отказов и отчётов.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Comment => "comment",
            Self::Seed => "function seed",
        }
    }
}

/// Кто поставил то, что лежит в элементе, и когда (мс от эпохи Unix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub origin: String,
    pub at_ms: u64,
}

/// Чей правка и при каких условиях её принять.
#[derive(Debug, Clone, Copy)]
pub struct Edit<'a> {
    /// [`HUMAN`] или [`agent`]`(name)`.
    pub origin: &'a str,
    /// Значение, которое видел пишущий: `(ожидаемое, значение элемента без
    /// строки в таблице)` — для имени второе — имя образа (экспорт, PDB,
    /// `sub_*`), для комментария — пусто. Другое сейчас —
    /// [`Refusal::Conflict`].
    pub expect: Option<(&'a str, &'a str)>,
    /// Агенту можно перезаписать имя/комментарий человека (настройка GUI).
    pub over_human: bool,
}

impl<'a> Edit<'a> {
    /// Правка человека: без условий.
    #[must_use]
    pub fn human() -> Self {
        Self { origin: HUMAN, expect: None, over_human: false }
    }

    /// Правка происхождения `origin` без `expect`, имена человека защищены.
    #[must_use]
    pub fn by(origin: &'a str) -> Self {
        Self { origin, expect: None, over_human: false }
    }
}

/// Почему правка не принята (ничего не записано).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Элемент — имя/комментарий человека, а пишет агент.
    #[error(
        "human_owned: the {kind} {current:?} was set by the human; agents do not overwrite it \
         (leave a comment next to it instead, or ask the human)",
        kind = .kind.word()
    )]
    HumanOwned { kind: ItemKind, current: String, at_ms: u64 },
    /// Сейчас в элементе не то, что видел пишущий.
    #[error(
        "conflict: the {kind} is {current:?} now, not {expected:?} (set by {by}); read it again",
        kind = .kind.word(),
        by = label(.by)
    )]
    Conflict { kind: ItemKind, expected: String, current: String, by: String, at_ms: u64 },
}

/// Итог [`Project::undo_origin`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoReport {
    /// Откачено правок.
    pub reverted: usize,
    /// Пропущено: элемент позже менял другой — (вид, образ, rva, кто).
    pub skipped: Vec<(ItemKind, u64, u64, String)>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Владелец элемента в транзакции записи; нет строки — `None`.
pub(crate) fn owner_in(txn: &WriteTransaction, key: OwnerKey) -> Result<Option<Owner>, Error> {
    let owners = txn.open_table(OWNERS).map_err(Error::from_redb)?;
    let got = owners.get(key).map_err(Error::from_redb)?;
    Ok(got.map(|v| {
        let (origin, at_ms) = v.value();
        Owner { origin: origin.to_owned(), at_ms }
    }))
}

fn set_owner(txn: &WriteTransaction, key: OwnerKey, owner: Option<&Owner>) -> Result<(), Error> {
    let mut owners = txn.open_table(OWNERS).map_err(Error::from_redb)?;
    match owner {
        Some(o) => owners.insert(key, (o.origin.as_str(), o.at_ms)).map_err(Error::from_redb)?,
        None => owners.remove(key).map_err(Error::from_redb)?,
    };
    Ok(())
}

/// Записать происхождение правки `seq` и нового владельца элемента.
pub(crate) fn record(
    txn: &WriteTransaction,
    seq: u64,
    key: OwnerKey,
    origin: &str,
    prev: Option<&Owner>,
) -> Result<(), Error> {
    let at = now_ms();
    let mut rows = txn.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
    let (prev_origin, prev_at) = prev.map_or((None, 0), |o| (Some(o.origin.as_str()), o.at_ms));
    rows.insert(seq, (origin, at, prev_origin, prev_at)).map_err(Error::from_redb)?;
    drop(rows);
    set_owner(txn, key, Some(&Owner { origin: origin.to_owned(), at_ms: at }))
}

/// Правило [`Edit`] для текстового элемента с текущим значением `row`
/// (`None` — строки нет) и владельцем `owner`.
fn check(
    kind: ItemKind,
    row: Option<&str>,
    owner: Option<&Owner>,
    edit: &Edit<'_>,
) -> Result<(), Refusal> {
    let current = row.filter(|s| !s.is_empty());
    if let Some((want, absent)) = edit.expect {
        let now = current.unwrap_or(absent);
        if now != want {
            let by = match (current, owner) {
                (Some(_), Some(o)) => o.origin.clone(),
                (Some(_), None) => HUMAN.to_owned(),
                (None, _) => "image".to_owned(),
            };
            return Err(Refusal::Conflict {
                kind,
                expected: want.to_owned(),
                current: now.to_owned(),
                by,
                at_ms: owner.map_or(0, |o| o.at_ms),
            });
        }
    }
    // Непустое значение без владельца — запись до MCP-1 или старой сборкой:
    // человек.
    let human = owner.is_none_or(|o| !is_agent(&o.origin));
    if let Some(cur) = current
        && is_agent(edit.origin)
        && human
        && !edit.over_human
    {
        return Err(Refusal::HumanOwned {
            kind,
            current: cur.to_owned(),
            at_ms: owner.map_or(0, |o| o.at_ms),
        });
    }
    Ok(())
}

impl Project {
    /// Имя функции с происхождением: [`Self::rename_function`] под правилом
    /// `edit`; прежнее имя проекта (`None` — его не было). Отказ —
    /// `Ok(Err(refusal))`, ничего не записано.
    pub fn rename_function_by(
        &self,
        image_id: u64,
        rva: u64,
        name: &str,
        edit: &Edit<'_>,
    ) -> Result<Result<Option<String>, Refusal>, Error> {
        self.write_text(ItemKind::Name, image_id, rva, name.trim(), edit)
    }

    /// Комментарий с происхождением: [`Self::set_comment`] под правилом
    /// `edit`.
    pub fn set_comment_by(
        &self,
        image_id: u64,
        rva: u64,
        text: &str,
        edit: &Edit<'_>,
    ) -> Result<Result<Option<String>, Refusal>, Error> {
        self.write_text(ItemKind::Comment, image_id, rva, text.trim(), edit)
    }

    /// Имя или комментарий: журнал `ops`, таблица значения, происхождение —
    /// одной транзакцией.
    fn write_text(
        &self,
        kind: ItemKind,
        image_id: u64,
        rva: u64,
        value: &str,
        edit: &Edit<'_>,
    ) -> Result<Result<Option<String>, Refusal>, Error> {
        let (table, op_kind) = match kind {
            ItemKind::Name => (OVERLAY, KIND_RENAME),
            ItemKind::Comment => (COMMENTS, KIND_COMMENT),
            ItemKind::Seed => unreachable!("seeds are not text"),
        };
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let key = (image_id, rva);
        let okey = (kind.code(), image_id, rva);
        let old = {
            let mut values = txn.open_table(table).map_err(Error::from_redb)?;
            let old = values.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            let owner = owner_in(&txn, okey)?;
            if let Err(refusal) = check(kind, old.as_deref(), owner.as_ref(), edit) {
                // Ни строки журнала, ни ревизии: транзакция уронена.
                drop(values);
                txn.abort().map_err(Error::from_redb)?;
                return Ok(Err(refusal));
            }
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = next_seq(&ops)?;
            ops.insert(seq, (op_kind, image_id, rva, old.as_deref(), value))
                .map_err(Error::from_redb)?;
            if value.is_empty() {
                values.remove(key).map_err(Error::from_redb)?;
            } else {
                values.insert(key, value).map_err(Error::from_redb)?;
            }
            drop((values, ops));
            record(&txn, seq, okey, edit.origin, owner.as_ref())?;
            old
        };
        txn.commit().map_err(Error::from_redb)?;
        Ok(Ok(old))
    }

    /// Seed «Сделать функцией» (`present`) или его снятие — с
    /// происхождением `origin`; `true` — множество seed'ов изменилось.
    pub(crate) fn set_user_function_by(
        &self,
        image_id: u64,
        rva: u64,
        present: bool,
        origin: &str,
    ) -> Result<bool, Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let changed;
        {
            let mut table = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            let key = (image_id, rva);
            let was_present = table.get(key).map_err(Error::from_redb)?.is_some();
            changed = was_present != present;
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = next_seq(&ops)?;
            // `old` = предыдущее присутствие («1» / «0»); `None` — ключа в
            // таблице никогда не касались (первый add).
            let old_flag = was_present.then_some("1");
            let new_flag = if present { "1" } else { "0" };
            ops.insert(seq, (KIND_USER_FUNC, image_id, rva, old_flag, new_flag))
                .map_err(Error::from_redb)?;
            if present {
                table.insert(key, 1u8).map_err(Error::from_redb)?;
            } else {
                table.remove(key).map_err(Error::from_redb)?;
            }
            if changed {
                // Seed'ы — вход discovery: сохранённый список функций устарел.
                let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
                index.remove(image_id).map_err(Error::from_redb)?;
            }
            drop((table, ops));
            let okey = (ItemKind::Seed.code(), image_id, rva);
            let owner = owner_in(&txn, okey)?;
            record(&txn, seq, okey, origin, owner.as_ref())?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(changed)
    }

    /// Владельцы элементов образа `image_id`: `(вид, rva)` → владелец.
    /// Таблицы нет (проект старой сборки) — пусто.
    pub fn owners_of_image(
        &self,
        image_id: u64,
    ) -> Result<std::collections::BTreeMap<(ItemKind, u64), Owner>, Error> {
        let txn = self.read()?;
        let table = match txn.open_table(OWNERS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Default::default()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = std::collections::BTreeMap::new();
        for code in 1..=3u8 {
            let Some(kind) = ItemKind::of_code(code) else { continue };
            let rows = table
                .range((code, image_id, 0)..=(code, image_id, u64::MAX))
                .map_err(Error::from_redb)?;
            for entry in rows {
                let (k, v) = entry.map_err(Error::from_redb)?;
                let (origin, at_ms) = v.value();
                out.insert((kind, k.value().2), Owner { origin: origin.to_owned(), at_ms });
            }
        }
        Ok(out)
    }

    /// Владельцы всех элементов проекта: `(образ, вид, rva)` → владелец.
    /// Таблицы нет — пусто.
    pub fn owners(&self) -> Result<std::collections::BTreeMap<(u64, ItemKind, u64), Owner>, Error> {
        let txn = self.read()?;
        let table = match txn.open_table(OWNERS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Default::default()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = std::collections::BTreeMap::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            let (code, image_id, rva) = k.value();
            let Some(kind) = ItemKind::of_code(code) else { continue };
            let (origin, at_ms) = v.value();
            out.insert((image_id, kind, rva), Owner { origin: origin.to_owned(), at_ms });
        }
        Ok(out)
    }

    /// Владелец одного элемента; нет строки — `None` (значение, если оно
    /// есть, поставил человек — см. модуль).
    pub fn owner_of(
        &self,
        kind: ItemKind,
        image_id: u64,
        rva: u64,
    ) -> Result<Option<Owner>, Error> {
        let txn = self.read()?;
        let table = match txn.open_table(OWNERS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let got = table.get((kind.code(), image_id, rva)).map_err(Error::from_redb)?;
        Ok(got.map(|v| {
            let (origin, at_ms) = v.value();
            Owner { origin: origin.to_owned(), at_ms }
        }))
    }

    /// Происхождения, у которых в журнале есть правки, и их число
    /// (правки без строки происхождения — [`HUMAN`]).
    pub fn origins(&self) -> Result<std::collections::BTreeMap<String, usize>, Error> {
        let txn = self.read()?;
        let mut out = std::collections::BTreeMap::new();
        let ops = match txn.open_table(OPS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(out),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let rows = match txn.open_table(OP_ORIGINS) {
            Ok(t) => Some(t),
            Err(TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(Error::from_redb(e)),
        };
        for entry in ops.iter().map_err(Error::from_redb)? {
            let (seq, _) = entry.map_err(Error::from_redb)?;
            let origin = match &rows {
                Some(t) => t
                    .get(seq.value())
                    .map_err(Error::from_redb)?
                    .map_or_else(|| HUMAN.to_owned(), |v| v.value().0.to_owned()),
                None => HUMAN.to_owned(),
            };
            *out.entry(origin).or_insert(0) += 1;
        }
        Ok(out)
    }

    /// Отменить все правки происхождения `origin` в обратном порядке,
    /// пропуская элементы, которые позже менял другой (см. модуль).
    pub fn undo_origin(&self, origin: &str) -> Result<UndoReport, Error> {
        let txn = self.write()?;
        let mut report = UndoReport::default();
        {
            let live = live_in(&txn)?;
            let mut list: Vec<(u64, String, u64, u64, Option<String>, String)> = Vec::new();
            {
                let ops = txn.open_table(OPS).map_err(Error::from_redb)?;
                let rows = txn.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
                for entry in ops.iter().map_err(Error::from_redb)?.rev() {
                    let (k, v) = entry.map_err(Error::from_redb)?;
                    let (kind, image_id, rva, old, _new) = v.value();
                    let seq = k.value();
                    let by = rows
                        .get(seq)
                        .map_err(Error::from_redb)?
                        .map_or_else(|| HUMAN.to_owned(), |v| v.value().0.to_owned());
                    list.push((seq, kind.to_owned(), image_id, rva, old.map(str::to_owned), by));
                }
            }
            // Элемент, который после правки трогал другой: (вид, образ, rva).
            let mut touched: std::collections::BTreeMap<(String, u64, u64), String> =
                std::collections::BTreeMap::new();
            let mut skipped_items = BTreeSet::new();
            for (seq, kind, image_id, rva, old, by) in list {
                let item = (kind.clone(), image_id, rva);
                if by != origin {
                    touched.entry(item).or_insert(by);
                    continue;
                }
                if let Some(other) = touched.get(&item) {
                    if skipped_items.insert(item.clone())
                        && let Some(k) = ItemKind::of_op(&kind)
                    {
                        report.skipped.push((k, image_id, rva, other.clone()));
                    }
                    continue;
                }
                txn.open_table(OPS)
                    .map_err(Error::from_redb)?
                    .remove(seq)
                    .map_err(Error::from_redb)?;
                if live.contains(&image_id)
                    && revert(&txn, seq, &kind, image_id, rva, old.as_deref())?.is_none()
                {
                    report.reverted += 1;
                } else {
                    forget(&txn, seq)?;
                }
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(report)
    }
}

fn live_in(txn: &WriteTransaction) -> Result<BTreeSet<u64>, Error> {
    let images = txn.open_table(IMAGES).map_err(Error::from_redb)?;
    let mut ids = BTreeSet::new();
    for entry in images.iter().map_err(Error::from_redb)? {
        ids.insert(entry.map_err(Error::from_redb)?.0.value());
    }
    Ok(ids)
}

/// Строка происхождения правки `seq` — прочь (правка снята без отката).
pub(crate) fn forget(txn: &WriteTransaction, seq: u64) -> Result<(), Error> {
    let mut rows = txn.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
    rows.remove(seq).map_err(Error::from_redb)?;
    Ok(())
}

/// Откатить снятую с журнала правку `seq` (`kind` элемента `(image_id,
/// rva)`, прежнее значение `old`) и вернуть элементу прежнего владельца.
/// Неизвестный вид — `Some(UnknownOp)`, ничего не откачено.
pub(crate) fn revert(
    txn: &WriteTransaction,
    seq: u64,
    kind: &str,
    image_id: u64,
    rva: u64,
    old: Option<&str>,
) -> Result<Option<Error>, Error> {
    let key = (image_id, rva);
    let item = match kind {
        KIND_RENAME | KIND_COMMENT => {
            let def = if kind == KIND_RENAME { OVERLAY } else { COMMENTS };
            let mut table = txn.open_table(def).map_err(Error::from_redb)?;
            match old {
                Some(text) if !text.is_empty() => {
                    table.insert(key, text).map_err(Error::from_redb)?;
                }
                _ => {
                    table.remove(key).map_err(Error::from_redb)?;
                }
            }
            ItemKind::of_op(kind)
        }
        KIND_USER_FUNC => {
            let mut table = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            let was = table.get(key).map_err(Error::from_redb)?.is_some();
            // Раньше seed был помечен — вернуть его; иначе снять (`None` —
            // никогда не касались, `Some("0")` — только что убрали).
            let restore = old == Some("1");
            if restore {
                table.insert(key, 1u8).map_err(Error::from_redb)?;
            } else {
                table.remove(key).map_err(Error::from_redb)?;
            }
            if was != restore {
                let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
                index.remove(image_id).map_err(Error::from_redb)?;
            }
            Some(ItemKind::Seed)
        }
        _ => None,
    };
    let Some(item) = item else {
        forget(txn, seq)?;
        return Ok(Some(Error::UnknownOp { seq, kind: kind.to_owned() }));
    };
    // Прежний владелец — из строки происхождения правки; её нет (правка
    // старой сборки) — владельца не трогаем.
    let prev = {
        let mut rows = txn.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
        let got = rows.remove(seq).map_err(Error::from_redb)?;
        got.map(|v| {
            let (_, _, prev, prev_at) = v.value();
            prev.map(|o| Owner { origin: o.to_owned(), at_ms: prev_at })
        })
    };
    if let Some(prev) = prev {
        set_owner(txn, (item.code(), image_id, rva), prev.as_ref())?;
    }
    Ok(None)
}

/// Строки происхождения образа `image_id` — прочь вместе с ним (журнал его
/// правок снимает `images::cascade_delete`; `seqs` — их номера).
pub(crate) fn cascade(txn: &WriteTransaction, image_id: u64, seqs: &[u64]) -> Result<(), Error> {
    let mut owners = txn.open_table(OWNERS).map_err(Error::from_redb)?;
    owners.retain(|(_, id, _), _| id != image_id).map_err(Error::from_redb)?;
    let mut rows = txn.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
    for &seq in seqs {
        rows.remove(seq).map_err(Error::from_redb)?;
    }
    Ok(())
}
