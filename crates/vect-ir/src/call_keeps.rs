//! Что вызов **не** портит (CS-3): по адресу инструкции вызова — волатильные
//! слоты ABI, которые вызываемый доказанно сохраняет (полная сводка CS-2,
//! `Proof::Proven`). Вне таблицы вызов портит все волатильные слоты режима,
//! как велит ABI.
//!
//! Одна таблица на функцию, у всех, кто моделирует возврат из вызова:
//! построитель SSA не заводит за вызовом версий сохранённых слотов,
//! исполнитель не пишет в них синтетику, выход из SSA не ставит на них
//! порчу. Расхождение этих трёх — ложь оракула, поэтому таблица одна и едет
//! вместе с SSA ([`crate::SsaFunc::call_keeps`]).

use crate::Varnode;

/// Сохранённые слоты по адресам вызовов, по возрастанию адреса.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct CallKeeps(Vec<(u64, Vec<Varnode>)>);

impl CallKeeps {
    /// Таблица из пар (адрес вызова, сохранённые слоты): пустые списки
    /// отброшены, адреса и слоты упорядочены, повторы адреса слиты.
    pub fn new(entries: impl IntoIterator<Item = (u64, Vec<Varnode>)>) -> Self {
        let mut v: Vec<(u64, Vec<Varnode>)> =
            entries.into_iter().filter(|(_, s)| !s.is_empty()).collect();
        v.sort_by_key(|&(at, _)| at);
        let mut out: Vec<(u64, Vec<Varnode>)> = Vec::with_capacity(v.len());
        for (at, slots) in v {
            match out.last_mut() {
                Some((last, s)) if *last == at => s.extend(slots),
                _ => out.push((at, slots)),
            }
        }
        for (_, s) in &mut out {
            s.sort_unstable();
            s.dedup();
        }
        Self(out)
    }

    /// Слоты, которые вызов по адресу `at` сохраняет; пусто — портит всё по
    /// ABI.
    pub fn at(&self, at: u64) -> &[Varnode] {
        match self.0.binary_search_by_key(&at, |&(a, _)| a) {
            Ok(i) => &self.0[i].1,
            Err(_) => &[],
        }
    }

    /// Сохраняет ли вызов по адресу `at` слот `slot`.
    pub fn keeps(&self, at: u64, slot: Varnode) -> bool {
        self.at(at).contains(&slot)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Пары (адрес вызова, сохранённые слоты) по возрастанию адреса.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &[Varnode])> {
        self.0.iter().map(|(a, s)| (*a, s.as_slice()))
    }
}
