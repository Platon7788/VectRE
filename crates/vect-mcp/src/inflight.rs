//! Вызовы в полёте (MCP-1, дизайн 2026-10-05 §4.2): не больше
//! [`PER_ORIGIN`] на агента и [`TOTAL`] всего; сверх — явный отказ
//! `too_many_in_flight` с `retry_after_ms`, а не очередь без дна.
//!
//! Счёт — по подписи агента ([`crate::caller::Caller::label`]); держит его
//! охрана [`Flight`] на время вызова (и уроненное будущее отпускает её).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Вызовов одного агента в полёте не больше.
pub const PER_ORIGIN: usize = 8;
/// Вызовов всех агентов в полёте не больше.
pub const TOTAL: usize = 32;
/// Через сколько повторить отказанный вызов.
pub const RETRY_AFTER_MS: u64 = 200;

#[derive(Debug, Default)]
struct Counts {
    by: HashMap<String, usize>,
    total: usize,
}

/// Счёт вызовов в полёте (см. модуль).
#[derive(Debug)]
pub struct InFlight {
    per_origin: usize,
    total: usize,
    counts: Mutex<Counts>,
}

impl Default for InFlight {
    fn default() -> Self {
        Self::new(PER_ORIGIN, TOTAL)
    }
}

/// Охрана одного вызова в полёте.
#[derive(Debug)]
pub struct Flight {
    owner: Arc<InFlight>,
    who: String,
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut c = self.owner.counts();
        if let Some(n) = c.by.get_mut(&self.who) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.by.remove(&self.who);
            }
        }
        c.total = c.total.saturating_sub(1);
    }
}

impl InFlight {
    #[must_use]
    pub fn new(per_origin: usize, total: usize) -> Self {
        Self { per_origin, total, counts: Mutex::default() }
    }

    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Начать вызов агента `who`; предел — текст отказа.
    ///
    /// # Errors
    /// `too_many_in_flight: …` — у агента или у всех вызовов на пределе.
    pub fn enter(self: &Arc<Self>, who: &str) -> Result<Flight, String> {
        let mut c = self.counts();
        let mine = c.by.get(who).copied().unwrap_or(0);
        if mine >= self.per_origin || c.total >= self.total {
            return Err(format!(
                "too_many_in_flight: {mine} calls of {who} and {} in all are running (at most {} \
                 per agent, {} in all); retry_after_ms={RETRY_AFTER_MS}",
                c.total, self.per_origin, self.total
            ));
        }
        *c.by.entry(who.to_owned()).or_insert(0) += 1;
        c.total += 1;
        Ok(Flight { owner: Arc::clone(self), who: who.to_owned() })
    }

    /// Вызовов в полёте: по агентам (по имени) и всего.
    #[must_use]
    pub fn snapshot(&self) -> (Vec<(String, usize)>, usize) {
        let c = self.counts();
        let mut by: Vec<(String, usize)> = c.by.iter().map(|(k, v)| (k.clone(), *v)).collect();
        by.sort();
        (by, c.total)
    }

    /// Пределы: на агента и всего.
    #[must_use]
    pub fn limits(&self) -> (usize, usize) {
        (self.per_origin, self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ninth_call_of_one_agent_is_refused_and_others_still_pass() {
        let f = Arc::new(InFlight::new(2, 3));
        let a1 = f.enter("a").unwrap();
        let _a2 = f.enter("a").unwrap();
        let e = f.enter("a").unwrap_err();
        assert!(e.starts_with("too_many_in_flight: 2 calls of a"), "{e}");
        let _b = f.enter("b").unwrap();
        assert!(f.enter("c").is_err(), "the total is full");
        drop(a1);
        let c = f.enter("c");
        assert!(c.is_ok(), "a finished call frees its place");
        assert_eq!(f.snapshot().1, 3);
    }
}
