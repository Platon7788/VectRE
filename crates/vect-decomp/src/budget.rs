//! Бюджет и счётчик его расхода.
//!
//! [`Budget`] — единственное место с лимитами: сколько операций, итераций и
//! узлов e-графа стадия вправе потратить и сколько времени у неё есть.
//! [`Meter`] — счётчик: стадия берёт бюджет, тратит через [`Meter::spend_ops`]
//! и [`Meter::tick`], а на исчерпании получает [`Exhausted`].

use std::time::{Duration, Instant};

/// Профиль: во что стадия готова вложиться ради полноты ответа.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Быстрый ответ важнее полноты.
    Fast,
    /// Разумный баланс — по умолчанию.
    Default,
    /// Полнота важнее времени.
    Thorough,
}

/// Лимиты одной стадии — единственное место, где они живут.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Сколько элементарных операций стадия вправе потратить.
    pub ops: u64,
    /// Сколько итераций цикла с неподвижной точкой она вправе сделать.
    pub iterations: u32,
    /// Потолок узлов e-графа (стадии переписывания, B3–B4).
    pub egraph_nodes: u32,
    /// Стенные часы: сколько времени у стадии есть с рождения [`Meter`].
    pub wall: Duration,
}

impl Budget {
    /// Лимиты профиля. Fast: 200k/8/2k/200ms; Default: 2M/32/20k/2s;
    /// Thorough: 20M/128/200k/20s. Профили упорядочены по всем полям.
    pub fn for_profile(p: Profile) -> Self {
        match p {
            Profile::Fast => Budget {
                ops: 200_000,
                iterations: 8,
                egraph_nodes: 2_000,
                wall: Duration::from_millis(200),
            },
            Profile::Default => Budget {
                ops: 2_000_000,
                iterations: 32,
                egraph_nodes: 20_000,
                wall: Duration::from_secs(2),
            },
            Profile::Thorough => Budget {
                ops: 20_000_000,
                iterations: 128,
                egraph_nodes: 200_000,
                wall: Duration::from_secs(20),
            },
        }
    }
}

/// Какой лимит бюджета кончился.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Exhausted {
    /// Бюджет операций исчерпан; несёт лимит.
    #[error("бюджет операций {0} исчерпан")]
    Ops(u64),
    /// Бюджет итераций исчерпан; несёт лимит.
    #[error("бюджет итераций {0} исчерпан")]
    Iterations(u32),
    /// Бюджет времени исчерпан; несёт длительность бюджета.
    #[error("бюджет времени {0:?} исчерпан")]
    Wall(Duration),
}

/// Счётчик расхода бюджета: операции и итерации; стенные часы — от
/// [`Instant::now`] в момент [`Meter::new`].
///
/// Раз исчерпанный [`Meter`] остаётся исчерпанным: первый упёршийся лимит
/// запоминается, и каждая следующая трата возвращает ту же ошибку.
pub struct Meter {
    budget: Budget,
    ops_spent: u64,
    ticks: u32,
    started: Instant,
    exhausted: Option<Exhausted>,
}

impl Meter {
    /// Новый счётчик поверх бюджета; стенные часы пошли отсюда.
    pub fn new(b: Budget) -> Self {
        Meter { budget: b, ops_spent: 0, ticks: 0, started: Instant::now(), exhausted: None }
    }

    /// Проверить стенные часы: если время вышло, запомнить и вернуть причину.
    fn check_wall(&mut self) -> Result<(), Exhausted> {
        if self.exhausted.is_none() && self.started.elapsed() >= self.budget.wall {
            self.exhausted = Some(Exhausted::Wall(self.budget.wall));
        }
        match self.exhausted {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Потратить `n` операций. Ошибка, если это (или уже случившееся
    /// исчерпание, в том числе по времени) выводит расход за лимит.
    pub fn spend_ops(&mut self, n: u64) -> Result<(), Exhausted> {
        self.check_wall()?;
        let spent = self.ops_spent.saturating_add(n);
        if spent > self.budget.ops {
            self.exhausted = Some(Exhausted::Ops(self.budget.ops));
            return Err(Exhausted::Ops(self.budget.ops));
        }
        self.ops_spent = spent;
        Ok(())
    }

    /// Отсчитать одну итерацию. Ошибка на итерации сверх лимита (или при
    /// уже случившемся исчерпании, в том числе по времени).
    pub fn tick(&mut self) -> Result<(), Exhausted> {
        self.check_wall()?;
        if self.ticks >= self.budget.iterations {
            self.exhausted = Some(Exhausted::Iterations(self.budget.iterations));
            return Err(Exhausted::Iterations(self.budget.iterations));
        }
        self.ticks += 1;
        Ok(())
    }

    /// Причина исчерпания, если [`Meter`] уже упёрся в какой-либо лимит.
    pub fn exhausted(&self) -> Option<Exhausted> {
        self.exhausted
    }
}
