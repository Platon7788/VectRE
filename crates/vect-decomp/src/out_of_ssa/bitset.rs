//! Dense bit sets and same-value copy twins.
use super::*;

// ── Битовое множество ──────────────────────────────────────────────────────

/// Двойники одного блока ([`Cx::same_value_twins`]): кто в точке
/// определения держит то же значение, что и назначение копии.
///
/// Прежде ответ был списком на каждую копию — клоном списка держателей
/// источника, O(k²) при k копиях из одного источника в блоке. Теперь
/// держатели одного значения — «группа» (источник до его переопределения),
/// у переменной — её членства по времени, и вопрос решается двоичным
/// поиском по членствам этой переменной. Ответы те же.
#[derive(Default)]
pub(super) struct Twins {
    /// Инструкция-копия → группа значения её источника в этот момент.
    at: FxHashMap<usize, u32>,
    /// Переменная → членства по возрастанию входа: (вход, выход, группа).
    /// Членства одной переменной во времени не пересекаются.
    member: FxHashMap<VarId, Vec<(usize, usize, u32)>>,
}

impl Twins {
    /// По определениям блока по порядку: (номер инструкции, назначение,
    /// источник копии).
    pub(super) fn build(defs: impl Iterator<Item = (usize, VarId, Option<VarId>)>) -> Twins {
        let mut t = Twins::default();
        // Источник → текущая группа; группа → её члены (в порядке входа).
        let mut group_of: FxHashMap<VarId, u32> = FxHashMap::default();
        let mut members: Vec<Vec<VarId>> = Vec::new();
        for (k, d, src) in defs {
            // Старое значение `d` ушло: `d` больше не двойник…
            if let Some(last) = t.member.get_mut(&d).and_then(|m| m.last_mut())
                && last.1 == usize::MAX
            {
                last.1 = k;
            }
            // …а копии из `d` больше не держат значение `d`.
            if let Some(g) = group_of.remove(&d) {
                for &x in &members[g as usize] {
                    if let Some(last) = t.member.get_mut(&x).and_then(|m| m.last_mut())
                        && last.2 == g
                        && last.1 == usize::MAX
                    {
                        last.1 = k;
                    }
                }
            }
            if let Some(s) = src.filter(|&s| s != d) {
                let g = *group_of.entry(s).or_insert_with(|| {
                    members.push(Vec::new());
                    (members.len() - 1) as u32
                });
                t.at.insert(k, g);
                members[g as usize].push(d);
                t.member.entry(d).or_default().push((k, usize::MAX, g));
            }
        }
        t
    }

    /// Держит ли `y` в точке инструкции `k` то же значение, что назначение
    /// копии `k` (и не само назначение).
    pub(super) fn is_twin(&self, k: usize, y: VarId) -> bool {
        let (Some(&g), Some(m)) = (self.at.get(&k), self.member.get(&y)) else {
            return false;
        };
        let i = m.partition_point(|&(join, _, _)| join < k);
        i > 0 && {
            let (_, leave, gy) = m[i - 1];
            gy == g && leave > k
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    pub(super) fn new(n: usize) -> Self {
        BitSet { words: vec![0; n.div_ceil(64)] }
    }

    pub(super) fn insert(&mut self, i: usize) {
        if let Some(w) = self.words.get_mut(i / 64) {
            *w |= 1 << (i % 64);
        }
    }

    pub(super) fn remove(&mut self, i: usize) {
        if let Some(w) = self.words.get_mut(i / 64) {
            *w &= !(1 << (i % 64));
        }
    }

    pub(super) fn contains(&self, i: usize) -> bool {
        self.words.get(i / 64).is_some_and(|w| w & (1 << (i % 64)) != 0)
    }

    pub(super) fn union_with(&mut self, o: &BitSet) {
        for (a, b) in self.words.iter_mut().zip(&o.words) {
            *a |= *b;
        }
    }

    pub(super) fn subtract(&mut self, o: &BitSet) {
        for (a, b) in self.words.iter_mut().zip(&o.words) {
            *a &= !*b;
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &w)| bits(wi, w))
    }

    pub(super) fn iter_and<'b>(&'b self, o: &'b BitSet) -> impl Iterator<Item = usize> + 'b {
        self.words.iter().zip(&o.words).enumerate().flat_map(|(wi, (&a, &b))| bits(wi, a & b))
    }
}

pub(super) fn bits(wi: usize, mut w: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if w == 0 {
            return None;
        }
        let t = w.trailing_zeros() as usize;
        w &= w - 1;
        Some(wi * 64 + t)
    })
}
