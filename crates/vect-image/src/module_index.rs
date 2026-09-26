//! Модуль по адресу — двоичным поиском, и верно при вложенных модулях.
//!
//! Ответ — модуль с наибольшей базой среди содержащих адрес (при равных
//! базах — первый по списку). У честного дампа модули не пересекаются, и это
//! просто «ближайший снизу, если адрес внутри»; у битого (вложенные или
//! пересекающиеся записи) ближайший снизу может кончиться раньше адреса, а
//! объемлющий его модуль — нет (RV-B, находка 20: прежний поиск такой адрес
//! терял). Цепочка `parent` ведёт от модуля к ближайшему снизу модулю,
//! содержащему его базу: любой модуль ниже, содержащий адрес, содержит и
//! эту базу, так что подъём по цепочке ничего не пропускает.
//!
//! Цена: сборка O(n log n); ответ — двоичный поиск плюс подъём по цепочке,
//! пока модули кончаются раньше адреса. У честного списка подъёма нет; у
//! враждебного — не длиннее глубины вложенности (не хуже прежнего
//! линейного обхода).

use crate::pe::Module;

/// Индекс модулей ненулевого размера (см. модуль).
#[derive(Debug, Clone, Default)]
pub(crate) struct ModuleIndex {
    /// Индексы в список модулей: по возрастанию базы, при равных базах —
    /// в обратном порядке списка (так последний из группы — первый по списку).
    order: Vec<u32>,
    /// `parent[i]` — позиция в `order` ближайшего раньше модуля, содержащего
    /// базу `order[i]`, или `u32::MAX`.
    parent: Vec<u32>,
}

const NONE: u32 = u32::MAX;

fn end_of(m: &Module) -> u64 {
    m.base.saturating_add(m.size)
}

impl ModuleIndex {
    pub(crate) fn new(modules: &[Module]) -> Self {
        let mut order: Vec<u32> = (0..modules.len())
            .filter(|&i| modules[i].size != 0)
            .filter_map(|i| u32::try_from(i).ok())
            .collect();
        order.sort_by(|&a, &b| {
            modules[a as usize].base.cmp(&modules[b as usize].base).then(b.cmp(&a))
        });
        // Стек открытых модулей: у каждого база не выше текущей. Модуль,
        // кончившийся не позже текущей базы, не содержит ни её, ни любую
        // следующую — снимается навсегда.
        let mut parent = Vec::with_capacity(order.len());
        let mut open: Vec<u32> = Vec::new();
        for (pos, &i) in order.iter().enumerate() {
            let base = modules[i as usize].base;
            while open.last().is_some_and(|&p| end_of(&modules[order[p as usize] as usize]) <= base)
            {
                open.pop();
            }
            parent.push(open.last().copied().unwrap_or(NONE));
            open.push(pos as u32);
        }
        Self { order, parent }
    }

    /// Индекс в `modules` (тот же список, что у [`new`](Self::new)) модуля,
    /// содержащего `addr`.
    pub(crate) fn find(&self, modules: &[Module], addr: u64) -> Option<usize> {
        let mut pos =
            self.order.partition_point(|&i| modules[i as usize].base <= addr).checked_sub(1)?;
        loop {
            let m = &modules[self.order[pos] as usize];
            if addr < end_of(m) {
                return Some(self.order[pos] as usize);
            }
            match self.parent[pos] {
                NONE => return None,
                p => pos = p as usize,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(name: &str, base: u64, size: u64) -> Module {
        Module { name: name.into(), base, size }
    }

    /// Прежний ответ по определению: наибольшая база среди содержащих, при
    /// равных — первый по списку.
    fn linear(modules: &[Module], addr: u64) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (i, x) in modules.iter().enumerate() {
            if x.size != 0 && x.base <= addr && addr < end_of(x) {
                match best {
                    Some(b) if modules[b].base >= x.base => {}
                    _ => best = Some(i),
                }
            }
        }
        best
    }

    #[test]
    fn disjoint_modules_answer_like_a_linear_search() {
        let modules = vec![
            m("c", 0x3000, 0x1000),
            m("zero", 0x1800, 0),
            m("a", 0x1000, 0x1000),
            m("b", 0x2000, 0x800),
        ];
        let index = ModuleIndex::new(&modules);
        for addr in (0..0x5000u64).step_by(0x80) {
            assert_eq!(index.find(&modules, addr), linear(&modules, addr), "{addr:#x}");
        }
    }

    /// RV-B (20): внутри объемлющего модуля лежит вложенный с ближней базой;
    /// адрес за концом вложенного — объемлющий, а не «ничей».
    #[test]
    fn an_address_past_a_nested_module_belongs_to_the_enclosing_one() {
        let modules = vec![
            m("outer", 0x1000, 0x10000),
            m("inner", 0x4000, 0x1000),
            m("inner2", 0x4800, 0x100),
            m("same-base-small-first", 0x9000, 0x10),
            m("same-base", 0x9000, 0x1000),
            m("crossing", 0xC000, 0x8000),
            m("top", 0x40000, 0x10),
        ];
        let index = ModuleIndex::new(&modules);
        let name = |a| index.find(&modules, a).map(|i| modules[i].name.as_str());
        assert_eq!(name(0x5000), Some("outer"), "past `inner`");
        assert_eq!(name(0x4900), Some("inner"), "past `inner2`, still in `inner`");
        assert_eq!(name(0x4810), Some("inner2"));
        assert_eq!(name(0x9008), Some("same-base-small-first"), "first by list among equal bases");
        assert_eq!(name(0x9100), Some("same-base"));
        assert_eq!(name(0x10500), Some("crossing"));
        assert_eq!(name(0x12000), Some("crossing"), "past `outer`");
        assert_eq!(name(0x20000), None);
        for addr in (0..0x42000u64).step_by(0x40) {
            assert_eq!(index.find(&modules, addr), linear(&modules, addr), "{addr:#x}");
        }
    }

    #[test]
    fn a_module_at_the_top_of_the_address_space_saturates() {
        let modules = vec![m("top", u64::MAX - 0xF, 0x100)];
        let index = ModuleIndex::new(&modules);
        assert_eq!(index.find(&modules, u64::MAX - 1), Some(0));
        assert_eq!(index.find(&modules, 0), None);
    }
}
