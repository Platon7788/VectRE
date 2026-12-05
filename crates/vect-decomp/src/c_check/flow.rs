//! Граф потока C из дерева операторов и анализ «определено на всех путях».
use std::collections::HashMap;

use super::parse::{Cond, Func, Reads, S};
use super::{CHECK_BITS, CheckSkip, UndefinedRead};

enum Ev {
    Read(usize, u32),
    Def(usize, u32),
    /// Bytes of a frame array, all declared.
    Defs(usize, usize),
}

/// Set the bits `[start, end)`.
fn set_range(bits: &mut [u64], start: usize, end: usize) {
    for (w, word) in bits.iter_mut().enumerate().take(end.div_ceil(64)).skip(start / 64) {
        let (lo, hi) = (start.saturating_sub(w * 64), end.min(w * 64 + 64) - w * 64);
        *word |= (u64::MAX >> (64 - (hi - lo))) << lo;
    }
}

#[derive(Default)]
struct Node {
    evs: Vec<Ev>,
    succ: Vec<usize>,
}

/// Куда ведут `break` / `continue` внутри цикла или `switch`.
struct Target {
    brk: usize,
    cont: Option<usize>,
}

struct Builder {
    nodes: Vec<Node>,
    cur: Option<usize>,
    targets: Vec<Target>,
    labels: HashMap<String, usize>,
}

impl Builder {
    fn node(&mut self) -> usize {
        self.nodes.push(Node::default());
        self.nodes.len() - 1
    }

    fn edge(&mut self, a: usize, b: usize) {
        if !self.nodes[a].succ.contains(&b) {
            self.nodes[a].succ.push(b);
        }
    }

    /// Текущий узел; после `return`/`goto` — новый, без предшественников
    /// (недостижимый, пока на него не перейдут меткой).
    fn here(&mut self) -> usize {
        match self.cur {
            Some(c) => c,
            None => {
                let n = self.node();
                self.cur = Some(n);
                n
            }
        }
    }

    /// Перейти в `to` из текущей точки (если она достижима по тексту).
    fn flow_to(&mut self, to: usize) {
        if let Some(c) = self.cur {
            self.edge(c, to);
        }
    }

    fn reads(&mut self, r: &Reads) {
        let n = self.here();
        self.nodes[n].evs.extend(r.iter().map(|&(v, l)| Ev::Read(v, l)));
    }

    fn label(&mut self, name: &str) -> usize {
        if let Some(&n) = self.labels.get(name) {
            return n;
        }
        let n = self.node();
        self.labels.insert(name.to_owned(), n);
        n
    }

    fn block(&mut self, body: &[S]) {
        for s in body {
            self.stmt(s);
        }
    }

    fn stmt(&mut self, s: &S) {
        match s {
            S::MemoryStore { reads, defs, line } => {
                self.reads(reads);
                let n = self.here();
                self.nodes[n].evs.extend(defs.iter().map(|&d| Ev::Def(d, *line)));
            }
            S::CalleeWrites(defs) => {
                let n = self.here();
                self.nodes[n].evs.push(Ev::Defs(defs.start, defs.end));
            }
            S::Simple { reads, def, ends, line } => {
                self.reads(reads);
                let n = self.here();
                if let Some(d) = def {
                    self.nodes[n].evs.push(Ev::Def(*d, *line));
                }
                if *ends {
                    self.cur = None;
                }
            }
            S::If { cond, then, els } => {
                self.reads(&cond.reads);
                let at = self.here();
                let join = self.node();
                let t = self.node();
                if cond.known != Some(false) {
                    self.edge(at, t);
                }
                self.cur = Some(t);
                self.block(then);
                self.flow_to(join);
                let e = self.node();
                if cond.known != Some(true) {
                    self.edge(at, e);
                }
                self.cur = Some(e);
                if let Some(els) = els {
                    self.block(els);
                }
                self.flow_to(join);
                self.cur = Some(join);
            }
            S::While { cond, body } => {
                let head = self.node();
                self.flow_to(head);
                self.cur = Some(head);
                self.reads(&cond.reads);
                let exit = self.node();
                if cond.known != Some(true) {
                    self.edge(head, exit);
                }
                self.looped(head, head, exit, body, cond);
            }
            S::DoWhile { body, cond } => {
                let top = self.node();
                let test = self.node();
                let exit = self.node();
                self.flow_to(top);
                self.targets.push(Target { brk: exit, cont: Some(test) });
                self.cur = Some(top);
                self.block(body);
                self.targets.pop();
                self.flow_to(test);
                self.cur = Some(test);
                self.reads(&cond.reads);
                if cond.known != Some(false) {
                    self.edge(test, top);
                }
                if cond.known != Some(true) {
                    self.edge(test, exit);
                }
                self.cur = Some(exit);
            }
            S::For { init, cond, step, body } => {
                self.reads(init);
                let head = self.node();
                self.flow_to(head);
                self.cur = Some(head);
                self.reads(&cond.reads);
                let exit = self.node();
                if cond.known != Some(true) {
                    self.edge(head, exit);
                }
                let stepn = self.node();
                self.nodes[stepn].evs.extend(step.iter().map(|&(v, l)| Ev::Read(v, l)));
                self.edge(stepn, head);
                self.looped(head, stepn, exit, body, cond);
            }
            S::Switch { val, body, default } => {
                self.reads(val);
                let sw = self.here();
                let exit = self.node();
                if !default {
                    self.edge(sw, exit);
                }
                self.targets.push(Target { brk: exit, cont: None });
                self.cur = None;
                for s in body {
                    if let S::Case = s {
                        let n = self.node();
                        self.flow_to(n);
                        self.edge(sw, n);
                        self.cur = Some(n);
                    } else {
                        self.stmt(s);
                    }
                }
                self.targets.pop();
                self.flow_to(exit);
                self.cur = Some(exit);
            }
            // `case` вне `switch` печать не ставит; как метка без входа.
            S::Case => {}
            S::Label(l) => {
                let n = self.label(l);
                self.flow_to(n);
                self.cur = Some(n);
            }
            S::Goto(l) => {
                let n = self.label(l);
                self.flow_to(n);
                self.cur = None;
            }
            S::Break => {
                if let Some(t) = self.targets.last().map(|t| t.brk) {
                    self.flow_to(t);
                }
                self.cur = None;
            }
            S::Continue => {
                if let Some(t) = self.targets.iter().rev().find_map(|t| t.cont) {
                    self.flow_to(t);
                }
                self.cur = None;
            }
        }
    }

    /// Тело цикла с заголовком `head`: из тела — в `back` (заголовок или
    /// шаг `for`), `break` — в `exit`, `continue` — в `back`.
    fn looped(&mut self, head: usize, back: usize, exit: usize, body: &[S], cond: &Cond) {
        let b = self.node();
        if cond.known != Some(false) {
            self.edge(head, b);
        }
        self.targets.push(Target { brk: exit, cont: Some(back) });
        self.cur = Some(b);
        self.block(body);
        self.targets.pop();
        self.flow_to(back);
        self.cur = Some(exit);
    }
}

pub(super) fn check(f: &Func) -> Result<Vec<UndefinedRead>, CheckSkip> {
    let mut b =
        Builder { nodes: Vec::new(), cur: None, targets: Vec::new(), labels: HashMap::new() };
    let entry = b.node();
    b.cur = Some(entry);
    b.block(&f.body);
    let n = f.names.len();
    let words = n.div_ceil(64).max(1);
    let bits = (b.nodes.len() as u64).saturating_mul(n as u64);
    if bits > CHECK_BITS {
        return Err(CheckSkip::Budget { bits });
    }
    let nodes = b.nodes;
    // Достижимые от входа.
    let mut reach = vec![false; nodes.len()];
    let mut stack = vec![entry];
    reach[entry] = true;
    while let Some(x) = stack.pop() {
        for &s in &nodes[x].succ {
            if !reach[s] {
                reach[s] = true;
                stack.push(s);
            }
        }
    }
    let mut preds = vec![Vec::new(); nodes.len()];
    for (i, nd) in nodes.iter().enumerate().filter(|(i, _)| reach[*i]) {
        for &s in &nd.succ {
            preds[s].push(i);
        }
    }
    let full = vec![u64::MAX; words];
    let mut start = vec![0u64; words];
    for &d in &f.entry_defs {
        start[d / 64] |= 1 << (d % 64);
    }
    let transfer = |inn: &[u64], nd: &Node| {
        let mut s = inn.to_vec();
        for e in &nd.evs {
            match *e {
                Ev::Def(d, _) => s[d / 64] |= 1 << (d % 64),
                Ev::Defs(start, end) => set_range(&mut s, start, end),
                Ev::Read(..) => {}
            }
        }
        s
    };
    // `in` — пересечение `out` предшественников; сверху — «всё определено».
    let mut out: Vec<Vec<u64>> = vec![full.clone(); nodes.len()];
    out[entry] = transfer(&start, &nodes[entry]);
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..nodes.len() {
            if !reach[i] || i == entry {
                continue;
            }
            let mut inn = full.clone();
            for &p in &preds[i] {
                for (w, o) in inn.iter_mut().zip(&out[p]) {
                    *w &= *o;
                }
            }
            let o = transfer(&inn, &nodes[i]);
            if o != out[i] {
                out[i] = o;
                changed = true;
            }
        }
    }
    let mut first: HashMap<usize, u32> = HashMap::new();
    for (i, nd) in nodes.iter().enumerate() {
        if !reach[i] {
            continue;
        }
        let mut s = if i == entry {
            start.clone()
        } else {
            let mut inn = full.clone();
            for &p in &preds[i] {
                for (w, o) in inn.iter_mut().zip(&out[p]) {
                    *w &= *o;
                }
            }
            inn
        };
        for e in &nd.evs {
            match *e {
                Ev::Def(d, line) => {
                    s[d / 64] |= 1 << (d % 64);
                    // Запись в необъявленное имя — тоже ошибка C (C2065).
                    if !f.declared[d] {
                        let e = first.entry(d).or_insert(line);
                        *e = (*e).min(line);
                    }
                }
                Ev::Defs(start, end) => set_range(&mut s, start, end),
                Ev::Read(v, line) => {
                    let defined = s[v / 64] & (1 << (v % 64)) != 0;
                    if !defined || !f.declared[v] {
                        let e = first.entry(v).or_insert(line);
                        *e = (*e).min(line);
                    }
                }
            }
        }
    }
    let mut res: Vec<UndefinedRead> = first
        .into_iter()
        .map(|(v, line)| UndefinedRead { name: f.names[v].clone(), line })
        .collect();
    res.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.name.cmp(&b.name)));
    Ok(res)
}
