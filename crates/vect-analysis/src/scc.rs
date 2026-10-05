//! Компоненты сильной связности графа вызовов и высоты его конденсации —
//! общее у отпечатков (FID-1, [`crate::fingerprint`]) и бюджетов
//! межпроцедурного анализа (MEM-1a, `vect_db::call_sccs`).
//!
//! Тарьян без рекурсии: граф дампа или обфусцированного образа — десятки
//! тысяч узлов и цепочки вызовов в сотни тысяч звеньев (`h2` враждебного
//! набора), рекурсия переполнила бы стек. Узлы — индексы `0..n`; корни
//! обходятся по возрастанию индекса, вызываемые — в порядке, который дал
//! `succ`, поэтому ответ детерминирован.

/// Компоненты графа `0..n` с рёбрами `succ(v)`, **вызываемые раньше
/// вызывающих** (обратный топологический порядок конденсации); члены
/// компоненты — по возрастанию. Ребро в узел `>= n` пропускается.
pub fn sccs_callees_first<I, F>(n: usize, mut succ: F) -> Vec<Vec<usize>>
where
    F: FnMut(usize) -> I,
    I: IntoIterator<Item = usize>,
{
    const NONE: u32 = u32::MAX;
    // (index, lowlink) по узлу; NONE — не посещён.
    let mut index = vec![(NONE, NONE); n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut out = Vec::new();
    let mut next = 0u32;
    for root in 0..n {
        if index[root].0 != NONE {
            continue;
        }
        // Кадр: узел и его ещё не пройденные вызываемые.
        let mut frames: Vec<(usize, I::IntoIter)> = vec![(root, succ(root).into_iter())];
        index[root] = (next, next);
        next += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some((v, it)) = frames.last_mut() {
            let v = *v;
            if let Some(w) = it.next() {
                if w >= n {
                    continue;
                }
                if index[w].0 == NONE {
                    index[w] = (next, next);
                    next += 1;
                    stack.push(w);
                    on_stack[w] = true;
                    frames.push((w, succ(w).into_iter()));
                } else if on_stack[w] {
                    index[v].1 = index[v].1.min(index[w].0);
                }
                continue;
            }
            frames.pop();
            let (vi, vl) = index[v];
            if let Some((u, _)) = frames.last() {
                let u = *u;
                index[u].1 = index[u].1.min(vl);
            }
            if vl == vi {
                let mut scc = Vec::new();
                while let Some(w) = stack.pop() {
                    on_stack[w] = false;
                    scc.push(w);
                    if w == v {
                        break;
                    }
                }
                scc.sort_unstable();
                out.push(scc);
            }
        }
    }
    out
}

/// Высота каждой компоненты конденсации — длина самого длинного пути вниз
/// (к компоненте без вызываемых снаружи, у той высота 0). `comps` — в
/// порядке [`sccs_callees_first`], `comp_of[v]` — номер компоненты узла;
/// ответ — по номеру компоненты. Без рекурсии: вызываемые раньше.
pub fn condensation_heights<I, F>(comps: &[Vec<usize>], comp_of: &[u32], mut succ: F) -> Vec<u32>
where
    F: FnMut(usize) -> I,
    I: IntoIterator<Item = usize>,
{
    let mut height = vec![0u32; comps.len()];
    for (c, members) in comps.iter().enumerate() {
        let mut h = 0u32;
        for &v in members {
            for w in succ(v) {
                let Some(&cw) = comp_of.get(w) else { continue };
                let cw = cw as usize;
                if cw != c {
                    h = h.max(height[cw].saturating_add(1));
                }
            }
        }
        height[c] = h;
    }
    height
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(edges: &[(usize, usize)], n: usize) -> Vec<Vec<usize>> {
        let mut g = vec![Vec::new(); n];
        for &(a, b) in edges {
            g[a].push(b);
        }
        g
    }

    #[test]
    fn components_come_callees_first_with_sorted_members() {
        // 0 -> 1 <-> 2 -> 3, 4 одна.
        let g = graph(&[(0, 1), (1, 2), (2, 1), (2, 3)], 5);
        let c = sccs_callees_first(5, |v| g[v].iter().copied());
        assert_eq!(c, vec![vec![3], vec![1, 2], vec![0], vec![4]]);
    }

    #[test]
    fn heights_are_the_longest_path_down() {
        // 0 -> 1 -> 2, 0 -> 2, 3 <-> 4 -> 2.
        let g = graph(&[(0, 1), (1, 2), (0, 2), (3, 4), (4, 3), (4, 2)], 5);
        let comps = sccs_callees_first(5, |v| g[v].iter().copied());
        let mut comp_of = vec![0u32; 5];
        for (i, m) in comps.iter().enumerate() {
            for &v in m {
                comp_of[v] = i as u32;
            }
        }
        let h = condensation_heights(&comps, &comp_of, |v| g[v].iter().copied());
        let of = |v: usize| h[comp_of[v] as usize];
        assert_eq!((of(0), of(1), of(2), of(3), of(4)), (2, 1, 0, 1, 1));
    }

    #[test]
    fn a_chain_of_200_000_and_a_clique_do_not_overflow_the_stack() {
        let n = 200_000;
        let c = sccs_callees_first(n, |v| (v + 1 < n).then_some(v + 1));
        assert_eq!(c.len(), n);
        assert_eq!(c[0], vec![n - 1]);
        let k = 2_000;
        let c = sccs_callees_first(k, |v| (0..k).filter(move |&w| w != v));
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].len(), k);
    }

    #[test]
    fn an_edge_out_of_range_is_skipped() {
        let c = sccs_callees_first(2, |v| [v + 1, 99]);
        assert_eq!(c, vec![vec![1], vec![0]]);
    }
}
