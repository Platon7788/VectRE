//! Switch grouping, fall-through and flow termination in C.
use super::*;

pub(super) fn emit_switch(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    val: ExprId,
    cases: &[(SwitchArm, RegionId)],
    default: Option<RegionId>,
    indent: u32,
) {
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write("switch (");
    emit_top(p, high, val);
    p.write(")");
    p.push_span(line, col_start, Vec::new(), Some(val));
    p.write(" {\n");
    // Группы рук по телу в порядке печати: `(первая рука, конец, default?)`.
    let mut groups: Vec<(usize, usize, bool, RegionId)> = Vec::new();
    let mut emitted_default = false;
    let mut i = 0;
    while i < cases.len() {
        let body = cases[i].1;
        let mut j = i + 1;
        while j < cases.len() && cases[j].1 == body {
            j += 1;
        }
        let is_default = default == Some(body);
        emitted_default |= is_default;
        groups.push((i, j, is_default, body));
        i = j;
    }
    if let Some(d) = default
        && !emitted_default
    {
        groups.push((cases.len(), cases.len(), true, d));
    }
    // Рука дерева не проваливается в следующую: исполняется одна рука, а
    // проваливание построитель вписывает в неё самой (тело руки — её
    // операторы и тела следующих). В C руки идут подряд, поэтому рука, чей
    // регион кончается регионом следующей печатаемой руки, печатается без
    // этого хвоста (C провалится в него сам), а рука, которая может
    // закончиться обычным путём, — с `break;`. Прежде `break` ставил только
    // построитель и не везде: C проваливался туда, куда дерево не шло (lua
    // `pmain`: `case 101` падал в `case 108: goto L_56;`, RV-H H2).
    for (g, &(i, j, is_default, body)) in groups.iter().enumerate() {
        for arm in cases[i..j].iter().map(|(a, _)| a) {
            emit_arm_labels(p, arm, indent + 1);
        }
        if is_default {
            p.indent(indent + 1);
            p.write("default:\n");
        }
        let next = groups.get(g + 1).map(|x| x.3);
        let own = seq_items(st, body);
        // Хвост руки — сама следующая рука или её элементы подряд.
        let keep = next.and_then(|n| {
            if own.len() > 1 && own.last() == Some(&n) {
                return Some(own.len() - 1);
            }
            let tail = seq_items(st, n);
            (own.len() > tail.len() && own.ends_with(&tail)).then(|| own.len() - tail.len())
        });
        if let Some(k) = keep {
            // emit_region normally emits this label before Seq children;
            // trimming a shared suffix must not erase an incoming goto.
            emit_labels(p, st, body, indent + 2);
            for &x in &own[..k] {
                emit_region(p, high, st, x, indent + 2);
            }
            continue;
        }
        emit_region(p, high, st, body, indent + 2);
        if next.is_some() && !region_ends_flow(st, body) {
            emit_simple(p, indent + 2, "break;", None);
        }
    }
    // C11 wants a statement after a label.
    if p.text.ends_with(":\n") {
        emit_simple(p, indent + 2, "break;", None);
    }
    p.indent(indent);
    p.write("}\n");
}

/// Элементы региона как последовательности: `Seq` — его дети, иначе сам.
fn seq_items(st: &Structured, id: RegionId) -> Vec<RegionId> {
    match st.region(id) {
        Region::Seq(xs) => xs.clone(),
        _ => vec![id],
    }
}

/// Регион не кончается обычным путём: его последний элемент — `return`,
/// косвенный переход, `break`, `continue` или `goto`.
fn region_ends_flow(st: &Structured, mut id: RegionId) -> bool {
    loop {
        match st.region(id) {
            Region::Seq(xs) => match xs.last() {
                Some(&x) => id = x,
                None => return false,
            },
            r => {
                return matches!(
                    r,
                    Region::Return { .. }
                        | Region::JumpInd { .. }
                        | Region::Break
                        | Region::Continue
                        | Region::Goto(_)
                );
            }
        }
    }
}

fn emit_arm_labels(p: &mut Printer, arm: &SwitchArm, indent: u32) {
    match arm {
        SwitchArm::Dense(v) => {
            p.indent(indent);
            p.write(&format!("case {v}:\n"));
        }
        SwitchArm::Range { lo, hi } => {
            for v in *lo..=*hi {
                p.indent(indent);
                p.write(&format!("case {v}:\n"));
            }
        }
        SwitchArm::Cluster(xs) => {
            for v in xs {
                p.indent(indent);
                p.write(&format!("case {v}:\n"));
            }
        }
    }
}
