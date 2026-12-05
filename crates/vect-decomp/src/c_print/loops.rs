//! `while (1)` whose only test is its first or last one, as the loop C has for
//! it.
use super::*;

/// The last test of a loop's body: when to go on.
struct Latch {
    region: RegionId,
    cond: ExprId,
    /// The loop goes on when `cond` is false.
    opposite: bool,
}

/// An endless loop `body`; `true`: printed as `do … while (c);` or
/// `while (c) { … }`.
pub(super) fn emit(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    cond: ExprId,
    body: RegionId,
    indent: u32,
) -> bool {
    let endless = matches!(high.expr(cond), ExprKind::Const { value, size }
        if const_in_width(*value, *size) != 0);
    endless && (emit_first(p, high, st, body, indent) || emit_last(p, high, st, body, indent))
}

/// `region` leaves the loop and does nothing else.
fn breaks(p: &Printer, st: &Structured, region: RegionId) -> bool {
    if labelled(p, region) {
        return false;
    }
    match st.region(region) {
        Region::Break => true,
        Region::Seq(xs) => matches!(xs[..], [x] if breaks(p, st, x)),
        _ => false,
    }
}

fn labelled(p: &Printer, region: RegionId) -> bool {
    p.labels_of.as_ref().is_none_or(|m| m.contains_key(&region))
}

/// `while (1) { if (c) { A } else { break; } }`.
fn emit_first(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    body: RegionId,
    indent: u32,
) -> bool {
    let Region::Seq(xs) = st.region(body) else { return false };
    let [leaf, test] = xs[..] else { return false };
    let (Region::Leaf(block), Region::If { cond, then, els: Some(els) }) =
        (st.region(leaf), st.region(test))
    else {
        return false;
    };
    let (inner, opposite) = match (breaks(p, st, *then), breaks(p, st, *els)) {
        (false, true) => (*then, false),
        (true, false) => (*els, true),
        _ => return false,
    };
    let silent = high.block(*block).is_some_and(|b| b.stmts.iter().all(|s| silent(p, high, s)));
    if !silent || [body, leaf, test].iter().any(|r| labelled(p, *r)) {
        return false;
    }
    p.cur_leaf = Some(*block);
    p.indent(indent);
    let (line, col_start) = (p.line, p.col);
    p.write("while ");
    emit_condition(p, high, *cond, opposite);
    p.push_span(line, col_start, Vec::new(), Some(*cond));
    p.write(" {\n");
    emit_body(p, high, st, inner, indent + 1, |r| matches!(r, Region::Continue));
    p.indent(indent);
    p.write("}\n");
    true
}

/// `body` without its last region, if that is one to `omit` and no `goto`
/// leads to it.
fn emit_body(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    body: RegionId,
    indent: u32,
    omit: impl Fn(&Region) -> bool,
) {
    let mut id = body;
    while let Region::Seq(ids) = st.region(id) {
        emit_labels(p, st, id, indent);
        let Some((&last, init)) = ids.split_last() else { return };
        for &child in init {
            emit_region(p, high, st, child, indent);
        }
        id = last;
    }
    if !omit(st.region(id)) || labelled(p, id) {
        emit_region(p, high, st, id, indent);
    }
}

/// The statement has no text.
fn silent(p: &Printer, high: &HighFunc, s: &Stmt) -> bool {
    match s {
        Stmt::Branch { .. } => true,
        Stmt::Assign { dst, src, .. } => {
            !is_sp_fp_id(high, *dst, &p.abi)
                && (p.frame.elides_assign(high, *dst, *src, &p.abi) || p.elided_vars.contains(dst))
        }
        Stmt::Store { .. } => p.frame.elides_store(high, s, &p.abi),
        _ => false,
    }
}

/// `while (1) { A; if (c) { break; } }`.
fn emit_last(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    body: RegionId,
    indent: u32,
) -> bool {
    let Some(latch) = latch(p, st, body).filter(|_| !continues(st, body)) else { return false };
    p.indent(indent);
    p.write("do {\n");
    emit_body(p, high, st, body, indent + 1, |r| r == st.region(latch.region));
    p.indent(indent);
    let (line, col_start) = (p.line, p.col);
    p.write("} while ");
    emit_condition(p, high, latch.cond, latch.opposite);
    p.push_span(line, col_start, Vec::new(), Some(latch.cond));
    p.write(";\n");
    true
}

fn latch(p: &Printer, st: &Structured, body: RegionId) -> Option<Latch> {
    let mut region = body;
    let mut before = false;
    while let Region::Seq(ids) = st.region(region) {
        before |= ids.len() > 1;
        region = *ids.last()?;
    }
    let Region::If { cond, then, els } = *st.region(region) else { return None };
    let (then, els, invert) = crate::c_regions::if_arms(st, then, els);
    (before && els.is_none() && breaks(p, st, then) && !labelled(p, region)).then_some(Latch {
        region,
        cond,
        opposite: !invert,
    })
}

/// A `continue` of this loop: it would skip the test at the end.
fn continues(st: &Structured, body: RegionId) -> bool {
    let mut seen = HashSet::new();
    let mut stack = vec![body];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match st.region(id) {
            Region::Continue => return true,
            Region::Seq(xs) => stack.extend(xs),
            Region::If { then, els, .. } => stack.extend([*then].into_iter().chain(*els)),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|c| c.1).chain(*default));
            }
            _ => {}
        }
    }
    false
}
