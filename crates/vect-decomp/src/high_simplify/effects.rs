//! What evaluating an e-class may do beyond its value.
//!
//! A rule that drops an operand (`x * 0 → 0`, `(x + y) - y → x`, the low
//! part of `Piece(hi, lo)`) fires only when the dropped operand reads no
//! memory ([`pure`]): no `Load` (an `Opaque` leaf, which may fault on its
//! page) and no intrinsic, at any node reachable from its class — every
//! node, not only the extracted one: the root as written is one of them.
//!
//! A division that may trap ([`node_may_trap`]) in the dropped operand does
//! not block the rule: [`super::traps`] evaluates it again before each
//! statement that evaluated the root unconditionally, or leaves the root
//! unsimplified. Blocking would keep x86 register lanes (`mov eax, edx`
//! leaves the quotient in `eax`'s upper lane) unsimplified, and the
//! printer refuses many of them — done functions would turn partial with
//! no trap gained.
use super::*;

/// Upper bound on the classes [`class_pure`] walks; past it, impure.
const MAX_CLASSES: usize = 256;

/// The opcode of a division symbol ([`op_symbol`]).
pub(super) fn division_code(sym: &str) -> Option<OpCode> {
    match sym {
        "IntDiv" => Some(OpCode::IntDiv),
        "IntSDiv" => Some(OpCode::IntSDiv),
        "IntRem" => Some(OpCode::IntRem),
        "IntSRem" => Some(OpCode::IntSRem),
        _ => None,
    }
}

/// Division `code(x, y)` may trap ([`OpCode::division_may_trap`]): `y`'s
/// class holds no constant that rules a trap out, or `x`'s class is not
/// the extension of its low half (x86 divides `EDX:EAX`).
pub(super) fn node_may_trap(egraph: &EGraph<HighLang, ()>, code: OpCode, x: Id, y: Id) -> bool {
    let Some(signed) = code.division_signedness() else { return false };
    let divisor = egraph[y].iter().find_map(|n| match n {
        HighLang::Const(c) => Some((c.value, c.size)),
        _ => None,
    });
    let extended = divisor.is_some() && class_extended(egraph, x, signed);
    code.division_may_trap(divisor, extended)
}

/// Some node of class `x` (all of one value) is the zero (`signed`: sign)
/// extension of its low half: a constant that is, an extension from at
/// most the half, `Piece(0, lo)` or `Piece(sign of lo, lo)`.
fn class_extended(egraph: &EGraph<HighLang, ()>, x: Id, signed: bool) -> bool {
    let Some(size) = size_of(egraph, x) else { return false };
    let narrow = |a: Id| size_of(egraph, a).is_some_and(|w| w * 2 <= size);
    egraph[x].iter().any(|n| match n {
        HighLang::Const(c) => OpCode::constant_dividend_extended(c.value, c.size, signed),
        HighLang::ZExt([_, a]) => !signed && narrow(*a),
        HighLang::Other(sym, ids) if sym.as_str() == "IntSExt" && ids.len() == 2 => {
            signed && narrow(ids[1])
        }
        HighLang::Other(sym, ids) if sym.as_str() == "Piece" && ids.len() == 3 => {
            let (hi, lo) = (ids[1], ids[2]);
            let Some(n) = size_of(egraph, lo) else { return false };
            n * 2 == size
                && size_of(egraph, hi) == Some(n)
                && if signed { class_sign_of(egraph, hi, lo, n) } else { class_zero(egraph, hi) }
        }
        _ => false,
    })
}

fn class_const(egraph: &EGraph<HighLang, ()>, c: Id, value: u64) -> bool {
    egraph[c].iter().any(|n| matches!(n, HighLang::Const(k) if k.value == value))
}

fn class_zero(egraph: &EGraph<HighLang, ()>, c: Id) -> bool {
    egraph[c].iter().any(|n| {
        matches!(n, HighLang::Const(k) if {
            let mask = if k.size >= 8 { u64::MAX } else { (1u64 << (u32::from(k.size) * 8)) - 1 };
            k.value & mask == 0
        })
    })
}

/// Class `hi` (`n` bytes) is the sign of class `lo`: `IntSRight(lo, 8n -
/// 1)` or `SubPiece(IntSExt(lo), n)`.
fn class_sign_of(egraph: &EGraph<HighLang, ()>, hi: Id, lo: Id, n: u16) -> bool {
    let lo = egraph.find(lo);
    let is_lo = |a: Id| egraph.find(a) == lo && size_of(egraph, a) == Some(n);
    egraph[hi].iter().any(|node| match node {
        HighLang::Other(sym, ids) if sym.as_str() == "IntSRight" && ids.len() == 3 => {
            is_lo(ids[1]) && class_const(egraph, ids[2], u64::from(n) * 8 - 1)
        }
        HighLang::SubPiece([_, s, off]) if class_const(egraph, *off, u64::from(n)) => {
            egraph[*s].iter().any(|w| {
                matches!(w, HighLang::Other(sym, ids)
                    if sym.as_str() == "IntSExt" && ids.len() == 2 && is_lo(ids[1]))
            })
        }
        _ => false,
    })
}

/// Rule condition: the class bound to `var` is pure ([`class_pure`]).
pub(super) fn pure(var: &'static str) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    let var = v(var);
    move |egraph, _, subst| class_pure(egraph, subst[var])
}

/// No node reachable from class `root` reads memory or is an intrinsic;
/// `false` past [`MAX_CLASSES`].
pub(super) fn class_pure(egraph: &EGraph<HighLang, ()>, root: Id) -> bool {
    let mut stack = vec![egraph.find(root)];
    let mut seen: FxHashSet<Id> = FxHashSet::default();
    while let Some(c) = stack.pop() {
        if !seen.insert(c) {
            continue;
        }
        if seen.len() > MAX_CLASSES {
            return false;
        }
        for node in egraph[c].iter() {
            match node {
                HighLang::Opaque(_) => return false,
                HighLang::Other(sym, _) if sym.as_str().starts_with("Intrinsic") => return false,
                _ => {}
            }
            stack.extend(node.children().iter().map(|&k| egraph.find(k)));
        }
    }
    true
}
