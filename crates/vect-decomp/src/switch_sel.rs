//! Селектор `switch` из сравнений (RV-H, находки 25 и 30): что именно
//! сравнивает каждое звено цепочки — точно, с шириной, расширениями,
//! смещением сужения и моментом чтения переменных и памяти.
//!
//! Раньше звенья сравнивались «базой» после снятия `ZExt`/`SExt`/`SubPiece`
//! с любым смещением и `Piece → lo`, а два чтения одного адреса считались
//! равными без оглядки на запись между ними: `x == 257` и `(u8)x == 1`
//! сливались в один `switch (x)`, хотя `(u8)0x201 == 1`.
//!
//! Здесь значение звена — `W(лист) − off` в ширине звена, где `W` — стопка
//! обёрток, меняющих значение (расширение, сужение со смещением, `Piece` с
//! конкретной старшей половиной), каждая со своим внутренним смещением.
//! Снимаются только точные тождества: `Copy`, `x & x`, `SubPiece(x, 0)` той
//! же ширины, `SubPiece(Piece(hi, lo), 0)` шириной `lo`, `SubPiece(ext(x),
//! 0)` шириной `x`; прибавление константы коммутирует с сужением к младшим
//! байтам (`(y − c) mod 2^w = (y mod 2^w) − c`), поэтому смещение выносится
//! наружу. Два звена сравнивают одно значение, только если совпали лист
//! (структурно, без снятия обёрток), стопка обёрток и ширина, а у листа —
//! версии переменных и эпоха памяти ([`Snap`]): запись, вызов или
//! переприсвоенная переменная между звеньями — другое значение.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::OpCode;

use crate::high::{ExprId, ExprKind, HighFunc, Stmt, VarId, VarOrigin};

/// Глубина разбора одного выражения.
const MAX_DEPTH: u32 = 64;
/// Узлов на одно структурное сравнение листьев и на один снимок.
const EQ_NODES: u32 = 4096;

/// Обёртка, меняющая значение.
#[derive(Clone, Debug)]
enum Wrap {
    ZExt,
    SExt,
    /// `SubPiece(x, off)` — сужение, которое не свелось к тождеству.
    Sub {
        off: u64,
    },
    /// `Piece(hi, x)`: старшая половина — часть значения.
    Piece {
        hi: ExprId,
        hi_snap: Snap,
    },
}

#[derive(Clone, Debug)]
struct Layer {
    wrap: Wrap,
    /// Ширина результата обёртки.
    size: u16,
    /// Ширина её аргумента.
    inner: u16,
    /// Смещение, вычтенное из аргумента до обёртки.
    inner_off: u64,
}

/// Момент чтения листа: версии его переменных и эпоха памяти (если в нём
/// есть чтение). Снимок, не обошедший всё выражение (`whole == false`), не
/// равен ничему.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Snap {
    mem: Option<u32>,
    vars: Vec<(u32, u32)>,
    whole: bool,
}

/// Значение звена: `W(leaf) − off` в ширине `width`.
#[derive(Clone, Debug)]
pub(crate) struct Sel {
    pub(crate) leaf: ExprId,
    snap: Snap,
    /// От листа наружу.
    layers: Vec<Layer>,
    pub(crate) width: u16,
    /// Смещение по модулю `2^(8·width)`.
    pub(crate) off: u64,
    /// Разбор прошёл через присваивание из окружения: лист — выражение
    /// другого оператора, а не поддерево самого сравнения.
    via_env: bool,
}

impl Sel {
    fn wrap(mut self, wrap: Wrap, size: u16) -> Sel {
        self.layers.push(Layer { wrap, size, inner: self.width, inner_off: self.off });
        self.width = size;
        self.off = 0;
        self
    }

    /// `SubPiece(self, k)` шириной `size`.
    fn narrow(mut self, k: u64, size: u16) -> Sel {
        if k == 0 {
            if size == self.width {
                return self;
            }
            // Младшие байты расширения или `Piece` той же ширины, что его
            // аргумент, — сам аргумент; смещения складываются (по модулю
            // ширины сужения).
            if let Some(top) = self.layers.last()
                && top.inner == size
                && matches!(top.wrap, Wrap::ZExt | Wrap::SExt | Wrap::Piece { .. })
            {
                let top = self.layers.pop().expect("checked");
                self.off = top.inner_off.wrapping_add(self.off) & mask(size);
                self.width = size;
                return self;
            }
            if size < self.width {
                // (y − c) mod 2^w = (y mod 2^w) − c.
                let off = self.off & mask(size);
                self.off = 0;
                let mut s = self.wrap(Wrap::Sub { off: 0 }, size);
                s.off = off;
                return s;
            }
        }
        self.wrap(Wrap::Sub { off: k }, size)
    }

    /// Два звена сравнивают одно и то же значение (с точностью до `off`).
    pub(crate) fn same_value(&self, high: &HighFunc, other: &Sel) -> bool {
        self.width == other.width
            && self.snap.whole
            && self.snap == other.snap
            && self.layers.len() == other.layers.len()
            && self.layers.iter().zip(&other.layers).all(|(a, b)| {
                a.size == b.size
                    && a.inner == b.inner
                    && a.inner_off == b.inner_off
                    && match (&a.wrap, &b.wrap) {
                        (Wrap::ZExt, Wrap::ZExt) | (Wrap::SExt, Wrap::SExt) => true,
                        (Wrap::Sub { off: x }, Wrap::Sub { off: y }) => x == y,
                        (
                            Wrap::Piece { hi: x, hi_snap: sx },
                            Wrap::Piece { hi: y, hi_snap: sy },
                        ) => sx.whole && sx == sy && exact_eq(high, *x, *y),
                        _ => false,
                    }
            })
            && exact_eq(high, self.leaf, other.leaf)
    }

    /// Лист, если значение — `leaf − off` без обёрток и лист — поддерево
    /// самого сравнения: тогда `switch (leaf)` в той же точке сравнивает то
    /// же, что сравнение, со сдвигом ключей на `off`.
    pub(crate) fn plain_leaf(&self) -> Option<ExprId> {
        (self.layers.is_empty() && !self.via_env).then_some(self.leaf)
    }
}

/// Отношение звена: `значение ◇ k` (беззнаково для порядков).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rel {
    Eq,
    Ne,
    UGt,
    UGe,
    ULt,
    ULe,
}

/// Разобранное условие перехода: `sel ◇ k` в ширине `sel.width`; `raw` —
/// сравниваемое выражение (не константа) как оно стоит в условии.
#[derive(Clone, Debug)]
pub(crate) struct Cmp {
    pub(crate) sel: Sel,
    pub(crate) raw: ExprId,
    pub(crate) rel: Rel,
    pub(crate) k: u64,
}

impl Cmp {
    /// Граница диапазона: значения `0..=hi` идут по «своей» стороне,
    /// остальные — по другой; `out_is_taken` — вне диапазона уходит по
    /// взятому переходу. Пустой диапазон и не-диапазон — `None`.
    pub(crate) fn in_range(&self) -> Option<(u64, bool)> {
        match self.rel {
            Rel::UGt => Some((self.k, true)),
            Rel::UGe => self.k.checked_sub(1).map(|hi| (hi, true)),
            Rel::ULt => self.k.checked_sub(1).map(|hi| (hi, false)),
            Rel::ULe => Some((self.k, false)),
            Rel::Eq | Rel::Ne => None,
        }
    }
}

/// Состояние обхода цепочки: чему равны переменные, присвоенные по пути (в
/// терминах того, что было до присваивания), версии переменных и эпоха
/// памяти.
#[derive(Default)]
pub(crate) struct Chain {
    env: FxHashMap<u32, Sel>,
    ver: FxHashMap<u32, u32>,
    mem: u32,
}

impl Chain {
    /// Вход в блок: его φ (`phis` — переменные, чей φ стоит на входе
    /// этого блока: eval перечитывает их слот при входе, это новое
    /// значение), затем операторы до терминатора в порядке исполнения.
    pub(crate) fn enter(&mut self, high: &HighFunc, stmts: &[Stmt], phis: &[VarId]) {
        for &p in phis {
            self.bump(p);
            self.env.remove(&(p.index() as u32));
        }
        for s in stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    let mut sel = self.resolve(high, *src);
                    sel.via_env = true;
                    self.bump(*dst);
                    // Слот кадра как переменная — та же память, что `Load`
                    // по его адресу: запись в него — новая эпоха.
                    if matches!(
                        high.vars.get(dst.index()).map(|v| v.origin),
                        Some(VarOrigin::Frame { .. })
                    ) {
                        self.mem += 1;
                    }
                    self.env.insert(dst.index() as u32, sel);
                }
                Stmt::Store { .. } => self.mem += 1,
                Stmt::Call { ret, .. } => {
                    self.mem += 1;
                    if let Some(r) = ret {
                        self.bump(*r);
                        self.env.remove(&(r.index() as u32));
                    }
                }
                Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => {}
            }
        }
    }

    fn bump(&mut self, v: VarId) {
        *self.ver.entry(v.index() as u32).or_default() += 1;
    }

    /// Условие перехода как сравнение с константой в точке, до которой
    /// обход дошёл. Не сравнение, не константа с одной стороны, разные
    /// ширины сторон — `None`.
    pub(crate) fn parse(&self, high: &HighFunc, cond: ExprId) -> Option<Cmp> {
        // Расширение булева значения и копия истинность не меняют.
        let mut cond = cond;
        for _ in 0..MAX_DEPTH {
            match high.expr(cond) {
                ExprKind::Op {
                    code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt,
                    args,
                    ..
                } if args.len() == 1 => cond = args[0],
                _ => break,
            }
        }
        let ExprKind::Op { code, args, .. } = high.expr(cond) else {
            return None;
        };
        if args.len() != 2 {
            return None;
        }
        let (a, b) = (args[0], args[1]);
        // (сравниваемое, константа, константа слева)
        let (raw, k, k_left) = if let Some((k, _)) = const_exact(high, b) {
            (a, k, false)
        } else if let Some((k, _)) = const_exact(high, a) {
            (b, k, true)
        } else {
            return None;
        };
        let rel = match (*code, k_left) {
            (OpCode::IntEqual, _) => Rel::Eq,
            (OpCode::IntNotEqual, _) => Rel::Ne,
            (OpCode::IntLess, false) => Rel::ULt,
            (OpCode::IntLess, true) => Rel::UGt,
            (OpCode::IntLessEqual, false) => Rel::ULe,
            (OpCode::IntLessEqual, true) => Rel::UGe,
            _ => return None,
        };
        let kw = size_of(high, if k_left { a } else { b });
        let sel = self.resolve(high, raw);
        if sel.width != kw || sel.width == 0 {
            return None;
        }
        Some(Cmp { sel, raw, rel, k: k & mask(kw) })
    }

    /// Разобрать `e` в точке, до которой обход дошёл.
    pub(crate) fn resolve(&self, high: &HighFunc, e: ExprId) -> Sel {
        self.resolve_in(high, e, 0)
    }

    fn resolve_in(&self, high: &HighFunc, e: ExprId, depth: u32) -> Sel {
        let size = size_of(high, e);
        if depth >= MAX_DEPTH {
            return self.leaf(high, e);
        }
        let sub = |x: ExprId| self.resolve_in(high, x, depth + 1);
        match high.expr(e) {
            ExprKind::Var(v) => match self.env.get(&(v.index() as u32)) {
                Some(s) if s.width == size => s.clone(),
                _ => self.leaf(high, e),
            },
            ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => sub(args[0]),
            ExprKind::Op { code: OpCode::IntAnd, args, .. }
                if args.len() == 2 && exact_eq(high, args[0], args[1]) =>
            {
                sub(args[0])
            }
            ExprKind::Op { code: code @ (OpCode::IntAdd | OpCode::IntSub), args, size: sz }
                if args.len() == 2 =>
            {
                let add = *code == OpCode::IntAdd;
                let (x, c) = if let Some((c, _)) = const_exact(high, args[1]) {
                    (args[0], c)
                } else if add && let Some((c, _)) = const_exact(high, args[0]) {
                    (args[1], c)
                } else {
                    return self.leaf(high, e);
                };
                let mut s = sub(x);
                if s.width != *sz {
                    return self.leaf(high, e);
                }
                // e = x ± c = W − off ± c ⇒ off' = off ∓ c.
                s.off = if add { s.off.wrapping_sub(c) } else { s.off.wrapping_add(c) } & mask(*sz);
                s
            }
            ExprKind::Op { code: code @ (OpCode::IntZExt | OpCode::IntSExt), args, size: sz }
                if args.len() == 1 =>
            {
                let wrap = if *code == OpCode::IntZExt { Wrap::ZExt } else { Wrap::SExt };
                sub(args[0]).wrap(wrap, *sz)
            }
            ExprKind::Op { code: OpCode::SubPiece, args, size: sz } if args.len() == 2 => {
                let Some((k, _)) = const_exact(high, args[1]) else {
                    return self.leaf(high, e);
                };
                sub(args[0]).narrow(k, *sz)
            }
            ExprKind::Op { code: OpCode::Piece, args, size: sz } if args.len() == 2 => {
                let hi = args[0];
                let hi_snap = self.snap(high, hi);
                sub(args[1]).wrap(Wrap::Piece { hi, hi_snap }, *sz)
            }
            _ => self.leaf(high, e),
        }
    }

    fn leaf(&self, high: &HighFunc, e: ExprId) -> Sel {
        Sel {
            leaf: e,
            snap: self.snap(high, e),
            layers: Vec::new(),
            width: size_of(high, e),
            off: 0,
            via_env: false,
        }
    }

    fn snap(&self, high: &HighFunc, e: ExprId) -> Snap {
        let mut vars: Vec<(u32, u32)> = Vec::new();
        let mut load = false;
        let mut whole = true;
        let mut stack = vec![e];
        let mut seen: FxHashSet<ExprId> = FxHashSet::default();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            if seen.len() > EQ_NODES as usize {
                whole = false;
                break;
            }
            match high.expr(x) {
                ExprKind::Var(v) => {
                    let i = v.index() as u32;
                    vars.push((i, self.ver.get(&i).copied().unwrap_or(0)));
                }
                ExprKind::Load { addr, .. } => {
                    load = true;
                    stack.push(*addr);
                }
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                ExprKind::Const { .. } => {}
            }
        }
        vars.sort_unstable();
        vars.dedup();
        Snap { mem: load.then_some(self.mem), vars, whole }
    }
}

/// Ключ `case` для значения `v` ширины `width`: так, как его сравнит
/// `eval_switch` и напечатает C. Знаковый селектор — со знаком; беззнаковый
/// уже 8 байт — неотрицательный (иначе `case -1` у `uint8_t` в C не
/// сработает никогда); 8 байт — битовый образ.
pub(crate) fn case_key(v: u64, width: u16, signed: bool) -> i64 {
    let v = v & mask(width);
    if signed || width >= 8 { sign_ext(v, width) } else { v as i64 }
}

/// Структурное равенство без снятия обёрток (только `Copy`): ширины, коды,
/// константы по ширине; `Load` — тот же адрес той же ширины (момент чтения
/// сверяет [`Snap`]).
fn exact_eq(high: &HighFunc, a: ExprId, b: ExprId) -> bool {
    let mut left = EQ_NODES;
    eq_rec(high, a, b, &mut left, 0)
}

fn eq_rec(high: &HighFunc, a: ExprId, b: ExprId, left: &mut u32, depth: u32) -> bool {
    if *left == 0 || depth >= MAX_DEPTH {
        return false;
    }
    *left -= 1;
    let a = strip_copy(high, a);
    let b = strip_copy(high, b);
    if a == b {
        return true;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Const { value: va, size: sa }, ExprKind::Const { value: vb, size: sb }) => {
            sa == sb && va & mask(*sa) == vb & mask(*sb)
        }
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (ExprKind::Load { addr: aa, size: sa, .. }, ExprKind::Load { addr: ab, size: sb, .. }) => {
            sa == sb && eq_rec(high, *aa, *ab, left, depth + 1)
        }
        (
            ExprKind::Op { code: ca, args: aa, size: sa },
            ExprKind::Op { code: cb, args: ab, size: sb },
        ) => {
            ca == cb
                && sa == sb
                && aa.len() == ab.len()
                && aa.iter().zip(ab.iter()).all(|(&x, &y)| eq_rec(high, x, y, left, depth + 1))
        }
        _ => false,
    }
}

fn strip_copy(high: &HighFunc, mut e: ExprId) -> ExprId {
    for _ in 0..MAX_DEPTH {
        match high.expr(e) {
            ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => e = args[0],
            _ => break,
        }
    }
    e
}

/// Точное значение константного выражения в его ширине: `Const`, `Copy`,
/// расширения, `SubPiece`, `Piece`. `SubPiece(0x101, 0):1` — это 1, а не
/// 257. Возвращает значение и ширину.
pub(crate) fn const_exact(high: &HighFunc, e: ExprId) -> Option<(u64, u16)> {
    const_rec(high, e, 0)
}

fn const_rec(high: &HighFunc, e: ExprId, depth: u32) -> Option<(u64, u16)> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let size = size_of(high, e);
    let v = match high.expr(e) {
        ExprKind::Const { value, .. } => *value,
        ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } if args.len() == 1 => {
            const_rec(high, args[0], depth + 1)?.0
        }
        ExprKind::Op { code: OpCode::IntSExt, args, .. } if args.len() == 1 => {
            let (v, s) = const_rec(high, args[0], depth + 1)?;
            sign_ext(v, s) as u64
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. } if args.len() == 2 => {
            let (x, _) = const_rec(high, args[0], depth + 1)?;
            let (k, _) = const_rec(high, args[1], depth + 1)?;
            let sh = k.checked_mul(8)?;
            if sh >= 64 { 0 } else { x >> sh }
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let (hi, _) = const_rec(high, args[0], depth + 1)?;
            let (lo, ls) = const_rec(high, args[1], depth + 1)?;
            let sh = u32::from(ls) * 8;
            (if sh >= 64 { 0 } else { hi << sh }) | (lo & mask(ls))
        }
        _ => return None,
    };
    Some((v & mask(size), size))
}

/// Значение `v` ширины `size` как знаковое.
pub(crate) fn sign_ext(v: u64, size: u16) -> i64 {
    let bits = u32::from(size).saturating_mul(8).min(64);
    if bits == 0 {
        0
    } else if bits == 64 {
        v as i64
    } else {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    }
}

pub(crate) fn mask(size: u16) -> u64 {
    match size {
        0 => 0,
        1..=7 => (1u64 << (8 * u32::from(size))) - 1,
        _ => u64::MAX,
    }
}

fn size_of(high: &HighFunc, e: ExprId) -> u16 {
    match high.expr(e) {
        ExprKind::Const { size, .. } | ExprKind::Op { size, .. } | ExprKind::Load { size, .. } => {
            *size
        }
        ExprKind::Var(v) => high.vars.get(v.index()).map_or(0, |x| match x.hint {
            crate::TypeHint::Unsigned { size }
            | crate::TypeHint::Signed { size }
            | crate::TypeHint::Pointer { size }
            | crate::TypeHint::Unknown { size } => size,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_keys_follow_the_selector_signedness_and_width() {
        assert_eq!(case_key(0xff, 1, false), 255);
        assert_eq!(case_key(0xff, 1, true), -1);
        assert_eq!(case_key(0xffff_ffff, 4, false), 0xffff_ffff);
        assert_eq!(case_key(u64::MAX, 8, false), -1);
        assert_eq!(case_key(0x1_0000_0001, 4, false), 1);
    }
}
