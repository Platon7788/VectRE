//! Frame slots in C: SP/FP-relative addresses, slot names and declarations.
use super::*;
mod pristine;
pub(super) use pristine::localize_unproven_param_loads;

/// Поставщик значения слота адреса возврата (смещение 0 от SP на входе).
pub(super) const RETURN_ADDRESS: &str = "__vect_return_address";

pub(super) fn emit_frame_slots(p: &mut Printer, high: &HighFunc, sig: &Signature) {
    memory::declarations(p);
    let named: Vec<i64> = high
        .vars
        .iter()
        .filter_map(|v| match v.origin {
            VarOrigin::Frame { offset } if p.used_vars.contains(&v.id) => Some(offset),
            _ => None,
        })
        .collect();
    let slots: Vec<(i64, u16)> = p.frame.slots.iter().map(|(&k, &s)| (k, s)).collect();
    for (offset, size) in slots {
        if p.frame.memory.backed(offset)
            || named.contains(&offset)
            || p.frame.saves.has(offset)
            || p.frame.params.contains_key(&offset)
        {
            continue;
        }
        let name = slot_c_name(offset);
        if p.observations.is_some() && high.aligned_end.is_none() && offset < 0 {
            let loc = DeclPlace::Frame { offset, storage_bytes: size };
            let ty = match p.floats.get(&name) {
                Some(&width) => DeclType::Float { bytes: if width == 4 { 4 } else { 8 } },
                None => DeclType::Unknown,
            };
            p.observe(loc, ty);
        }
        p.write("    ");
        p.write(fp::type_of(p, &name).unwrap_or_else(|| tname(&p.abi, false, size)));
        p.write(" ");
        p.write(&name);
        // Слот адреса возврата: значение задаёт вызывающий `call` — вход
        // машины, как `__vect_fs_base()` (CS-0).
        if offset == 0 {
            p.write(" = ");
            p.write(RETURN_ADDRESS);
            p.write("()");
        } else if let Some(param) = stack_param_at(offset, sig).filter(|q| size <= q.size) {
            // The caller's argument: its low bytes when the slot is narrower.
            // A wider slot also holds bytes the parameter does not name, and
            // a Win64 home slot holds nothing at entry — no initializer.
            p.write(" = a");
            p.write(&param.index.to_string());
        }
        p.write(";\n");
    }
}

impl FrameUse {
    /// Слоты стековых параметров, которые C только читает: ни одной записи
    /// в их байты, адрес не взят, не байтовое хранилище и не сохранение
    /// регистра, ни один ушедший адрес кадра до него не достаёт
    /// ([`super::frame_use::Escaped::reaches`], и уход без доказанного
    /// смещения), ширина слота — ширина параметра, других доступов внахлёст
    /// нет, High не завёл по нему переменную. Такой слот на всём пути равен
    /// параметру — печать пишет `aN` вместо `uintN_t sK = aN;` и копий.
    ///
    /// Only an incoming stack argument: a Win64 home slot holds no value at
    /// entry (the callee spills into it), so its read is no `aN`. And only
    /// while no variable named `aN` is assigned anything but a load of the
    /// slot that reads it unchanged ([`Self::pristine_param_loads`]): the
    /// name would otherwise mean two values.
    pub(super) fn bind_params(
        &mut self,
        high: &HighFunc,
        abi: &Abi,
        sig: &Signature,
        prologue: &[Stmt],
    ) {
        let overlaps =
            |a: i64, asz: u16, b: i64, bsz: u16| a < b + i64::from(bsz) && b < a + i64::from(asz);
        self.pristine = self.pristine_param_loads(high, abi, sig, prologue);
        let mut reassigned: HashSet<usize> = HashSet::new();
        for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
            let dst = match *s {
                Stmt::Assign { dst, .. } | Stmt::Call { ret: Some(dst), .. } => dst,
                _ => continue,
            };
            if let VarOrigin::Param { index } = high.vars[dst.index()].origin
                && !self.pristine.contains(&dst)
            {
                reassigned.insert(index);
            }
        }
        let mut params = HashMap::new();
        for (&k, &size) in &self.slots {
            let Some(i) = (k != 0).then(|| stack_param_at(k, sig)).flatten().map(|q| q.index)
            else {
                continue;
            };
            let fits = sig.params.iter().any(|p| p.index == i && p.size == size);
            let clean = !self.memory.backed(k)
                && !self.taken.contains(&k)
                && !self.saves.has(k)
                && !self.escaped.reaches(k, i64::from(size))
                && !self.stored.iter().any(|&(o, s)| overlaps(o, s, k, size))
                && !self.slots.iter().any(|(&o, &s)| o != k && overlaps(o, s, k, size))
                && !high.vars.iter().any(|v| v.origin == VarOrigin::Frame { offset: k })
                && !reassigned.contains(&i);
            if fits && clean {
                params.insert(k, i);
            }
        }
        self.params = params;
    }

    /// Имя слота в C: параметр, если слот ему равен ([`Self::bind_params`]).
    pub(super) fn slot_name(&self, offset: i64) -> String {
        match self.params.get(&offset) {
            Some(i) => format!("a{i}"),
            None => slot_c_name(offset),
        }
    }
}

pub(super) fn slot_c_name(offset: i64) -> String {
    if offset < 0 { format!("s_m{}", offset.unsigned_abs()) } else { format!("s{offset}") }
}

/// Переменная держит адрес стека ([`HighFunc::is_stack_var`]: по кадру, у
/// High без сведений кадра — SP/FP по имени). Печать не выводит её
/// присваивания и записи её значения: кадр печатается именами слотов.
pub(crate) fn is_sp_fp_id(high: &HighFunc, id: VarId, abi: &Abi) -> bool {
    high.is_stack_var(id, abi)
}

/// Предел шагов по цепочке `Copy`/расширений/`base + const`: цепочку задаёт
/// вход, и петля в арене (её не строит никто, но арена — не доказательство)
/// не должна вешать печать.
pub(super) const MAX_CHAIN: usize = 4096;

pub(super) fn as_const(high: &HighFunc, id: ExprId) -> Option<u64> {
    let mut e = id;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Const { value, .. } => return Some(*value),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece,
                args,
                ..
            } => *args.first()?,
            _ => return None,
        };
    }
    None
}

/// Смещение адреса **от SP на входе**: цепочка `Copy`/расширений и `± const`
/// до переменной, смещение которой доказал кадр ([`HighFunc::stack_rel`]).
/// CS-0 (C-06): прежде цепочка кончалась на **любой** версии SP/FP и
/// смещение считалось от неё — после косвенного вызова с недоказанной
/// очисткой три `push` в разные слоты печатались одной `s0`, а `[ebp + 4]`
/// на `-O2`, где `ebp` — просто регистр с указателем, — параметром `s4`
/// (lua-x86-O2: 44 полные функции). Без доказательства — `None`: печать
/// оставляет сырую память. У High без сведений кадра доказательство — только
/// значение SP на входе ([`HighFunc::entry_values`]).
/// Одна ветка на уровень — константная сторона `IntAdd` не может быть
/// стековой (`as_const` видит только `Const` за расширениями), так что
/// обход линеен.
pub(crate) fn stack_offset(high: &HighFunc, addr: ExprId, abi: &Abi) -> Option<i64> {
    let (v, acc) = stack_chain(high, addr)?;
    var_stack_offset(high, v, abi, acc)
}

/// The printed value `id` is a frame-proven stack variable moved by a
/// constant out of its own region of a realigned frame ([`var_stack_offset`]):
/// no slot names it, and the `&slot + c` printed instead points outside the
/// C object — a refusal.
pub(super) fn refuse_leaving_region(p: &mut Printer, high: &HighFunc, id: ExprId) {
    let leaves = high.aligned_end.is_some()
        && stack_chain(high, id).is_some_and(|(v, acc)| {
            matches!(high.stack_rel(v), Some(Some(_)))
                && var_stack_offset(high, v, &p.abi, acc).is_none()
        });
    if leaves {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: "печать C: адрес стека выходит из выровненной области кадра — \
                      смещение между областями не известно"
                .into(),
        });
    }
}

/// `addr` as `(variable, constant added)` along the chain of
/// [`stack_offset`].
fn stack_chain(high: &HighFunc, addr: ExprId) -> Option<(VarId, i64)> {
    let mut e = addr;
    let mut acc = 0i64;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) => return Some((*v, acc)),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt, args, ..
            } => *args.first()?,
            // Младшая часть адреса — тот же адрес; старшая — нет.
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                if args.get(1).and_then(|&k| as_const(high, k)) != Some(0) {
                    return None;
                }
                *args.first()?
            }
            ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
                if let Some(c) = as_const(high, args[1]) {
                    acc = acc.wrapping_add(c as i64);
                    args[0]
                } else {
                    acc = acc.wrapping_add(as_const(high, args[0])? as i64);
                    args[1]
                }
            }
            ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
                acc = acc.wrapping_sub(as_const(high, args[1])? as i64);
                args[0]
            }
            _ => return None,
        };
    }
    None
}

/// `v + acc` as an offset from SP at entry, when the frame proved `v` a
/// stack address ([`stack_offset`]).
///
/// In a realigned frame ([`HighFunc::aligned_end`] `a`) offsets up to `a`
/// count from the aligned SP, those above it from SP at entry, and the
/// distance between the two is not known: `v + acc` on the other side of
/// `a` from `v` names no slot (`None`). `a` itself is the aligned region's
/// end, one past its top array (`f(begin, end)` stays one array).
pub(crate) fn var_stack_offset(high: &HighFunc, v: VarId, abi: &Abi, acc: i64) -> Option<i64> {
    let base = match high.stack_rel(v) {
        Some(k) => k,
        None if high.stack.is_empty() && high.entry_values.contains(&(v, abi.sp.offset)) => Some(0),
        None => None,
    };
    let base = base?;
    // Адрес — в ширине указателя: на x86 `ebp + 4294967280` — это
    // `ebp - 16`, не слот за 4 ГиБ.
    let wrap = |k: i64| if abi.bits == 32 { i64::from(k as i32) } else { k };
    let k = wrap(base.wrapping_add(acc));
    match high.aligned_end {
        Some(a) if (wrap(base) <= a) != (k <= a) => None,
        _ => Some(k),
    }
}

pub(super) fn frame_slot(
    high: &HighFunc,
    addr: ExprId,
    class: AliasClass,
    abi: &Abi,
) -> Option<i64> {
    match class {
        AliasClass::Frame { offset } => Some(offset),
        _ => stack_offset(high, addr, abi),
    }
}

/// The incoming stack argument at frame offset `offset` (x86, and Win64
/// past the home area) — a slot the caller fills before the call.
pub(super) fn stack_param_at(offset: i64, sig: &Signature) -> Option<&crate::signature::Param> {
    use crate::signature::ParamLoc;
    sig.params.iter().find(|p| p.loc == ParamLoc::Stack { offset })
}

pub(super) fn param_index_at(offset: i64, abi: &Abi, sig: &Signature) -> Option<usize> {
    use crate::signature::ParamLoc;
    if let Some(p) = sig.params.iter().find(|p| p.loc == ParamLoc::Stack { offset }) {
        return Some(p.index);
    }
    // Win64 home slots retain their register parameter positions.
    let i = (abi.bits == 64 && (8..40).contains(&offset))
        .then(|| abi.stack_arg_index(sig.convention, offset))
        .flatten()?;
    sig.params.iter().find(|p| p.index == i && matches!(p.loc, ParamLoc::Reg(_))).map(|p| p.index)
}

/// Выведено ли значение из SP/FP копиями, расширениями и `±`. Стеком и с
/// множеством обойдённых: `any` по детям рекурсией экспоненциален на DAG.
pub(crate) fn expr_is_sp_fp(high: &HighFunc, id: ExprId, abi: &Abi) -> bool {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                if is_sp_fp_id(high, *v, abi) {
                    return true;
                }
            }
            // Адрес — только младшая часть: `piece(старое, адрес)`; старшая
            // половина регистра поверх адреса (`subpiece(sp, 4)`) — не адрес.
            ExprKind::Op { code: OpCode::Piece, args, .. } => stack.extend(args.get(1).copied()),
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                if args
                    .get(1)
                    .is_some_and(|&k| matches!(high.expr(k), ExprKind::Const { value: 0, .. }))
                {
                    stack.extend(args.first().copied());
                }
            }
            ExprKind::Op {
                code:
                    OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::IntAdd | OpCode::IntSub,
                args,
                ..
            } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// На x86 смещение адреса — в ширине указателя: `ebp + 0xFFFFFFF0`
    /// (так `lea eax, [ebp-10h]` приходит из подъёма в CRT) — это `ebp - 16`,
    /// а не слот за 4 ГиБ (`&s4294967276` в печати до правки).
    #[test]
    fn a_32_bit_displacement_wraps_to_the_pointer_width() {
        let abi = Abi::for_bits(32);
        let mut h = HighFunc::empty();
        let ebp = h.intern_var("v10".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
        h.stack = vec![(ebp, Some(-4))];
        let base = h.intern(ExprKind::Var(ebp));
        let k = h.intern(ExprKind::Const { value: 0xFFFF_FFF0, size: 4 });
        let addr = h.intern(ExprKind::Op {
            code: OpCode::IntAdd,
            args: smallvec::smallvec![base, k],
            size: 4,
        });
        assert_eq!(stack_offset(&h, addr, &abi), Some(-20));
        assert_eq!(stack_offset(&h, addr, &Abi::for_bits(64)), Some(0xFFFF_FFEC));
    }
}
