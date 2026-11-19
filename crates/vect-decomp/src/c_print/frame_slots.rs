//! Frame slots in C: SP/FP-relative addresses, slot names and declarations.
use super::*;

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
        p.write("    ");
        p.write(tname(&p.abi, false, size));
        p.write(" ");
        p.write(&slot_c_name(offset));
        // Слот адреса возврата: значение задаёт вызывающий `call` — вход
        // машины, как `__vect_fs_base()` (CS-0).
        if offset == 0 {
            p.write(" = ");
            p.write(RETURN_ADDRESS);
            p.write("()");
        } else if let Some(i) = param_index_at(offset, &p.abi, sig) {
            p.write(" = a");
            p.write(&i.to_string());
        }
        p.write(";\n");
    }
}

impl FrameUse {
    /// Слоты стековых параметров, которые C только читает: ни одной записи
    /// в их байты, адрес не взят, не байтовое хранилище и не сохранение
    /// регистра, ширина слота — ширина параметра, других доступов внахлёст
    /// нет, High не завёл по нему переменную. Такой слот на всём пути равен
    /// параметру — печать пишет `aN` вместо `uintN_t sK = aN;` и копий.
    pub(super) fn bind_params(&mut self, high: &HighFunc, abi: &Abi, sig: &Signature) {
        let overlaps =
            |a: i64, asz: u16, b: i64, bsz: u16| a < b + i64::from(bsz) && b < a + i64::from(asz);
        let mut params = HashMap::new();
        for (&k, &size) in &self.slots {
            let Some(i) = (k != 0).then(|| param_index_at(k, abi, sig)).flatten() else {
                continue;
            };
            let fits = sig.params.iter().any(|p| p.index == i && p.size == size);
            let clean = !self.memory.backed(k)
                && !self.taken.contains(&k)
                && !self.saves.has(k)
                && !self.stored.iter().any(|&(o, s)| overlaps(o, s, k, size))
                && !self.slots.iter().any(|(&o, &s)| o != k && overlaps(o, s, k, size))
                && !high.vars.iter().any(|v| v.origin == VarOrigin::Frame { offset: k });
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
    let mut e = addr;
    let mut acc = 0i64;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) => return var_stack_offset(high, *v, abi, acc),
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
pub(crate) fn var_stack_offset(high: &HighFunc, v: VarId, abi: &Abi, acc: i64) -> Option<i64> {
    let base = match high.stack_rel(v) {
        Some(k) => k,
        None if high.stack.is_empty() && high.entry_values.contains(&(v, abi.sp.offset)) => Some(0),
        None => None,
    };
    // Адрес — в ширине указателя: на x86 `ebp + 4294967280` — это
    // `ebp - 16`, не слот за 4 ГиБ.
    let k = base?.wrapping_add(acc);
    Some(if abi.bits == 32 { i64::from(k as i32) } else { k })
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
