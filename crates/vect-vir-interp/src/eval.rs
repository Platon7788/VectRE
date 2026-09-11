use vect_ir::OpCode;

/// Оставить только младшие `size` байт.
///
/// Вся арифметика внутри интерпретатора идёт на `u64`, а ширина операнда
/// применяется маской на входе и выходе. Отдельные типы под каждую ширину дали
/// бы восемь копий одного кода.
pub(crate) fn mask(value: u64, size: u16) -> u64 {
    match size {
        0 => 0,
        s if s >= 8 => value,
        s => value & ((1u64 << (u32::from(s) * 8)) - 1),
    }
}

/// Расширить знаковое значение шириной `size` до полных 64 бит.
pub(crate) fn sign_extend(value: u64, size: u16) -> u64 {
    if size == 0 || size >= 8 {
        return value;
    }
    let bits = u32::from(size) * 8;
    let sign = 1u64 << (bits - 1);
    let v = mask(value, size);
    if v & sign != 0 { v | !((1u64 << bits) - 1) } else { v }
}

/// Вычислить операцию с одним или двумя входами.
///
/// Возвращает `None` для опкодов, которые вычислением не описываются — памяти
/// и управления: у них есть побочный эффект, и они обрабатываются в `Machine`.
pub(crate) fn eval(code: OpCode, a: u64, b: u64, in_size: u16, out_size: u16) -> Option<u64> {
    let sa = sign_extend(a, in_size);
    let sb = sign_extend(b, in_size);

    let value = match code {
        OpCode::Copy => a,

        OpCode::IntAdd => a.wrapping_add(b),
        OpCode::IntSub => a.wrapping_sub(b),
        OpCode::IntMult => a.wrapping_mul(b),
        OpCode::IntNegate => 0u64.wrapping_sub(a),
        OpCode::IntNot => !a,
        OpCode::IntAnd => a & b,
        OpCode::IntOr => a | b,
        OpCode::IntXor => a ^ b,

        // Сдвиг на величину, не меньшую ширины, даёт ноль — а не то, что
        // сделал бы `<<` в Rust, где это паника в debug. Маскирование счётчика
        // под правила x86 — работа лифтера, не интерпретатора: здесь
        // семантика опкода, там семантика инструкции.
        OpCode::IntLeft => {
            let bits = u64::from(in_size) * 8;
            if b >= bits { 0 } else { a << b }
        }
        OpCode::IntRight => {
            let bits = u64::from(in_size) * 8;
            if b >= bits { 0 } else { mask(a, in_size) >> b }
        }
        OpCode::IntSRight => {
            let bits = u64::from(in_size) * 8;
            if b >= bits {
                if (sa as i64) < 0 { u64::MAX } else { 0 }
            } else {
                ((sa as i64) >> b) as u64
            }
        }

        OpCode::IntEqual => u64::from(mask(a, in_size) == mask(b, in_size)),
        OpCode::IntNotEqual => u64::from(mask(a, in_size) != mask(b, in_size)),
        OpCode::IntLess => u64::from(mask(a, in_size) < mask(b, in_size)),
        OpCode::IntLessEqual => u64::from(mask(a, in_size) <= mask(b, in_size)),
        OpCode::IntSLess => u64::from((sa as i64) < (sb as i64)),
        OpCode::IntSLessEqual => u64::from((sa as i64) <= (sb as i64)),

        // Перенос беззнакового сложения.
        OpCode::IntCarry => {
            let (_, carry) = mask(a, in_size).overflowing_add(mask(b, in_size));
            let sum = mask(a, in_size).wrapping_add(mask(b, in_size));
            u64::from(carry || mask(sum, in_size) != sum)
        }
        // Переполнение знакового сложения.
        OpCode::IntSCarry => {
            let sum = sign_extend(mask(a, in_size).wrapping_add(mask(b, in_size)), in_size);
            u64::from((sa as i64).checked_add(sb as i64).is_none_or(|r| r != sum as i64))
        }
        // Переполнение знакового вычитания.
        OpCode::IntSBorrow => {
            let diff = sign_extend(mask(a, in_size).wrapping_sub(mask(b, in_size)), in_size);
            u64::from((sa as i64).checked_sub(sb as i64).is_none_or(|r| r != diff as i64))
        }

        OpCode::IntZExt => mask(a, in_size),
        OpCode::IntSExt => sign_extend(a, in_size),
        OpCode::SubPiece => {
            let shift = b.saturating_mul(8);
            if shift >= 64 { 0 } else { a >> shift }
        }

        OpCode::BoolAnd => u64::from(a != 0 && b != 0),
        OpCode::BoolOr => u64::from(a != 0 || b != 0),
        OpCode::BoolNot => u64::from(a == 0),

        OpCode::Load
        | OpCode::Store
        | OpCode::Branch
        | OpCode::CBranch
        | OpCode::BranchInd
        | OpCode::Call
        | OpCode::CallInd
        | OpCode::Return
        | OpCode::Intrinsic => return None,
    };

    Some(mask(value, out_size))
}
