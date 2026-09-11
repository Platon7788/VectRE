use vect_ir::OpCode;

/// Оставить только младшие `size` байт.
///
/// Вся арифметика внутри интерпретатора идёт на `u128`, а ширина операнда
/// применяется маской на входе и выходе. Отдельные типы под каждую ширину дали
/// бы восемь копий одного кода. Шестнадцать байт, а не восемь, потому что
/// `mul` и `div` считают в паре `rdx:rax`, и промежуточное значение у них
/// вдвое шире регистра.
pub(crate) fn mask(value: u128, size: u16) -> u128 {
    match size {
        0 => 0,
        s if s >= 16 => value,
        s => value & ((1u128 << (u32::from(s) * 8)) - 1),
    }
}

/// Расширить знаковое значение шириной `size` до полных 128 бит.
pub(crate) fn sign_extend(value: u128, size: u16) -> u128 {
    if size == 0 || size >= 16 {
        return value;
    }
    let bits = u32::from(size) * 8;
    let sign = 1u128 << (bits - 1);
    let v = mask(value, size);
    if v & sign != 0 { v | !((1u128 << bits) - 1) } else { v }
}

/// Вычислить операцию с одним или двумя входами.
///
/// Возвращает `None` для опкодов, которые вычислением не описываются — памяти
/// и управления: у них есть побочный эффект, и они обрабатываются в `Machine`.
///
/// `in1_size` — ширина второго входа. Почти всем операциям она не нужна: их
/// входы одной ширины, и `in_size` описывает оба. Исключение — `Piece`, где
/// ширина младшей части задаёт сдвиг старшей.
pub(crate) fn eval(
    code: OpCode,
    a: u128,
    b: u128,
    in_size: u16,
    in1_size: u16,
    out_size: u16,
) -> Option<u128> {
    let sa = sign_extend(a, in_size);
    let sb = sign_extend(b, in_size);

    let value = match code {
        OpCode::Copy => a,

        OpCode::IntAdd => a.wrapping_add(b),
        OpCode::IntSub => a.wrapping_sub(b),
        OpCode::IntMult => a.wrapping_mul(b),
        OpCode::IntNegate => 0u128.wrapping_sub(a),
        OpCode::IntNot => !a,
        OpCode::IntAnd => a & b,
        OpCode::IntOr => a | b,
        OpCode::IntXor => a ^ b,

        // Сдвиг на величину, не меньшую ширины, даёт ноль — а не то, что
        // сделал бы `<<` в Rust, где это паника в debug. Маскирование счётчика
        // под правила x86 — работа лифтера, не интерпретатора: здесь
        // семантика опкода, там семантика инструкции.
        OpCode::IntLeft => {
            let bits = u128::from(in_size) * 8;
            if b >= bits { 0 } else { a << b }
        }
        OpCode::IntRight => {
            let bits = u128::from(in_size) * 8;
            if b >= bits { 0 } else { mask(a, in_size) >> b }
        }
        OpCode::IntSRight => {
            let bits = u128::from(in_size) * 8;
            if b >= bits {
                if (sa as i128) < 0 { u128::MAX } else { 0 }
            } else {
                ((sa as i128) >> b) as u128
            }
        }

        // Ноль и переполнение (MIN / -1) — не значения. Сообщить о них через
        // `None`? Нет: `None` значит «не вычисляется», а ошибка деления —
        // отдельный исход с собственным именем. Поэтому деление перехватывает
        // `Machine::step_op` до вызова `eval`, а здесь его нет — и попасть
        // сюда можно только сломав тот перехват. Паника громче, чем
        // `Unsupported`, которое выглядело бы как честный отказ.
        OpCode::IntDiv | OpCode::IntRem | OpCode::IntSDiv | OpCode::IntSRem => {
            unreachable!("деление обрабатывается в Machine::step_op")
        }

        OpCode::IntEqual => u128::from(mask(a, in_size) == mask(b, in_size)),
        OpCode::IntNotEqual => u128::from(mask(a, in_size) != mask(b, in_size)),
        OpCode::IntLess => u128::from(mask(a, in_size) < mask(b, in_size)),
        OpCode::IntLessEqual => u128::from(mask(a, in_size) <= mask(b, in_size)),
        OpCode::IntSLess => u128::from((sa as i128) < (sb as i128)),
        OpCode::IntSLessEqual => u128::from((sa as i128) <= (sb as i128)),

        // Перенос беззнакового сложения.
        OpCode::IntCarry => {
            let (_, carry) = mask(a, in_size).overflowing_add(mask(b, in_size));
            let sum = mask(a, in_size).wrapping_add(mask(b, in_size));
            u128::from(carry || mask(sum, in_size) != sum)
        }
        // Переполнение знакового сложения.
        OpCode::IntSCarry => {
            let sum = sign_extend(mask(a, in_size).wrapping_add(mask(b, in_size)), in_size);
            u128::from((sa as i128).checked_add(sb as i128).is_none_or(|r| r != sum as i128))
        }
        // Переполнение знакового вычитания.
        OpCode::IntSBorrow => {
            let diff = sign_extend(mask(a, in_size).wrapping_sub(mask(b, in_size)), in_size);
            u128::from((sa as i128).checked_sub(sb as i128).is_none_or(|r| r != diff as i128))
        }

        OpCode::IntZExt => mask(a, in_size),
        OpCode::IntSExt => sign_extend(a, in_size),
        OpCode::SubPiece => {
            let shift = b.saturating_mul(8);
            if shift >= 128 { 0 } else { a >> shift }
        }
        OpCode::Piece => {
            // in1 — младшая часть, её ширина задаёт сдвиг старшей.
            let lo_bits = u32::from(in1_size) * 8;
            if lo_bits >= 128 { mask(b, in1_size) } else { (a << lo_bits) | mask(b, in1_size) }
        }

        OpCode::BoolAnd => u128::from(a != 0 && b != 0),
        OpCode::BoolOr => u128::from(a != 0 || b != 0),
        OpCode::BoolNot => u128::from(a == 0),

        OpCode::Load
        | OpCode::Store
        | OpCode::Branch
        | OpCode::CBranch
        | OpCode::BranchInd
        | OpCode::Call
        | OpCode::CallInd
        | OpCode::Return
        | OpCode::Intrinsic(_) => return None,
    };

    Some(mask(value, out_size))
}

/// Деление и остаток в ширине `size`.
///
/// `None` — деление на ноль или знаковое переполнение: у процессора оба суть
/// #DE, и различать их здесь незачем — оракул сравнивает исходы, а не причины.
pub(crate) fn divide(code: OpCode, a: u128, b: u128, size: u16) -> Option<u128> {
    let ua = mask(a, size);
    let ub = mask(b, size);
    if ub == 0 {
        return None;
    }
    let value = match code {
        OpCode::IntDiv => ua / ub,
        OpCode::IntRem => ua % ub,
        OpCode::IntSDiv | OpCode::IntSRem => {
            let sa = sign_extend(a, size) as i128;
            let sb = sign_extend(b, size) as i128;
            // Для ширины < 16 переполнение MIN / -1 не выходит за i128, но
            // результат не помещается в ширину — это тоже #DE. Для полных
            // шестнадцати байт ту же проверку делает `checked_div`.
            let q = sa.checked_div(sb)?;
            let bits = u32::from(size) * 8;
            if bits < 128 {
                let min = -(1i128 << (bits - 1));
                let max = (1i128 << (bits - 1)) - 1;
                if q < min || q > max {
                    return None;
                }
            }
            if code == OpCode::IntSDiv { q as u128 } else { sa.checked_rem(sb)? as u128 }
        }
        _ => unreachable!("divide вызывается только для опкодов деления"),
    };
    Some(mask(value, size))
}
