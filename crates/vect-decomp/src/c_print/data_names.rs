//! Имена данных образа в C: строка — именем её адреса (`aFunctionS`),
//! ячейка известной ширины — именем ячейки (`dword_4400A0`,
//! `__security_cookie`), как в листинге.
//!
//! Имя объявляется макросом над тем же адресом перед функцией:
//! `#define aFunctionS 0x42D2E8 /* "function '%s'" */`,
//! `#define dword_4400A0 (*(uint32_t *)0x4400A0)`. Текст C читается
//! именами, а значение остаётся числом образа — оракулы исполняют C на
//! адресах образа, строковый литерал C дал бы другой адрес. Проверка
//! определённости (`c_check`) знает имена `#define` и не считает их
//! переменными.
use super::*;

/// Предел знаков текста строки в комментарии объявления.
const TEXT_SHOWN: usize = 72;

/// Объявить имена данных, которые встречаются в функции: константы-адреса
/// строк и чтения/записи ячеек по константному адресу.
pub(super) fn declare(p: &mut Printer, high: &HighFunc) {
    let Some(data) = p.data else { return };
    let mut used: BTreeSet<u64> = BTreeSet::new();
    let cell = |addr: ExprId, size: u16| {
        let v = const_addr(high, addr)?;
        (data.get(&v)?.cell == Some(size)).then_some(v)
    };
    for e in &high.exprs {
        match e {
            ExprKind::Const { value, size } => {
                let v = const_in_width(*value, *size);
                if data.get(&v).is_some_and(|d| d.string.is_some()) {
                    used.insert(v);
                }
            }
            ExprKind::Load { addr, size, .. } => used.extend(cell(*addr, *size)),
            _ => {}
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Store { addr, size, .. } = s {
                used.extend(cell(*addr, *size));
            }
        }
    }
    for v in used {
        let d = &data[&v];
        let line = match (&d.string, d.cell) {
            (Some(text), _) => format!("#define {} 0x{v:X} /* {} */\n", d.name, quoted(text)),
            (None, Some(size)) => {
                format!("#define {} (*({} *)0x{v:X})\n", d.name, int_name(false, size))
            }
            (None, None) => continue,
        };
        p.write(&line);
    }
}

/// Константа `v` — адрес строки с именем: напечатать имя.
pub(super) fn emit_string(p: &mut Printer, v: u64) -> bool {
    let Some(d) = p.data.and_then(|d| d.get(&v)).filter(|d| d.string.is_some()) else {
        return false;
    };
    p.write(&d.name);
    true
}

/// Чтение или запись ширины `size` по константному адресу `addr` — ячейка
/// с именем: напечатать имя.
pub(super) fn emit_cell(p: &mut Printer, high: &HighFunc, addr: ExprId, size: u16) -> bool {
    let Some(v) = const_addr(high, addr) else { return false };
    let Some(d) = p.data.and_then(|d| d.get(&v)).filter(|d| d.cell == Some(size)) else {
        return false;
    };
    p.write(&d.name);
    true
}

/// What the cell at `addr` holds, if `size` is its width.
pub(super) fn constant(
    p: &Printer,
    high: &HighFunc,
    addr: ExprId,
    size: u16,
) -> Option<crate::CellConstant> {
    let cell = p.data?.get(&const_addr(high, addr)?)?;
    cell.constant.filter(|c| c.size == size)
}

/// Адрес-константа выражения адреса.
fn const_addr(high: &HighFunc, addr: ExprId) -> Option<u64> {
    match high.expr(addr) {
        ExprKind::Const { value, size } => Some(const_in_width(*value, *size)),
        _ => None,
    }
}

/// Текст строки в кавычках C для комментария: экранированный, не длиннее
/// [`TEXT_SHOWN`] знаков, без `*/`.
fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for (n, c) in text.chars().enumerate() {
        if n == TEXT_SHOWN {
            out.push('…');
            break;
        }
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out.replace("*/", "*\\/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_in_a_comment_is_escaped_and_cannot_close_it() {
        assert_eq!(quoted("function '%s'"), "\"function '%s'\"");
        assert_eq!(quoted("a\tb\n\"c\"\\"), "\"a\\tb\\n\\\"c\\\"\\\\\"");
        assert!(!quoted("x */ y").contains("*/"));
        assert!(quoted(&"x".repeat(200)).ends_with("…\""));
    }
}
