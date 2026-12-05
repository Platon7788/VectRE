//! Имена функций для печати C ([`crate::emit_c_named`]) — по адресу, а не
//! картой всех имён образа (MEM-2, INV-2 п. 6: с проектом каждый вызов
//! `decompile` MCP сворачивал имена всех функций, +6 мс на вызов).

use std::collections::BTreeMap;

/// Имя функции по адресу входа; `None` — печать даёт `sub_{ADDR}`.
pub trait NameLookup {
    fn function_name(&self, addr: u64) -> Option<String>;
}

impl NameLookup for BTreeMap<u64, String> {
    fn function_name(&self, addr: u64) -> Option<String> {
        self.get(&addr).cloned()
    }
}

/// Имя данных образа для печати C ([`crate::emit_c_full`]): строка (имя —
/// её адрес) или ячейка известной ширины (имя — сама ячейка). Печать
/// объявляет имя макросом над тем же адресом (`#define aFoo 0x42D2E8`,
/// `#define dword_4400A0 (*(uint32_t *)0x4400A0)`): текст C читается
/// именами, а значение — то же число, что в образе (оракулы исполняют C
/// на адресах образа).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSym {
    /// Имя C — идентификатор, не похожий на локальное имя печати.
    pub name: String,
    /// По адресу — строка с этим текстом: имя — адрес строки.
    pub string: Option<String>,
    /// Ширина ячейки, для которой имя — сама ячейка (чтение и запись этой
    /// ширины по этому адресу).
    pub cell: Option<u16>,
    /// What the cell holds in the file, unless the program may write it.
    pub constant: Option<CellConstant>,
}

/// The bytes of a cell the image declares read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellConstant {
    pub bits: u64,
    pub size: u16,
    /// Data, and so this value for the program too. A section of code may be
    /// written by the program itself, whatever its rights say (packers).
    pub fixed: bool,
}

/// Имена данных функции по адресу.
pub type DataNames = BTreeMap<u64, DataSym>;

/// The C identifier a function's name prints as (C2): every run of
/// characters C does not allow in a name becomes one `_` (`Foo::bar` →
/// `Foo_bar`, `TArray<int>::Add` → `TArray_int_Add`), a `~` becomes `dtor`
/// (`Foo::~Foo` → `Foo_dtor_Foo`, not the constructor's `Foo_Foo`); a name
/// starting with a digit gets `f_` before it, a C keyword or a name shaped
/// like the printer's own (`v3`, `a0`, `s_m8`, `__vect_…`, `edx`) a `_`
/// after it. `None` when nothing of the name is left. The printer writes
/// the readable name in a comment over the declaration; two names that
/// become one are told apart there by the address.
#[must_use]
pub fn c_function_name(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut gap = false;
    for c in name.chars() {
        let word = c.is_ascii_alphanumeric() || c == '_';
        if !word && c != '~' {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
        gap = false;
        if c == '~' {
            out.push_str("dtor");
            gap = true;
        } else {
            out.push(c);
        }
    }
    if out.is_empty() {
        return None;
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert_str(0, "f_");
    }
    if C_KEYWORDS.contains(&out.as_str()) || printer_like(&out) {
        out.push('_');
    }
    Some(out)
}

/// C11 and C23 keywords.
const C_KEYWORDS: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Bool",
    "_Complex",
    "_Imaginary",
    "_Alignas",
    "_Alignof",
    "_Atomic",
    "_Generic",
    "_Noreturn",
    "_Static_assert",
    "_Thread_local",
    "alignas",
    "alignof",
    "bool",
    "constexpr",
    "false",
    "nullptr",
    "static_assert",
    "thread_local",
    "true",
    "typeof",
    "typeof_unqual",
    "_BitInt",
    "_Decimal32",
    "_Decimal64",
    "_Decimal128",
];

/// Shaped like a name the printer makes itself: a local (`v3`, `a0`, `s4`,
/// `s_m8`), an argument slot, its helpers (`__vect_…`), `edx` of a
/// `__thiscall` prototype.
fn printer_like(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name == "edx"
        || name.starts_with("__vect_")
        || ["arg_", "merged_arg_", "unresolved_arg_"].iter().any(|p| name.starts_with(p))
        || name.strip_prefix("s_m").is_some_and(digits)
        || ["v", "s", "a"].iter().any(|p| name.strip_prefix(p).is_some_and(digits))
}
