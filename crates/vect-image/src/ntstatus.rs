//! Имена кодов исключений Windows (NTSTATUS), которые встречаются в
//! дампах и в прогонах эмулятора. Одна таблица на баннер дампа, окно
//! «Отладка» и отчёт эмуляции.

/// Имя кода без префикса `STATUS_`/`EXCEPTION_`; `None` — код вне таблицы.
pub fn exception_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x4001_0006 => "DBG_PRINTEXCEPTION_C",
        0x4001_000A => "DBG_PRINTEXCEPTION_WIDE_C",
        0x406D_1388 => "MS_VC_SET_THREAD_NAME",
        0x8000_0001 => "GUARD_PAGE_VIOLATION",
        0x8000_0002 => "DATATYPE_MISALIGNMENT",
        0x8000_0003 => "BREAKPOINT",
        0x8000_0004 => "SINGLE_STEP",
        0xC000_0005 => "ACCESS_VIOLATION",
        0xC000_0006 => "IN_PAGE_ERROR",
        0xC000_0008 => "INVALID_HANDLE",
        0xC000_001D => "ILLEGAL_INSTRUCTION",
        0xC000_0025 => "NONCONTINUABLE_EXCEPTION",
        0xC000_0026 => "INVALID_DISPOSITION",
        0xC000_008C => "ARRAY_BOUNDS_EXCEEDED",
        0xC000_008D => "FLT_DENORMAL_OPERAND",
        0xC000_008E => "FLT_DIVIDE_BY_ZERO",
        0xC000_008F => "FLT_INEXACT_RESULT",
        0xC000_0090 => "FLT_INVALID_OPERATION",
        0xC000_0091 => "FLT_OVERFLOW",
        0xC000_0092 => "FLT_STACK_CHECK",
        0xC000_0093 => "FLT_UNDERFLOW",
        0xC000_0094 => "INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "INT_OVERFLOW",
        0xC000_0096 => "PRIV_INSTRUCTION",
        0xC000_00FD => "STACK_OVERFLOW",
        0xC000_0135 => "DLL_NOT_FOUND",
        0xC000_013A => "CONTROL_C_EXIT",
        0xC000_0142 => "DLL_INIT_FAILED",
        0xC000_0374 => "HEAP_CORRUPTION",
        0xC000_0409 => "STACK_BUFFER_OVERRUN",
        0xC000_0417 => "INVALID_CRUNTIME_PARAMETER",
        0xE064_0000..=0xE064_00FF => "CLR",
        0xE06D_7363 => "CXX_EH",
        _ => return None,
    })
}

/// `ИМЯ (0xXXXXXXXX)`, или только код, если имени нет.
pub fn exception_label(code: u32) -> String {
    match exception_name(code) {
        Some(name) => format!("{name} (0x{code:08X})"),
        None => format!("0x{code:08X}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{exception_label, exception_name};

    #[test]
    fn known_codes_are_named_and_others_are_not() {
        assert_eq!(exception_name(0xC000_0005), Some("ACCESS_VIOLATION"));
        assert_eq!(exception_name(0xE06D_7363), Some("CXX_EH"));
        assert_eq!(exception_name(0xE064_0042), Some("CLR"));
        assert_eq!(exception_name(0x1234_5678), None);
        assert_eq!(exception_label(0xC000_0094), "INT_DIVIDE_BY_ZERO (0xC0000094)");
        assert_eq!(exception_label(0x1234_5678), "0x12345678");
    }
}
