use crate::Image;

/// Границы функции, как их объявил компилятор.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionBounds {
    pub start: u64,
    pub end: u64,
}

/// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
const DIR_EXCEPTION: usize = 3;
/// `RUNTIME_FUNCTION` в x64: `BeginAddress`, `EndAddress`, `UnwindInfoAddress`.
const RUNTIME_FUNCTION_SIZE: usize = 12;

impl Image {
    /// Границы функций из директории исключений.
    ///
    /// Пусто для 32-битных образов: `.pdata` есть только там, где его требует
    /// x64 ABI. Это не деградация — это то, почему на x86 понадобится
    /// рекурсивный спуск (задача 10).
    ///
    /// Записи разбираются недоверчиво: файл может быть враждебным, а таблица —
    /// подделанной. Запись, у которой конец не строго больше начала, молча
    /// выбрасывается, потому что доверять ей было бы хуже, чем не иметь её.
    pub fn function_bounds(&self) -> Vec<FunctionBounds> {
        if self.bits() != 64 {
            return Vec::new();
        }
        let Some((rva, size)) = self.pe().data_directory(DIR_EXCEPTION) else {
            return Vec::new();
        };

        let base = self.base();
        let count = size as usize / RUNTIME_FUNCTION_SIZE;
        let mut out = Vec::with_capacity(count);

        for i in 0..count {
            let at = base + u64::from(rva) + (i * RUNTIME_FUNCTION_SIZE) as u64;
            let Some(entry) = self.bytes_at(at, RUNTIME_FUNCTION_SIZE) else {
                // Таблица уходит за край образа — дальше читать нечего.
                break;
            };
            let begin = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let end = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);

            if end <= begin {
                continue;
            }
            out.push(FunctionBounds {
                start: base + u64::from(begin),
                end: base + u64::from(end),
            });
        }

        out
    }
}
