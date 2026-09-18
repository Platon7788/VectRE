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
    pub(crate) fn pdata_bounds(&self) -> Vec<FunctionBounds> {
        let mut out = Vec::new();
        for view in self.pe_views() {
            out.extend(self.bounds_of(&view));
        }
        out
    }

    fn bounds_of(&self, view: &crate::pe::PeView) -> Vec<FunctionBounds> {
        if view.bits != 64 {
            return Vec::new();
        }
        let Some((rva, size)) = self.data_directory(view, DIR_EXCEPTION) else {
            return Vec::new();
        };

        let base = view.base;

        // Сколько записей объявляет директория — и сколько их может быть на
        // самом деле. `size` пришёл из файла и не проверен ничем: директория,
        // объявившая размер под `u32::MAX`, попросила бы резерв на гигабайты
        // ещё до того, как прочитан первый байт таблицы. Потолок — то, что
        // физически помещается в образ (или в модуль дампа).
        let declared = size as usize / RUNTIME_FUNCTION_SIZE;
        let possible = view.cap / RUNTIME_FUNCTION_SIZE;
        let count = declared.min(possible);
        let mut out = Vec::with_capacity(count);

        for i in 0..count {
            // checked, потому что `base` — это `ImageBase` из файла, ничем не
            // ограниченный. Переполнение означает, что таблица не адресуема, и
            // дальше читать нечего. Нет страницы — `bytes_at` = None, не hang.
            let Some(at) = base
                .checked_add(u64::from(rva))
                .and_then(|a| a.checked_add((i * RUNTIME_FUNCTION_SIZE) as u64))
            else {
                break;
            };
            let Some(entry) = self.bytes_at(at, RUNTIME_FUNCTION_SIZE) else {
                // Таблица уходит за край образа — дальше читать нечего.
                break;
            };
            let begin_rva = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let end_rva = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);

            if end_rva <= begin_rva {
                continue;
            }
            let (Some(start), Some(end)) =
                (base.checked_add(u64::from(begin_rva)), base.checked_add(u64::from(end_rva)))
            else {
                // Запись указывает за край адресного пространства: функции по
                // такому адресу нет, но следующая запись может быть в порядке.
                continue;
            };
            out.push(FunctionBounds { start, end });
        }

        out
    }
}
