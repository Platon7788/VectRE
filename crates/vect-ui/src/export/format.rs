//! Строки файла экспорта: CSV (RFC 4180) и TSV.

use std::path::Path;

/// Формат файла.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    /// RFC 4180: запятая, поле в кавычках при `,` `"` CR LF, CRLF между
    /// строками; UTF-8 с BOM.
    Csv,
    /// Табуляция, LF; `\t` `\n` `\r` `\\` внутри ячейки; UTF-8 без BOM.
    Tsv,
}

impl Format {
    /// Формат по расширению: `.tsv` / `.tab` / `.txt` — TSV, иначе CSV
    /// (диалог предлагает `.csv` первым).
    #[must_use]
    pub(crate) fn of_path(path: &Path) -> Self {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        match ext.as_str() {
            "tsv" | "tab" | "txt" => Self::Tsv,
            _ => Self::Csv,
        }
    }

    /// Расширение по умолчанию.
    #[must_use]
    pub(crate) fn ext(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
        }
    }

    /// Подпись в уведомлении.
    #[must_use]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Csv => "CSV",
            Self::Tsv => "TSV",
        }
    }

    /// Начало файла: BOM у CSV (Excel узнаёт UTF-8 и кириллицу), у TSV
    /// ничего (скрипты читают заголовок без лишних байт).
    #[must_use]
    pub(crate) fn preamble(self) -> &'static str {
        match self {
            Self::Csv => "\u{FEFF}",
            Self::Tsv => "",
        }
    }

    fn sep(self) -> char {
        match self {
            Self::Csv => ',',
            Self::Tsv => '\t',
        }
    }

    fn eol(self) -> &'static str {
        match self {
            Self::Csv => "\r\n",
            Self::Tsv => "\n",
        }
    }
}

/// Ячейка, которую табличный редактор принял бы за формулу.
fn formula_like(cell: &str) -> bool {
    cell.starts_with(['=', '+', '-', '@'])
}

/// Дописать к `out` одну ячейку в формате `f`.
pub(crate) fn push_cell(f: Format, cell: &str, out: &mut String) {
    let guard = formula_like(cell);
    match f {
        Format::Csv => {
            let quote = guard || cell.contains([',', '"', '\r', '\n']);
            if quote {
                out.push('"');
            }
            if guard {
                out.push('\'');
            }
            for ch in cell.chars() {
                if ch == '"' {
                    out.push('"');
                }
                out.push(ch);
            }
            if quote {
                out.push('"');
            }
        }
        Format::Tsv => {
            if guard {
                out.push('\'');
            }
            for ch in cell.chars() {
                match ch {
                    '\t' => out.push_str("\\t"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\\' => out.push_str("\\\\"),
                    c => out.push(c),
                }
            }
        }
    }
}

/// Строка из готовых ячеек (заголовок).
pub(crate) fn write_row<'a>(f: Format, cells: impl Iterator<Item = &'a str>, out: &mut String) {
    for (i, c) in cells.enumerate() {
        if i > 0 {
            out.push(f.sep());
        }
        push_cell(f, c, out);
    }
    out.push_str(f.eol());
}

/// Строка из `n` ячеек, которые пишет `cell(i, буфер)`; `scratch` —
/// переиспользуемый буфер ячейки.
pub(crate) fn write_cells(
    f: Format,
    n: usize,
    out: &mut String,
    scratch: &mut String,
    mut cell: impl FnMut(usize, &mut String),
) {
    for i in 0..n {
        if i > 0 {
            out.push(f.sep());
        }
        scratch.clear();
        cell(i, scratch);
        push_cell(f, scratch, out);
    }
    out.push_str(f.eol());
}
