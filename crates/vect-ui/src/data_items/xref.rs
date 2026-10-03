//! Комментарии перекрёстных ссылок как у IDA (LST-2): `CODE XREF:
//! sub_X+52↑j`, `DATA XREF: main+1A↓r` — по строке на ссылку, у последней
//! показанной ` ...`, если есть ещё; каждая ведёт к своему месту (двойной
//! клик по комментарию).

use vect_db::{DataRef, DataRefKind};

use super::DataIndex;

/// Одна ссылка для комментария: откуда (`sub_X+52`) и её вид IDA (`j` —
/// переход, `p` — вызов, `o` — адрес как значение, `r`/`w` — чтение/запись).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XrefRef {
    pub from: u64,
    pub place: String,
    pub kind: char,
}

/// Комментарий строки листинга и куда он ведёт.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItemComment {
    pub text: String,
    pub link: Option<u64>,
}

impl ItemComment {
    pub(crate) fn plain(text: String) -> Self {
        Self { text, link: None }
    }
}

/// Строки `CODE XREF` (сначала) и `DATA XREF` к адресу `at`: не больше
/// `cap` всего, у последней показанной ` ...`, если ссылок больше. Стрелка
/// — вверх, если ссылка стоит выше `at`.
pub(crate) fn xref_comments(
    at: u64,
    code: &[XrefRef],
    data: &[XrefRef],
    cap: usize,
) -> Vec<ItemComment> {
    let total = code.len() + data.len();
    let shown = total.min(cap.max(1));
    let mut out = Vec::with_capacity(shown);
    for (group, prefix) in [(code, "CODE XREF: "), (data, "DATA XREF: ")] {
        for (i, r) in group.iter().enumerate() {
            if out.len() == shown {
                return out;
            }
            let dir = if r.from < at { '\u{2191}' } else { '\u{2193}' };
            let mut text = if i == 0 { prefix.to_owned() } else { String::new() };
            text.push_str(&r.place);
            text.push(dir);
            text.push(r.kind);
            if out.len() + 1 == shown && total > shown {
                text.push_str(" ...");
            }
            out.push(ItemComment { text, link: Some(r.from) });
        }
    }
    out
}

impl DataIndex<'_> {
    /// Ссылки на `addr` как на данные — по адресу места.
    pub fn data_xrefs(&self, addr: u64) -> Vec<XrefRef> {
        self.refs_to(addr)
            .iter()
            .map(|r| XrefRef { from: r.from, place: self.where_is(r), kind: self.kind_of(r) })
            .collect()
    }

    /// Место кода как у IDA: `имя+смещение` функции (hex без суффикса),
    /// её имя на самом начале, иначе адрес.
    pub fn code_place(&self, addr: u64) -> String {
        let i = self.funcs.partition_point(|&a| a <= addr);
        match i.checked_sub(1).map(|i| self.funcs[i]) {
            Some(f) => {
                let name = self.function_name(f).unwrap_or_else(|| format!("sub_{f:X}"));
                if f == addr { name } else { format!("{name}+{:X}", addr - f) }
            }
            None => format!("{addr:X}"),
        }
    }

    /// Вид ссылки IDA: адрес как значение — `o`; доступ — `w`, если
    /// инструкция пишет по операнду, иначе `r`.
    fn kind_of(&self, r: &DataRef) -> char {
        match r.kind {
            DataRefKind::Offset | DataRefKind::Pointer | DataRefKind::Rva => 'o',
            DataRefKind::Access => {
                let dis = vect_db::queries::disassembler((self.ptr * 8) as u32);
                let writes = self
                    .image
                    .bytes_at(r.from, dis.max_insn_len())
                    .and_then(|b| dis.mem_operand(&b, r.from))
                    .is_some_and(|m| m.access.writes());
                if writes { 'w' } else { 'r' }
            }
        }
    }

    /// Источник ссылки: инструкция — [`Self::code_place`]; слот данных — его
    /// имя (если слот сам назван) или `сегмент:адрес`, как у IDA.
    fn where_is(&self, r: &DataRef) -> String {
        let addr = r.from;
        if matches!(r.kind, DataRefKind::Pointer | DataRefKind::Rva) {
            if let Some(n) = self.item_label(addr) {
                return n;
            }
            let seg = self.section_of(addr).map_or("", |s| s.name.as_str());
            return format!("{seg}:{addr:X}");
        }
        self.code_place(addr)
    }

    /// `DATA XREF` к `addr` — строками ([`xref_comments`]).
    pub fn xref_lines(&self, addr: u64) -> Vec<ItemComment> {
        xref_comments(addr, &[], &self.data_xrefs(addr), self.xref_cap)
    }

    /// Первая строка [`Self::xref_lines`] одной строкой — для строк, где
    /// продолжений нет (слот импорта): `… (+N)`.
    pub fn xref_text(&self, addr: u64) -> Option<ItemComment> {
        let lines = self.xref_lines(addr);
        let more = lines.len().saturating_sub(1);
        let first = lines.into_iter().next()?;
        Some(if more > 0 {
            let text = format!("{} (+{more})", first.text.trim_end_matches(" ..."));
            ItemComment { text, link: first.link }
        } else {
            first
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(from: u64, place: &str, kind: char) -> XrefRef {
        XrefRef { from, place: place.into(), kind }
    }

    fn texts(v: &[ItemComment]) -> Vec<&str> {
        v.iter().map(|c| c.text.as_str()).collect()
    }

    /// IDA: `CODE XREF: sub_X+52↑j`, по строке на ссылку, сначала код,
    /// потом данные; каждая строка ведёт к своему месту.
    #[test]
    fn code_then_data_one_per_line_with_arrows_and_links() {
        let code = [r(0x10, "sub_0+10", 'j'), r(0x90, "sub_80+10", 'p')];
        let data = [r(0x20, "main+4", 'o')];
        let got = xref_comments(0x50, &code, &data, 8);
        assert_eq!(
            texts(&got),
            ["CODE XREF: sub_0+10\u{2191}j", "sub_80+10\u{2193}p", "DATA XREF: main+4\u{2191}o"]
        );
        assert_eq!(
            got.iter().map(|c| c.link).collect::<Vec<_>>(),
            [Some(0x10), Some(0x90), Some(0x20)]
        );
    }

    /// Предел: показано `cap`, у последней ` ...`; ровно `cap` — без неё.
    #[test]
    fn the_cap_ends_with_an_ellipsis() {
        let code: Vec<XrefRef> = (0..5).map(|i| r(i, &format!("f+{i}"), 'j')).collect();
        let got = xref_comments(0x100, &code, &[], 2);
        assert_eq!(texts(&got), ["CODE XREF: f+0\u{2191}j", "f+1\u{2191}j ..."]);
        let exact = xref_comments(0x100, &code[..2], &[], 2);
        assert_eq!(texts(&exact), ["CODE XREF: f+0\u{2191}j", "f+1\u{2191}j"]);
        // Предел кончается в коде — данные не показаны, но посчитаны.
        let data = [r(0x200, "g", 'r')];
        let got = xref_comments(0x100, &code[..1], &data, 1);
        assert_eq!(texts(&got), ["CODE XREF: f+0\u{2191}j ..."]);
        assert!(xref_comments(0x100, &[], &[], 8).is_empty());
    }
}
