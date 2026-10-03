//! Доказательства по байтам образа: релокация на слоте (там указатель),
//! релокация внутри инструкции (операнд — адрес), строка в байтах, «указатель»,
//! который на деле текст.
//!
//! Файл общий с `vect-ui` (`#[path]`, как `export.rs` и `names.rs`): только
//! `std`, `serde` и `vect_image`.

use serde::Serialize;

/// Вердикт одного факта против правды.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Правда подтверждает.
    True,
    /// Правда опровергает.
    False,
    /// Правды нет или она молчит.
    Unknown,
}

/// Доказательства по байтам образа.
pub struct Proof<'a> {
    pub image: &'a vect_image::Image,
    /// Слоты-указатели по релокациям (данные), по возрастанию.
    pub ptr_relocs: &'a [u64],
    /// Места релокаций в коде, по возрастанию.
    pub code_relocs: &'a [u64],
}

impl Proof<'_> {
    pub fn read_ptr(&self, addr: u64) -> Option<u64> {
        let n = (self.image.bits() / 8) as usize;
        let b = self.image.bytes_at(addr, n)?;
        Some(if n == 8 {
            u64::from_le_bytes(b[..8].try_into().ok()?)
        } else {
            u64::from(u32::from_le_bytes(b[..4].try_into().ok()?))
        })
    }

    fn mapped(&self, addr: u64) -> bool {
        self.image.sections().iter().any(|s| s.contains(addr))
    }

    /// Есть ли у образа релокации вообще: без них «нет релокации» ничего не
    /// доказывает.
    pub fn has_relocs(&self) -> bool {
        !self.ptr_relocs.is_empty() || !self.code_relocs.is_empty()
    }

    /// Лежит ли по `addr` указатель: релокация слота — да; образ с
    /// релокациями, а у слота её нет — нет; без релокаций — значение внутри
    /// образа «не проверено», вне — нет.
    pub fn pointer_slot(&self, addr: u64) -> Verdict {
        if self.ptr_relocs.binary_search(&addr).is_ok() {
            return Verdict::True;
        }
        if self.has_relocs() {
            return Verdict::False;
        }
        match self.read_ptr(addr) {
            Some(v) if self.mapped(v) => Verdict::Unknown,
            _ => Verdict::False,
        }
    }

    /// Несёт ли инструкция `[ea, ea+len)` абсолютный адрес образа
    /// (релокация внутри её байтов).
    pub fn address_in_insn(&self, ea: u64, len: u8) -> Verdict {
        let i = self.code_relocs.partition_point(|&r| r < ea);
        if self.code_relocs.get(i).is_some_and(|&r| r < ea + u64::from(len)) {
            Verdict::True
        } else if self.has_relocs() {
            Verdict::False
        } else {
            Verdict::Unknown
        }
    }

    /// Байты строки по `addr` без терминатора: не меньше четырёх печатных
    /// символов ASCII до нуля, или столько же символов UTF-16LE (старший
    /// байт 0) до `00 00`; строка длиннее окна чтения (256 байт) — строка.
    /// `None` — не строка; `Err` — байтов нет.
    pub fn string_len(&self, addr: u64) -> Result<Option<usize>, ()> {
        let Some(b) = [256usize, 64, 16].iter().find_map(|&n| self.image.bytes_at(addr, n)) else {
            return Err(());
        };
        let printable = |c: u8| (0x20..0x7F).contains(&c) || matches!(c, b'\t' | b'\n' | b'\r');
        let ascii = b.iter().take_while(|&&c| printable(c)).count();
        if ascii >= 4 && (b.get(ascii) == Some(&0) || ascii == b.len()) {
            return Ok(Some(ascii));
        }
        let wide = b
            .as_chunks::<2>()
            .0
            .iter()
            .take_while(|p| p[1] == 0 && p[0] != 0 && printable(p[0]))
            .count();
        if wide >= 4 && (b.get(wide * 2..wide * 2 + 2) == Some(&[0, 0][..]) || wide * 2 == b.len())
        {
            return Ok(Some(wide * 2));
        }
        Ok(None)
    }

    /// Держит ли байт по `addr` строку, которую *назвали* (на неё ссылается
    /// код, и одна из сторон зовёт её строкой): проверка утверждения, а не
    /// поиск, поэтому хватает одного символа (`"r"` режима `fopen`), а
    /// ANSI-байты 0x80–0xFF — тоже текст. UTF-16 — коды без управляющих.
    /// Длина в байтах без терминатора; `None` — не строка, `Err` — байтов нет.
    pub fn claimed_string_len(&self, addr: u64) -> Result<Option<usize>, ()> {
        let Some(b) = [256usize, 64, 16, 4, 2].iter().find_map(|&n| self.image.bytes_at(addr, n))
        else {
            return Err(());
        };
        let text = |c: u8| c >= 0x20 && c != 0x7F || matches!(c, b'\t' | b'\n' | b'\r');
        let ascii = b.iter().take_while(|&&c| text(c)).count();
        if ascii >= 1 && (b.get(ascii) == Some(&0) || ascii == b.len()) {
            return Ok(Some(ascii));
        }
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|p| u16::from_le_bytes(*p)).collect();
        let wide = units.iter().take_while(|&&w| w >= 0x20 || matches!(w, 9 | 10 | 13)).count();
        if wide >= 1 && (units.get(wide) == Some(&0) || wide == units.len()) {
            return Ok(Some(wide * 2));
        }
        Ok(None)
    }

    /// «Указатель» по `addr` — на деле текст: слот целиком внутри строки,
    /// которая идёт и за ним (у образа без релокаций это единственное, что
    /// байты говорят об `off_X` над строкой: `push 63EFA018h` → "Inde…").
    pub fn pointer_is_text(&self, addr: u64) -> bool {
        let width = (self.image.bits() / 8) as usize;
        matches!(self.string_len(addr), Ok(Some(n)) if n > width)
    }
}
