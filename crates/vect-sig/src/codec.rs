//! Двоичный вид записей и таблиц `.vsig`: varint (LEB128) для чисел,
//! строка — длина и UTF-8, список — длина и элементы. Чтение никогда не
//! паникует: порча — [`Truncated`].

/// Байты кончились или не сходятся с ожидаемым видом.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("truncated or malformed vsig value")]
pub struct Truncated;

/// Список длиннее — порча, не данные (защита выделения).
const MAX_LEN: u64 = 1 << 28;

#[derive(Debug, Default)]
pub(crate) struct Writer {
    pub(crate) buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn var(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.var(b.len() as u64);
        self.buf.extend_from_slice(b);
    }

    pub(crate) fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub(crate) fn opt_str(&mut self, s: Option<&str>) {
        match s {
            None => self.u8(0),
            Some(s) => {
                self.u8(1);
                self.str(s);
            }
        }
    }

    pub(crate) fn strs(&mut self, v: &[String]) {
        self.var(v.len() as u64);
        for s in v {
            self.str(s);
        }
    }

    pub(crate) fn u64s(&mut self, v: &[u64]) {
        self.var(v.len() as u64);
        for &x in v {
            self.u64(x);
        }
    }
}

#[derive(Debug)]
pub(crate) struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self { b }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.b.is_empty()
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Truncated> {
        let (&v, rest) = self.b.split_first().ok_or(Truncated)?;
        self.b = rest;
        Ok(v)
    }

    pub(crate) fn var(&mut self) -> Result<u64, Truncated> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.u8()?;
            v |= u64::from(byte & 0x7f).checked_shl(shift).ok_or(Truncated)?;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Truncated)
    }

    pub(crate) fn var32(&mut self) -> Result<u32, Truncated> {
        u32::try_from(self.var()?).map_err(|_| Truncated)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Truncated> {
        let (head, rest) = self.b.split_first_chunk::<8>().ok_or(Truncated)?;
        self.b = rest;
        Ok(u64::from_le_bytes(*head))
    }

    pub(crate) fn len(&mut self) -> Result<usize, Truncated> {
        let n = self.var()?;
        if n > MAX_LEN {
            return Err(Truncated);
        }
        usize::try_from(n).map_err(|_| Truncated)
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Truncated> {
        let n = self.len()?;
        if n > self.b.len() {
            return Err(Truncated);
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    pub(crate) fn str(&mut self) -> Result<String, Truncated> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| Truncated)
    }

    pub(crate) fn opt_str(&mut self) -> Result<Option<String>, Truncated> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.str().map(Some),
            _ => Err(Truncated),
        }
    }

    pub(crate) fn strs(&mut self) -> Result<Vec<String>, Truncated> {
        let n = self.len()?;
        (0..n).map(|_| self.str()).collect()
    }

    pub(crate) fn u64s(&mut self) -> Result<Vec<u64>, Truncated> {
        let n = self.len()?;
        if n.saturating_mul(8) > self.b.len() {
            return Err(Truncated);
        }
        (0..n).map(|_| self.u64()).collect()
    }

    pub(crate) fn bool(&mut self) -> Result<bool, Truncated> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Truncated),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip_and_garbage_is_refused() {
        let mut w = Writer::default();
        w.var(0);
        w.var(300);
        w.var(u64::MAX);
        w.str("имя");
        w.opt_str(None);
        w.strs(&["a".into(), "b".into()]);
        w.u64s(&[1, u64::MAX]);
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.var(), Ok(0));
        assert_eq!(r.var(), Ok(300));
        assert_eq!(r.var(), Ok(u64::MAX));
        assert_eq!(r.str().as_deref(), Ok("имя"));
        assert_eq!(r.opt_str(), Ok(None));
        assert_eq!(r.strs(), Ok(vec!["a".into(), "b".into()]));
        assert_eq!(r.u64s(), Ok(vec![1, u64::MAX]));
        assert!(r.is_empty());
        assert_eq!(Reader::new(&[0xff; 11]).var(), Err(Truncated));
        assert_eq!(Reader::new(&[5, b'a']).str(), Err(Truncated));
        assert_eq!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x0f]).u64s(), Err(Truncated));
    }
}
