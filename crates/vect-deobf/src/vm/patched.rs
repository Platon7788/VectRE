//! Образ с подменённым байткодом для проверки пробы ВМ.

use vect_analysis::CodeSource;

/// Образ, в котором байткод с `base` заменён байтами пробы; дальше и
/// вне — прежний образ.
pub(super) struct Patched<'a> {
    pub(super) inner: &'a dyn CodeSource,
    pub(super) base: u64,
    pub(super) bytes: Vec<u8>,
}

impl CodeSource for Patched<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let end = self.base.saturating_add(self.bytes.len() as u64);
        let last = addr.saturating_add(len as u64);
        if addr >= self.base && last <= end {
            let off = (addr - self.base) as usize;
            return Some(std::borrow::Cow::Borrowed(&self.bytes[off..off + len]));
        }
        if last <= self.base || addr >= end {
            return self.inner.bytes_at(addr, len);
        }
        None
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.inner.is_executable(addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        self.inner.is_read_only(addr, len)
    }

    fn module_of(&self, addr: u64) -> Option<u64> {
        self.inner.module_of(addr)
    }
}
