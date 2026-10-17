//! RGN-2: обнаружение функций у папки дампа с кодом в регионах — в две
//! фазы, чтобы код регионов не менял функций модулей.
//!
//! Фаза модулей — прежний обход, где регионы папки не исполняемые
//! ([`ModulesOnly`]): функции модулей те же, что без кода в регионах, по
//! построению. Попутно фаза записывает адреса регионов, о которых спросил
//! код модулей (вызовы, переходы, адреса в операндах, таблицы), — это
//! семена второй фазы. Фаза регионов — обход по полному образу от начал
//! регионов и этих адресов, все — с проверкой кода; из неё берутся только
//! функции регионов (функций модулей код вне модулей и так не создаёт —
//! `vect_analysis::CodeSource::module_of`).
//!
//! Почему не один обход: на WalhallaAge (118 регионов кода, 55,6 МиБ
//! распакованного кода) общий обход терял 7,7 тыс. функций модулей и
//! находил 0,6 тыс. других — обход зависит от порядка, в каком он видит
//! цели, и чужой код этот порядок меняет.

use std::borrow::Cow;
use std::cell::RefCell;

use vect_analysis::CodeSource;
use vect_ir::ImageHashSet;

/// Образ, в котором исполняемо только то, что лежит в модулях: регион
/// папки (исполняемый, вне модулей) отвечает «не код» и запоминается.
pub(crate) struct ModulesOnly<'a> {
    inner: &'a dyn CodeSource,
    asked: RefCell<ImageHashSet<u64>>,
}

impl<'a> ModulesOnly<'a> {
    pub(crate) fn new(inner: &'a dyn CodeSource) -> Self {
        Self { inner, asked: RefCell::new(ImageHashSet::default()) }
    }

    /// Адреса регионов, о которых спросил обход, по возрастанию.
    pub(crate) fn asked(self) -> Vec<u64> {
        let mut out: Vec<u64> = self.asked.into_inner().into_iter().collect();
        out.sort_unstable();
        out
    }
}

impl CodeSource for ModulesOnly<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.inner.bytes_at(addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        if !self.inner.is_executable(addr) {
            return false;
        }
        if self.inner.module_of(addr).is_some() {
            return true;
        }
        self.asked.borrow_mut().insert(addr);
        false
    }

    fn data_ranges(&self) -> Vec<(u64, u64)> {
        self.inner.data_ranges()
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        self.inner.is_read_only(addr, len)
    }

    fn module_of(&self, addr: u64) -> Option<u64> {
        self.inner.module_of(addr)
    }
}
