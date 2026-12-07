//! What lies outside the image at an address — one answer every consumer
//! asks (N2): the neighbour module of the dump folder the image was taken
//! from ([`vect_image::Neighbours`]), the export there and what its name
//! declares.
//!
//! A decorated name states the callee's declaration
//! ([`crate::import_signature`]): convention, `this`, every parameter, the
//! result and the purge. An address with several names (identical code
//! folding) gives a signature only when every name gives one and they agree
//! in convention, parameters, result and purge; otherwise the name stays and
//! the declaration goes. An export outside its module's executable sections
//! gives no declaration. An address inside a neighbour but not at an export
//! (a hook, a trampoline) names only the module.
//!
//! A stub outside every module that only jumps onto an export (N4,
//! [`vect_image::Neighbours::stub_at`]) is that export. An undecorated name
//! states no purge; what the export's body frees does
//! ([`vect_image::NeighbourExport::freed`]).
//!
//! The answer is a pure function of the image's neighbour table, which the
//! analysis cache keys by its digest (`cache::image_digest`).

use std::collections::BTreeMap;

use vect_decomp::Signature;

use crate::{Db, ImageInput};

/// [`outside`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    /// The neighbour module (`Core.dll`).
    pub module: String,
    /// The export's names, the first in table order first; empty inside the
    /// module but not at an export.
    pub names: Vec<String>,
    /// What every name declares, when they agree ([`crate::import_signature`]).
    pub signature: Option<Signature>,
    /// Bytes of stack arguments the callee frees (x86): the signature's, a
    /// `_Name@N` suffix's, or an undecorated export's body's.
    pub purge: Option<u32>,
    /// It never returns: a known name (`exit`, `std::_Xlength_error`) its
    /// body does not contradict, or a body that only ends in such calls
    /// ([`vect_image::NeighbourExport::noreturn`]).
    pub noreturn: bool,
    /// The stub outside every module the address is, when it is one.
    pub stub: Option<u64>,
    /// x86: a variadic declaration has no signature — the call's own
    /// arguments are its `...` — but takes at least this many stack words
    /// ([`crate::variadic_fixed_words`]), when every name agrees.
    pub at_least: Option<usize>,
}

impl Outside {
    /// The first name, when the address is an export.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.names.first().map(String::as_str)
    }

    /// `Module!Name` (`Core.dll!??0FString@@QAE@PB_W@Z`), or the module.
    #[must_use]
    pub fn token(&self) -> String {
        match self.name() {
            Some(n) => format!("{}!{n}", self.module),
            None => self.module.clone(),
        }
    }
}

/// What lies outside image `img` at `addr`; `None` — the image has no
/// neighbour there (or `addr` is the image's own).
pub fn outside(db: &dyn Db, img: ImageInput, addr: u64) -> Option<Outside> {
    let image = img.parsed(db);
    let nb = image.neighbours();
    if nb.is_empty() {
        return None;
    }
    let (at, stub) = match nb.module_at(addr) {
        Some(_) => (addr, None),
        None => (nb.stub_at(addr)?, Some(addr)),
    };
    let module = nb.module_at(at)?;
    let Some((_, export)) = nb.export_at(at) else {
        return Some(Outside {
            module: module.name.clone(),
            names: Vec::new(),
            signature: None,
            purge: None,
            noreturn: false,
            stub,
            at_least: None,
        });
    };
    let names = export.names.clone();
    let noreturn = export.code && export.noreturn;
    let (signature, purge) =
        if export.code { declared(&names, image.bits()) } else { (None, None) };
    let purge = purge.or(export.freed.filter(|_| image.bits() == 32));
    let at_least = if export.code { fixed_words(&names, image.bits()) } else { None };
    Some(Outside { module: module.name.clone(), names, signature, purge, noreturn, stub, at_least })
}

/// Every named address outside image `img`: each neighbour export and each
/// stub landing on one, with the export's first name — [`Outside::name`] at
/// every address that has one. The one map of neighbour names each view
/// takes (the GUI's listing, graph, cross-references and C, and
/// [`crate::FoldedNames`]), so they all name a neighbour alike.
#[salsa::tracked(returns(ref))]
pub fn neighbour_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    let nb = img.parsed(db).neighbours();
    let name = |at: u64| nb.export_at(at).and_then(|(_, e)| e.names.first().cloned());
    let mut out = BTreeMap::new();
    for e in nb.modules().iter().flat_map(|m| m.exports()) {
        if let Some(n) = name(e.addr) {
            out.insert(e.addr, n);
        }
    }
    for &(stub, to) in nb.stubs() {
        if nb.module_at(stub).is_none()
            && let Some(n) = name(to)
        {
            out.insert(stub, n);
        }
    }
    out
}

/// The fixed stack words of a variadic declaration all `names` agree on.
fn fixed_words(names: &[String], bits: u32) -> Option<usize> {
    let (first, rest) = names.split_first()?;
    let words = crate::variadic_fixed_words(first, bits)?;
    rest.iter().all(|n| crate::variadic_fixed_words(n, bits) == Some(words)).then_some(words)
}

/// The declaration all `names` agree on, and the purge.
fn declared(names: &[String], bits: u32) -> (Option<Signature>, Option<u32>) {
    let sigs: Vec<Option<Signature>> =
        names.iter().map(|n| crate::import_signature(n, bits)).collect();
    let purges: Vec<Option<u32>> =
        names.iter().map(|n| crate::import_purge::import_purge(n)).collect();
    let purge = match purges.split_first() {
        Some((first, rest)) if rest.iter().all(|p| p == first) => *first,
        _ => None,
    };
    let signature = match sigs.split_first() {
        Some((Some(first), rest)) if rest.iter().all(|s| s.as_ref() == Some(first)) => {
            Some(first.clone())
        }
        _ => None,
    };
    if bits == 64 {
        return (signature, None);
    }
    (signature, purge)
}

/// Every address outside image `img` that never returns, ascending: the
/// neighbour exports [`outside`] says so of, and the stubs landing on them.
#[salsa::tracked(returns(ref))]
pub fn outside_noreturn(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let image = img.parsed(db);
    let nb = image.neighbours();
    let mut out: Vec<u64> = nb
        .modules()
        .iter()
        .flat_map(|m| m.exports())
        .filter(|e| e.code && e.noreturn)
        .map(|e| e.addr)
        .collect();
    out.sort_unstable();
    let stubs: Vec<u64> = nb
        .stubs()
        .iter()
        .filter(|&&(_, to)| out.binary_search(&to).is_ok())
        .map(|&(stub, _)| stub)
        .collect();
    out.extend(stubs);
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::declared;

    #[test]
    fn folded_names_that_disagree_give_no_declaration() {
        let one = ["??4UObject@@QAEAAV0@ABV0@@Z".to_owned()];
        let (sig, purge) = declared(&one, 32);
        assert_eq!(sig.map(|s| s.params.len()), Some(2));
        assert_eq!(purge, Some(4));
        // The same body under a name that takes nothing on the stack.
        let two = [one[0].clone(), "?Empty@FString@@QAEXXZ".to_owned()];
        let (sig, purge) = declared(&two, 32);
        assert!(sig.is_none());
        assert_eq!(purge, None);
        // An undecorated name declares nothing: no signature for the pair.
        let three = [one[0].clone(), "SomeExport".to_owned()];
        assert!(declared(&three, 32).0.is_none());
    }
}
