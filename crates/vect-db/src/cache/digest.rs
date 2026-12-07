//! Дайджест каждого продукта кэша по образу (ворота `cache_gate` и
//! `cache_versions`): sha256 по `(ключ, форма хранения значения)` в
//! порядке ключей. Равные дайджесты двух прогонов — равные ответы байт в
//! байт (форма хранения однозначна: `call_purges` — по возрастанию).

use sha2::{Digest as _, Sha256};

use super::products::{
    CallPurges, Calls, CfgOf, CrtFactsOf, Decompile, DiscoveryFacts, Fingerprints, Functions,
    HoleFunctions, Local, NoReturn, Product, RdexNamesOf, RefStrings, SeedNotes, Sig, StackPurge,
    Strings,
};
use crate::queries::{Function, cfg, functions, hole_functions, noreturn_functions, stack_effect};
use crate::{
    Database, ImageInput, all_strings, call_facts, crt_facts, decompile, discovery_facts,
    fingerprints, local_facts, rdex_names, referenced_strings, seed_diagnostics, signature,
    warm_signatures,
};

/// Дайджест продукта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductDigest {
    pub name: &'static str,
    pub version: u32,
    /// Записей (ключей) в дайджесте.
    pub entries: usize,
    pub sha256: String,
}

struct Acc<P: Product> {
    h: Sha256,
    n: usize,
    _p: std::marker::PhantomData<P>,
}

impl<P: Product> Acc<P> {
    fn new() -> Self {
        Self { h: Sha256::new(), n: 0, _p: std::marker::PhantomData }
    }
    fn add(&mut self, key: u64, v: &P::Value) {
        let bytes = P::encode(v).unwrap_or_default();
        self.h.update(key.to_le_bytes());
        self.h.update((bytes.len() as u64).to_le_bytes());
        self.h.update(&bytes);
        self.n += 1;
    }
    fn done(self) -> ProductDigest {
        ProductDigest {
            name: P::NAME,
            version: P::VERSION,
            entries: self.n,
            sha256: self.h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        }
    }
}

/// Дайджесты всех продуктов образа, в порядке `PRODUCTS`. Декомпиляции —
/// первые `decompiles` функций по адресу (дорого); сигнатуры — после
/// прогрева снизу вверх (глубина рекурсии — компонента).
pub fn product_digests(db: &Database, img: ImageInput, decompiles: usize) -> Vec<ProductDigest> {
    product_digests_with(db, img, decompiles, &[]).unwrap_or_default()
}

/// [`product_digests`], and the decompilation of each `witnesses` entry
/// too (ascending, after the first `decompiles`): a function chosen for a
/// shape the first ones lack (a jump table, a lent stack slot, a vector
/// shift), so a changed answer there changes the digest. `Err(addr)` — a
/// witness that is not a found function.
pub fn product_digests_with(
    db: &Database,
    img: ImageInput,
    decompiles: usize,
    witnesses: &[u64],
) -> Result<Vec<ProductDigest>, u64> {
    let found = functions(db, img).clone();
    if let Some(&missing) = witnesses.iter().find(|w| !found.contains(w)) {
        return Err(missing);
    }
    let mut fns = Acc::<Functions>::new();
    fns.add(0, &found);
    let (mut cfgs, mut purges, mut call_purges) =
        (Acc::<CfgOf>::new(), Acc::<StackPurge>::new(), Acc::<CallPurges>::new());
    let (mut locals, mut calls) = (Acc::<Local>::new(), Acc::<Calls>::new());
    for &e in &found {
        let f = Function::new(db, e);
        cfgs.add(e, cfg(db, img, f));
        purges.add(e, &stack_effect(db, img, f));
        call_purges.add(e, crate::queries::call_purges(db, img, f));
        locals.add(e, local_facts(db, img, f));
        calls.add(e, call_facts(db, img, f));
    }
    let mut noret = Acc::<NoReturn>::new();
    noret.add(0, noreturn_functions(db, img));
    warm_signatures(db, img, |_, _| true);
    let mut sigs = Acc::<Sig>::new();
    for &e in &found {
        sigs.add(e, signature(db, img, Function::new(db, e)));
    }
    let mut decs = Acc::<Decompile>::new();
    let mut extra: Vec<u64> = witnesses
        .iter()
        .copied()
        .filter(|w| !found.iter().take(decompiles).any(|f| f == w))
        .collect();
    extra.sort_unstable();
    extra.dedup();
    for &e in found.iter().take(decompiles).chain(&extra) {
        decs.add(e, decompile(db, img, Function::new(db, e)));
    }
    let mut strings = Acc::<Strings>::new();
    strings.add(0, all_strings(db, img));
    let mut prints = Acc::<Fingerprints>::new();
    prints.add(0, &fingerprints(db, img));
    let mut by_ref = Acc::<RefStrings>::new();
    by_ref.add(0, referenced_strings(db, img));
    let mut names = Acc::<RdexNamesOf>::new();
    names.add(0, rdex_names(db, img));
    let mut facts = Acc::<DiscoveryFacts>::new();
    facts.add(0, &discovery_facts(db, img));
    let mut notes = Acc::<SeedNotes>::new();
    notes.add(0, seed_diagnostics(db, img));
    let mut holes = Acc::<HoleFunctions>::new();
    holes.add(0, hole_functions(db, img));
    let mut crt = Acc::<CrtFactsOf>::new();
    crt.add(0, crt_facts(db, img));
    Ok(vec![
        fns.done(),
        cfgs.done(),
        noret.done(),
        purges.done(),
        call_purges.done(),
        locals.done(),
        calls.done(),
        sigs.done(),
        decs.done(),
        strings.done(),
        prints.done(),
        by_ref.done(),
        names.done(),
        facts.done(),
        notes.done(),
        holes.done(),
        crt.done(),
    ])
}
