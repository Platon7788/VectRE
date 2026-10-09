//! CS-0 (VERIFY-1, VECT-F06): отказ подъёма в диагностике назван по адресу
//! **своей** инструкции и каждый — не вход функции и не первый из N.
//!
//! clmods `0x6D9E6530` (KSA RC4) — восемь `packuswb xmm0, xmm0`
//! (`66 0F 67 C0`), а `decompile`/`frame`/`signature` показывали один отказ
//! по адресу входа. Здесь та же форма в синтетическом образе: N `packuswb`
//! подряд за прологом.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::queries::{Function, functions};
use vect_db::{REFUSALS_SHOWN, decompile, frame, high, open, signature, structure, types};
use vect_decomp::{Diagnostic, DiagnosticKind};

const PACKUSWB: [u8; 4] = [0x66, 0x0F, 0x67, 0xC0];

/// `push ebp; mov ebp, esp; packuswb ×n; pop ebp; ret` и адреса `packuswb`.
fn image(n: usize) -> (Vec<u8>, u64, Vec<u64>) {
    let mut text = vec![0x55, 0x89, 0xE5];
    let base = pe_fixture::PREFERRED_BASE_32 + u64::from(pe_fixture::TEXT_RVA);
    let mut at = Vec::new();
    for _ in 0..n {
        at.push(base + text.len() as u64);
        text.extend_from_slice(&PACKUSWB);
    }
    text.extend_from_slice(&[0x5D, 0xC3]);
    (pe_fixture::x86().with_text(text).build(), base, at)
}

fn refusals(d: &[Diagnostic]) -> Vec<(u64, String)> {
    d.iter()
        .filter(|d| d.kind == DiagnosticKind::Refusal)
        .map(|d| (d.addr, d.message.clone()))
        .collect()
}

#[test]
fn every_refusal_is_named_at_its_instruction() {
    let (pe, entry, at) = image(8);
    let (db, img) = open(&pe).unwrap();
    assert!(functions(&db, img).contains(&entry));
    let f = Function::new(&db, entry);
    let answers = [
        ("decompile", decompile(&db, img, f).done, refusals(&decompile(&db, img, f).diagnostics)),
        ("high", high(&db, img, f).done, refusals(&high(&db, img, f).diagnostics)),
        ("structure", structure(&db, img, f).done, refusals(&structure(&db, img, f).diagnostics)),
        ("types", types(&db, img, f).done, refusals(&types(&db, img, f).diagnostics)),
        ("frame", frame(&db, img, f).done, refusals(&frame(&db, img, f).diagnostics)),
        ("signature", signature(&db, img, f).done, refusals(&signature(&db, img, f).diagnostics)),
    ];
    for (name, done, got) in answers {
        assert!(!done, "{name}: refused lift is never complete");
        let addrs: Vec<u64> = got.iter().map(|r| r.0).collect();
        assert_eq!(addrs, at, "{name}: one refusal per packuswb, at its own address: {got:?}");
        assert!(
            got.iter().all(|r| r.1.to_lowercase().contains("packuswb")),
            "{name}: the message names the instruction: {got:?}"
        );
    }
}

#[test]
fn many_refusals_are_capped_with_an_honest_remainder() {
    let n = REFUSALS_SHOWN + 5;
    let (pe, entry, at) = image(n);
    let (db, img) = open(&pe).unwrap();
    let f = Function::new(&db, entry);
    let got = refusals(&decompile(&db, img, f).diagnostics);
    assert_eq!(got.len(), REFUSALS_SHOWN + 1, "{got:?}");
    let shown: Vec<u64> = got[..REFUSALS_SHOWN].iter().map(|r| r.0).collect();
    assert_eq!(shown, at[..REFUSALS_SHOWN]);
    let last = &got[REFUSALS_SHOWN];
    assert_eq!(last.0, entry);
    assert!(last.1.contains(&format!("и ещё 5 отказов подъёма (всего {n})")), "{last:?}");
}
