//! Check a kernel verdict separately from the query's required dependencies.
use vect_db::queries::{Function, vir_ssa};
use vect_db::{Db, ImageInput, PageSource, high, import_slot_names, signature, structure, types};
use vect_decomp::{
    Budget, Confidence, Decompiled, DiagnosticKind, Partial, Profile, Structured, ValueKind,
    build_structure, emit_c_named,
};

pub fn structure_kernel<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    function: Function<'db>,
) -> Partial<Structured> {
    let input = high(db, img, function);
    let ssa = vir_ssa(db, img, function).as_ref().expect("fixture SSA");
    let pages = PageSource::new(db, img);
    let kernel = build_structure(
        &input.value,
        Some(ssa),
        Some(&pages),
        Budget::deterministic(Profile::Default),
    );
    let query = structure(db, img, function);
    assert_eq!(query.done, kernel.done && input.done, "{:?}", query.diagnostics);
    for diagnostic in kernel.diagnostics.iter().chain(&input.diagnostics) {
        assert!(query.diagnostics.contains(diagnostic), "lost {diagnostic:?}");
    }
    for diagnostic in &query.diagnostics {
        assert!(
            kernel.diagnostics.contains(diagnostic) || input.diagnostics.contains(diagnostic),
            "unexpected {diagnostic:?}"
        );
    }
    kernel
}

/// EAX-only fixtures never proved the hypothesized EDX:EAX return ABI. Keep
/// that query partial, and accept this one boundary only after re-emitting the
/// identical kernel inputs with a four-byte return proves supported C.
pub fn eax_abi_boundary<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    function: Function<'db>,
    query: &Partial<Decompiled>,
    context: &str,
) -> bool {
    if query.done || img.parsed(db).bits() != 32 {
        return false;
    }
    let sig = signature(db, img, function);
    if !sig.value.ret.is_some_and(|ret| {
        ret.kind == ValueKind::Int && ret.size == 8 && ret.confidence == Confidence::Hypothesis
    }) {
        return false;
    }
    let h = high(db, img, function);
    let st = structure(db, img, function);
    let ty = types(db, img, function);
    let dependencies = [
        (h.done, h.diagnostics.as_slice()),
        (st.done, st.diagnostics.as_slice()),
        (ty.done, ty.diagnostics.as_slice()),
        (sig.done, sig.diagnostics.as_slice()),
    ];
    assert!(
        dependencies.iter().all(|(done, _)| *done),
        "{context}: incomplete required dependency: {:?}\n{}",
        query.diagnostics,
        query.value.text
    );
    let imports = import_slot_names(db, img);
    let render = |signature| {
        emit_c_named(
            &h.value,
            &st.value,
            signature,
            function.entry(db),
            32,
            Some(&ty.value),
            None,
            Some(imports),
        )
    };
    let wide = render(&sig.value);
    assert_eq!(wide.text, query.value.text, "{context}: kernel/query text differs");
    assert_eq!(
        wide.diagnostics.len(),
        1,
        "{context}: extra C failures: {:?}\n{}",
        wide.diagnostics,
        wide.text
    );
    let refusal = &wide.diagnostics[0];
    assert_eq!(refusal.kind, DiagnosticKind::Refusal, "{context}: {refusal:?}");
    assert_eq!(refusal.addr, function.entry(db), "{context}: {refusal:?}");
    assert_eq!(
        refusal.message,
        "C emission: x86 wide intermediate representation is not modelled completely",
        "{context}: {refusal:?}"
    );
    for diagnostic in &query.diagnostics {
        assert!(
            wide.diagnostics.contains(diagnostic)
                || dependencies.iter().any(|(_, diagnostics)| diagnostics.contains(diagnostic)),
            "{context}: unexpected query failure {diagnostic:?}"
        );
    }
    for diagnostic in wide
        .diagnostics
        .iter()
        .chain(dependencies.iter().flat_map(|(_, diagnostics)| diagnostics.iter()))
    {
        assert!(
            query.diagnostics.contains(diagnostic),
            "{context}: lost diagnostic {diagnostic:?}"
        );
    }
    assert_eq!(
        query.value.diagnostics, query.diagnostics,
        "{context}: inconsistent query diagnostics"
    );
    let mut eax_sig = sig.value.clone();
    eax_sig.ret.as_mut().unwrap().size = 4;
    let eax = render(&eax_sig);
    assert!(
        eax.diagnostics.is_empty(),
        "{context}: four-byte EAX C is still unsupported: {:?}\n{}",
        eax.diagnostics,
        eax.text
    );
    assert_eq!(eax.text, wide.text, "{context}: narrowing ABI changed the C being checked");
    true
}

/// Ordinary cases require full C; the only exception is the checked EAX-only
/// observation above. This does not claim a recovered eight-byte return ABI.
pub fn assert_eax_c<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    function: Function<'db>,
    query: &Partial<Decompiled>,
    context: &str,
) {
    assert!(
        query.done || eax_abi_boundary(db, img, function, query, context),
        "{context}: unsupported C {:?}\n{}",
        query.diagnostics,
        query.value.text
    );
}
