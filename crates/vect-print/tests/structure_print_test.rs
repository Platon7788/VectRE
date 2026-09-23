//! Формат `structure` — по значению, собранному руками.
//!
//! Печать проверяется здесь, а не на образе: значение можно собрать таким,
//! чтобы в нём встретился золотой `If` спека, и тест не зависит от корпуса.
//! Что CLI и MCP печатают эти же байты на настоящем образе, проверяет
//! `mirror_test` в `vect-mcp`. Слова `if`/`while`/`switch` — узлы дерева,
//! не компилируемый C.

use vect_decomp::high::{ExprKind, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{Diagnostic, DiagnosticKind, Partial, Region, Structured};

fn a_if() -> (HighFunc, Structured) {
    let mut h = HighFunc::empty();
    let v0 = h.intern_var("v0".to_owned(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let v2 = h.intern_var("v2".to_owned(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let e0 = h.intern(ExprKind::Var(v0));
    let e1 = h.intern(ExprKind::Var(v1));
    let e2 = h.intern(ExprKind::Var(v2));
    let mut st = Structured::empty();
    let then = st.intern(Region::Return { val: Some(e1) });
    let els = st.intern(Region::Return { val: Some(e2) });
    let root = st.intern(Region::If { cond: e0, then, els: Some(els) });
    st.root = Some(root);
    (h, st)
}

#[test]
fn an_if_prints_the_spec_gold_tree_not_c() {
    let (h, st) = a_if();
    let text = vect_print::structure("a.exe", 64, 0x1_4000_1000, &Partial::complete(st), &h);
    assert_eq!(
        text,
        "a.exe: 64-bit, structure of 0x140001000 (complete)\n\
         \x20 if v0\n\
         \x20   then: return v1\n\
         \x20   else: return v2\n\
         \x20 diagnostics: none\n"
    );
    assert!(!text.contains('{'), "{text}");
    assert!(!text.contains('}'), "{text}");
    assert!(!text.contains("int "), "{text}");
}

#[test]
fn a_refusal_is_partial_and_names_the_reason() {
    let s = Partial::partial(
        Structured::empty(),
        Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: 0x1_4000_1000,
            message: "функция поднята не целиком".to_owned(),
        },
    );
    let text = vect_print::structure("a.exe", 64, 0x1_4000_1000, &s, &HighFunc::empty());
    assert!(text.starts_with("a.exe: 64-bit, structure of 0x140001000 (partial)\n"), "{text}");
    assert!(text.contains("  diagnostics: 1\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
    assert!(!text.contains("  if "), "{text}");
}

/// Цепочка из `n` блоков: `v0 = k; goto next`, последний — `return`
/// (как `block_chain` в `vect-decomp/tests/hardening_test.rs`).
fn block_chain(n: usize) -> HighFunc {
    use vect_decomp::high::{HighBlock, Stmt};
    use vect_ir::BlockId;
    let mut h = HighFunc::empty();
    let v = h.intern_var("v0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let mut ids = Vec::with_capacity(n);
    let mut id = BlockId::after([]);
    for _ in 0..n {
        ids.push(id);
        id = id.next();
    }
    h.entry = Some(ids[0]);
    for (i, &id) in ids.iter().enumerate() {
        let start = 0x10_0000 + 0x10 * i as u64;
        let k = h.intern(ExprKind::Const { value: i as u64, size: 8 });
        let mut stmts = vec![Stmt::Assign { dst: v, src: k, addr: start }];
        let succs = if i + 1 < n {
            stmts.push(Stmt::Branch {
                cond: None,
                taken: ids[i + 1],
                fall: None,
                leave: None,
                addr: start + 8,
            });
            vec![ids[i + 1]]
        } else {
            stmts.push(Stmt::Return { val: None, addr: start + 8 });
            vec![]
        };
        let preds = if i > 0 { vec![ids[i - 1]] } else { vec![] };
        h.blocks.push(HighBlock { id, start, end: start + 0x10, succs, preds, stmts });
    }
    h
}

fn chain_text(n: usize) -> String {
    let h = block_chain(n);
    let s = vect_decomp::build_structure(
        &h,
        None,
        None,
        vect_decomp::Budget::deterministic(vect_decomp::Profile::Default),
    );
    assert!(s.done, "the chain structures fully");
    vect_print::structure("a.exe", 64, 0x10_0000, &s, &h)
}

/// Печать короткой цепочки — эталон формы: строка на блок, без `…`.
#[test]
fn a_short_block_chain_prints_one_line_per_block() {
    let text = chain_text(4);
    assert_eq!(
        text,
        "a.exe: 64-bit, structure of 0x100000 (complete)\n\
         \x20 v0 = 0:8\n\
         \x20 v0 = 1:8\n\
         \x20 v0 = 2:8\n\
         \x20 v0 = 3:8\n\
         \x20 return\n\
         \x20 diagnostics: none\n"
    );
}

/// DEC-3 в печати: цепочка `Seq[leaf, Seq[…]]` в 20 000 блоков печатается
/// целиком на малом стеке — хвост `Seq` идёт в том же кадре, не рекурсией и
/// не обрезкой по [`vect_print::MAX_PRINT_DEPTH`].
#[test]
fn a_very_long_block_chain_prints_fully_on_a_small_stack() {
    const N: usize = 20_000;
    let text = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| chain_text(N))
        .expect("spawn")
        .join()
        .expect("no stack overflow on the small stack");
    assert!(!text.contains('…'), "no elided tail");
    assert!(text.contains(&format!("  v0 = {}:8\n  return\n", N - 1)), "the tail is printed");
    assert_eq!(text.lines().filter(|l| l.starts_with("  v0 = ")).count(), N);
}
