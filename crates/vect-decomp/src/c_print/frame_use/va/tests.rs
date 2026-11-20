use super::*;
use crate::high::HighBlock;
use smallvec::smallvec;

/// x86 High by hand: the entry block reads `[entry+8]`, hands `&[entry+8]`
/// to a call and returns; a block the entry does not reach (an SEH handler)
/// hands the same address on and jumps into the entry block. With `live`
/// false the entry block's call is left out: the handler's is the only one.
fn shape(live: bool) -> (HighFunc, usize) {
    let mut h = HighFunc::empty();
    let sp = h.intern_var("sp".into(), TypeHint::Pointer { size: 4 }, VarOrigin::Scratch);
    h.stack = vec![(sp, Some(0))];
    let x = h.intern_var("x".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    let sp = h.intern(ExprKind::Var(sp));
    let eight = h.intern(ExprKind::Const { value: 8, size: 4 });
    let addr = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![sp, eight], size: 4 });
    let class = AliasClass::Frame { offset: 8 };
    let read = h.intern(ExprKind::Load { addr, size: 4, class });
    let call = |at| Stmt::Call {
        target: CallTarget::Direct(0x40_2000),
        args: vec![addr],
        ret: None,
        addr: at,
    };
    let body = BlockId::after([]);
    let handler = body.next();
    let mut stmts = vec![Stmt::Assign { dst: x, src: read, addr: 0x40_1000 }];
    if live {
        stmts.push(call(0x40_1004));
    }
    stmts.push(Stmt::Return { val: None, addr: 0x40_1008 });
    let block =
        |id, succs, stmts| HighBlock { id, start: 0, end: 0, succs, preds: Vec::new(), stmts };
    let jump = Stmt::Branch { cond: None, taken: body, fall: None, leave: None, addr: 0x40_1014 };
    h.blocks = vec![
        block(body, Vec::new(), stmts),
        block(handler, vec![body], vec![call(0x40_1010), jump]),
    ];
    h.entry = Some(body);
    (h, 0)
}

/// A site in a block the entry does not reach still puts what follows it
/// after the escape: the handler jumps back into the entry block, so the
/// entry block's read may run after the handler's call — no named evidence,
/// though the entry block's own call comes after the read.
#[test]
fn a_site_the_entry_does_not_reach_puts_its_successors_after_it() {
    let (h, read) = shape(true);
    let abi = Abi::for_bits(32);
    let sig = Signature::bottom(&abi);
    let sites = Sites::new(&h, &abi, 8, &Escaped::default(), &HashMap::new());
    assert!(sites.any());
    assert!(sites.after[0]);
    assert!(!sites.before(0, read));
    assert_eq!(named_end(&h, &abi, &sig, &[], 8, &Escaped::default(), &HashMap::new()), 4);
}

/// The handler's site the only one: no site the entry reaches, so nothing
/// counts as read before the escape — the escape is still there, and the
/// evidence stays at the return address (the refusal side).
#[test]
fn only_a_site_the_entry_does_not_reach_leaves_no_evidence() {
    let (h, read) = shape(false);
    let abi = Abi::for_bits(32);
    let sig = Signature::bottom(&abi);
    let sites = Sites::new(&h, &abi, 8, &Escaped::default(), &HashMap::new());
    assert!(!sites.any());
    assert!(!sites.before(0, read));
    assert_eq!(named_end(&h, &abi, &sig, &[], 8, &Escaped::default(), &HashMap::new()), 4);
}
