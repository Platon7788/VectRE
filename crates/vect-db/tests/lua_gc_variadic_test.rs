//! Compiled Lua x86 mixes variadic calls with one caller cleanup shared by
//! several calls. Individual call arity must come from its own arguments.

mod common;

use common::corpus::corpus_dir;
use vect_db::queries::Function;
use vect_db::{CacheState, PdbStatus, cache_status, high, open_with_pdb, pdb_status};
use vect_decomp::ValueKind;
use vect_decomp::high::{
    CallResult, CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint,
};
use vect_ir::OpCode;
use vect_types::{CallConv, TypeStore};

const LUA_GC: u64 = 0x1580;
const OPT_INTEGER: u64 = 0x3db0;
const COLLECT: u64 = 0x5440;
const PMAIN: u64 = 0x22f70;

// Published Lua x86 /O2 PE; exact call RVAs and arity verified against its
// x86 pushes, not reverse-derived by dividing ADD ESP's aggregate by four.
const COLLECT_GC: &[(u64, usize)] = &[
    (0x5478, 2),
    (0x5482, 2),
    (0x54d8, 3),
    (0x550b, 3),
    (0x5533, 2),
    (0x555b, 4),
    (0x559c, 5),
    (0x55b5, 2),
];
const PMAIN_GC: &[(u64, usize)] = &[(0x2325b, 2), (0x23267, 4)];
const OPTIONAL_PRODUCERS: &[(u64, &[u64])] = &[
    (0x54d8, &[0x54d0]),
    (0x550b, &[0x5503]),
    (0x555b, &[0x5544, 0x5552]),
    (0x559c, &[0x5576, 0x5584, 0x5592]),
];

fn gc_arities(high: &HighFunc, base: u64) -> Vec<(u64, usize)> {
    let target = base + LUA_GC;
    let mut calls: Vec<_> = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(callee), addr, args, .. }
                if *callee == target =>
            {
                Some((addr.checked_sub(base).expect("call lies in the fixture"), args.len()))
            }
            _ => None,
        })
        .collect();
    calls.sort_unstable();
    calls
}

fn gc_call(high: &HighFunc, base: u64, rva: u64) -> (&HighBlock, usize, &[ExprId]) {
    let at = base + rva;
    let target = base + LUA_GC;
    high.blocks
        .iter()
        .find_map(|block| {
            block.stmts.iter().enumerate().find_map(|(i, s)| match s {
                Stmt::Call { target: CallTarget::Direct(callee), addr, args, .. }
                    if *callee == target && *addr == at =>
                {
                    Some((block, i, args.as_slice()))
                }
                _ => None,
            })
        })
        .unwrap_or_else(|| panic!("missing lua_gc call at RVA {rva:#x}"))
}

fn bytes(high: &HighFunc, id: ExprId) -> u16 {
    match high.expr(id) {
        ExprKind::Const { size, .. } | ExprKind::Op { size, .. } | ExprKind::Load { size, .. } => {
            *size
        }
        ExprKind::Var(v) => match high.vars[v.index()].hint {
            TypeHint::Unsigned { size }
            | TypeHint::Signed { size }
            | TypeHint::Pointer { size }
            | TypeHint::Unknown { size } => size,
        },
    }
}

/// Follow a copy or low-half projection to the nearest actual definition in
/// the same block. In x86 the optional int is EAX from luaL_optinteger's
/// EDX:EAX result; a constant or an unrelated call result never passes.
fn reads_opt_integer(
    high: &HighFunc,
    block: &HighBlock,
    mut before: usize,
    mut expr: ExprId,
    at: u64,
    target: u64,
) -> bool {
    for _ in 0..24 {
        if bytes(high, expr) < 4 {
            return false;
        }
        match high.expr(expr) {
            ExprKind::Var(v) => {
                let Some((index, def)) = block.stmts[..before].iter().enumerate().rev().find(|(_, s)| {
                    matches!(s, Stmt::Assign { dst, .. } | Stmt::Call { ret: Some(dst), .. } if dst == v)
                }) else { return false };
                match def {
                    Stmt::Assign { src, .. } => {
                        expr = *src;
                        before = index;
                    }
                    Stmt::Call { target: CallTarget::Direct(callee), addr, .. } => {
                        return *callee == target && *addr == at;
                    }
                    _ => return false,
                }
            }
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                let [value, offset] = args.as_slice() else { return false };
                if !matches!(high.expr(*offset), ExprKind::Const { value: 0, .. }) {
                    return false;
                }
                expr = *value;
            }
            ExprKind::Op { code: OpCode::Piece, args, .. } => {
                let [_, low] = args.as_slice() else { return false };
                expr = *low;
            }
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt, args, ..
            } => {
                let [value] = args.as_slice() else { return false };
                expr = *value;
            }
            _ => return false,
        }
    }
    false
}

#[test]
fn lua_x86_o2_variadic_gc_keeps_per_call_arity_and_genuine_optional_values() {
    let exe = corpus_dir().join("build/lua-x86-O2.exe");
    let image = std::fs::read(&exe).expect("tracked Lua x86/O2 PE fixture");
    let pdb = vect_db::sidecar_pdb(&exe).expect("tracked Lua x86/O2 PDB fixture");
    // The test uses only an in-memory Salsa database, with no CAS or journal.
    let (db, img) = open_with_pdb(&image, Some(&pdb)).expect("open the immutable fixture");
    assert!(matches!(pdb_status(&db, img), PdbStatus::Accepted));
    assert!(matches!(cache_status(&db).state, CacheState::Off));
    let base = img.parsed(&db).base();
    let symbols = vect_symbols::pdb_functions(&pdb, 0).expect("read verified PDB symbols");
    for (name, rva) in [
        ("lua_gc", LUA_GC),
        ("luaL_optinteger", OPT_INTEGER),
        ("luaB_collectgarbage", COLLECT),
        ("pmain", PMAIN),
    ] {
        assert!(
            symbols.iter().any(|f| f.name.trim_start_matches('_') == name && f.addr == rva),
            "expected {name} at RVA {rva:#x}"
        );
    }
    let types = TypeStore::from_pdb(&pdb).expect("read verified PDB prototypes");
    let gc = types.prototype_at(LUA_GC.try_into().unwrap()).expect("lua_gc PDB prototype");
    assert!(gc.variadic, "{gc:?}");
    assert_eq!((gc.convention, gc.params.len()), (CallConv::NearC, 2));

    let collect = high(&db, img, Function::new(&db, base + COLLECT));
    let pmain = high(&db, img, Function::new(&db, base + PMAIN));
    assert_eq!(
        [gc_arities(&collect.value, base), gc_arities(&pmain.value, base)],
        [COLLECT_GC.to_vec(), PMAIN_GC.to_vec()],
        "High must use each call's own arity, not the callee's maximum inferred arity or shared cleanup",
    );

    for (caller, sites) in [(collect, COLLECT_GC), (pmain, PMAIN_GC)] {
        for &(rva, _) in sites {
            let at = base + rva;
            assert!(
                !caller
                    .diagnostics
                    .iter()
                    .any(|d| d.addr == at && d.kind == vect_decomp::DiagnosticKind::UndefinedRead),
                "the actual arguments must be defined at RVA {rva:#x}: {:?}",
                caller.diagnostics
            );
            let desc = caller
                .value
                .call_types
                .iter()
                .find(|d| d.addr == at)
                .expect("a typed lua_gc call in High");
            assert_eq!(desc.ret, CallResult::Value(ValueKind::Int, 4), "RVA {rva:#x}");
            let pass = desc.passing;
            assert_eq!(
                (pass.purge, pass.ecx_edx, pass.eax, pass.vector, desc.doubles),
                (0, 0, false, false, 0),
                "x86 cdecl integer stack arguments at RVA {rva:#x}"
            );
        }
    }
    for &(rva, sources) in OPTIONAL_PRODUCERS {
        let (block, stmt, args) = gc_call(&collect.value, base, rva);
        assert_eq!(args.len(), 2 + sources.len());
        for (index, (&arg, &producer)) in args[2..].iter().zip(sources).enumerate() {
            assert!(
                reads_opt_integer(
                    &collect.value,
                    block,
                    stmt,
                    arg,
                    base + producer,
                    base + OPT_INTEGER
                ),
                "optional arg {index} at RVA {rva:#x} must come from caller's luaL_optinteger at {producer:#x}: {:?}",
                collect.value.expr(arg)
            );
        }
    }
    let (_, _, args) = gc_call(&pmain.value, base, 0x23267);
    assert!(
        args[2..]
            .iter()
            .all(|arg| matches!(pmain.value.expr(*arg), ExprKind::Const { value: 0, .. })),
        "pmain's two actual optional values are zero, unlike missing optional slots"
    );
}
