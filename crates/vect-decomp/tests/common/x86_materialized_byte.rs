//! Authored x86 partial-register witness with controlled High materialization.

use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{Abi, Convention, HighFunc, Region, Signature, Structured};
use vect_ir::{CfgBuilder, OpCode};

pub(super) const ENTRY: u64 = 0x40_1000;
pub(super) const MEMORY: u64 = 0x2_05a0;

#[derive(Clone, Copy, Debug)]
pub(super) enum Observe {
    Al,
    Ah,
    Eax,
}

impl Observe {
    pub(super) fn store_size(self) -> u16 {
        match self {
            Self::Al | Self::Ah => 1,
            Self::Eax => 4,
        }
    }

    fn offset(self) -> u64 {
        match self {
            Self::Ah => 1,
            Self::Al | Self::Eax => 0,
        }
    }
}

/// Native void leaf: mov cl,[m]; lea eax,[ecx+1]; mov [m],al/ah/eax; ret.
pub(super) fn native(observe: Observe) -> Vec<u8> {
    let m = (MEMORY as u32).to_le_bytes();
    let mut code = vec![0x8a, 0x0d];
    code.extend_from_slice(&m);
    code.extend_from_slice(&[0x8d, 0x41, 0x01]);
    code.extend_from_slice(match observe {
        Observe::Al => &[0xa2],
        Observe::Ah => &[0x88, 0x25],
        Observe::Eax => &[0xa3],
    });
    code.extend_from_slice(&m);
    code.push(0xc3);
    code
}

fn bin(h: &mut HighFunc, code: OpCode, a: ExprId, b: ExprId, size: u16) -> ExprId {
    h.intern(ExprKind::Op { code, args: [a, b].into_iter().collect(), size })
}

fn slice(h: &mut HighFunc, e: ExprId, offset: u64, size: u16) -> ExprId {
    let off = h.intern(ExprKind::Const { value: offset, size: 1 });
    bin(h, OpCode::SubPiece, e, off, size)
}

/// Same native operations, but pin the High shape that the printer must
/// handle even if a small lifted example happens to inline its entire RHS.
/// The captured Load is defined once, at MOV CL. A projected expression may
/// reuse that byte snapshot, but must not fetch [m] a second time.
pub(super) fn materialized(observe: Observe) -> (HighFunc, Structured, Signature) {
    let mut high = HighFunc::empty();
    let original_ecx = high.intern_var(
        "ecx_in".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 8 },
    );
    high.entry_values.push((original_ecx, 8));
    let old = high.intern(ExprKind::Var(original_ecx));
    let mem = high.intern(ExprKind::Const { value: MEMORY, size: 4 });
    let load = high.intern(ExprKind::Load { addr: mem, size: 1, class: AliasClass::Unknown });
    let snapshot =
        high.intern_var("byte_at_entry".into(), TypeHint::Unknown { size: 1 }, VarOrigin::Scratch);
    let sampled = high.intern(ExprKind::Var(snapshot));

    let preserved = slice(&mut high, old, 1, 7);
    let ecx_write = bin(&mut high, OpCode::Piece, preserved, sampled, 8);
    let ecx = high.intern_var(
        "materialized_ecx".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 8 },
    );
    let ecx_use = high.intern(ExprKind::Var(ecx));
    let dword = slice(&mut high, ecx_use, 0, 4);
    let one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let sum = bin(&mut high, OpCode::IntAdd, dword, one, 4);

    // High's GPR backing cell is eight bytes; EAX's physical result is four.
    // The top half of its backing cell has no native reader in this leaf.
    let phantom_high_half = high.intern(ExprKind::Const { value: 0, size: 4 });
    let eax_write = bin(&mut high, OpCode::Piece, phantom_high_half, sum, 8);
    let eax = high.intern_var(
        "materialized_eax".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let eax_use = high.intern(ExprKind::Var(eax));
    let val = slice(&mut high, eax_use, observe.offset(), observe.store_size());

    let end = ENTRY + native(observe).len() as u64;
    let block = CfgBuilder::new(ENTRY).add_block(ENTRY, end);
    high.entry = Some(block);
    high.blocks.push(HighBlock {
        id: block,
        start: ENTRY,
        end,
        preds: vec![],
        succs: vec![],
        stmts: vec![
            Stmt::Assign { dst: snapshot, src: load, addr: ENTRY },
            Stmt::Assign { dst: ecx, src: ecx_write, addr: ENTRY },
            Stmt::Assign { dst: eax, src: eax_write, addr: ENTRY + 6 },
            Stmt::Store {
                addr: mem,
                val,
                size: observe.store_size(),
                class: AliasClass::Unknown,
                addr_insn: ENTRY + 9,
            },
            Stmt::Return { val: None, addr: end - 1 },
        ],
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));

    // Explicit, not inferred: EAX is not an implicit reader in any case.
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.convention = Convention::Cdecl;
    (high, st, sig)
}
