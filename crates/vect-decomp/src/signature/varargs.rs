//! Win64 `va_start`: where a variadic function's home area stops being its
//! fixed parameters.
//!
//! A variadic function spills `rdx`/`r8`/`r9` into their home slots so that
//! the home area and the caller's stack arguments form one array, then takes
//! that array's address (`lea r9, [rsp+...]`) and hands it on (`vsprintf`) or
//! keeps it in memory (`va_list`). The spills and the reads through the
//! pointer are no uses of fixed parameters: they are the `...`. Counted as
//! uses, they made every variadic function "read" all four registers, and
//! callers passing a register through untouched inherited phantom parameters
//! (`luaO_tostring` → `sprintf`).
//!
//! The floor is the lowest home offset whose address leaves as a value — in an
//! argument register at a call, or as the value of a store — and that holds
//! its own register's spilled entry value (a home slot reused as a local is
//! not `...`). Home slots at or
//! above it are the variadic part. An Od function spilling its declared
//! parameters and reading them back takes no home address: no floor.
use super::*;

/// The lowest entry-relative home offset whose address escapes; `None` for a
/// function with no `va_start` shape (and on x86, which has no home area).
pub(super) fn va_floor(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
) -> Option<i64> {
    if abi.bits != 64 {
        return None;
    }
    let home = |v: ValueId| match frame.rel.get(v.index()) {
        Some(&Rel::Known(k)) if (8..40).contains(&k) => Some(k),
        _ => None,
    };
    let mut floor: Option<i64> = None;
    let mut lower = |k: i64| floor = Some(floor.map_or(k, |f| f.min(k)));
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            match op.code {
                // A home address stored as a value (`va_list ap = ...`).
                OpCode::Store => {
                    if let Some(Operand::Value(v)) = op.inputs.get(1)
                        && let Some(k) = home(*v)
                    {
                        lower(k);
                    }
                }
                // A home address in an argument register at a call.
                OpCode::Call | OpCode::CallInd => {
                    for &r in abi.int_args {
                        for v in reaching(ssa, calls, entries, bi, oi, r) {
                            if let Some(k) = home(v) {
                                lower(k);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // `va_start` takes the address of registers it spilled first: the slot
    // at the floor holds its own register's entry value. A home slot reused
    // as a local whose address escapes (`reader(L, data, &size)` with `size`
    // in rcx's home) is no `...`.
    floor.filter(|&k| spills_own_register(ssa, frame, abi, k))
}

/// Whether some store writes the entry value of the register whose home
/// slot is at `k` into that slot. Win64 callers never fill the home area:
/// without such a spill the slot holds no parameter, only what the function
/// itself put there (a local reusing it).
pub(super) fn spills_own_register(ssa: &SsaFunc, frame: &Frame, abi: &Abi, k: i64) -> bool {
    let i = (k / 8 - 1) as usize;
    let owners = [abi.int_args.get(i), abi.float_args.get(i)];
    ssa.blocks.iter().flat_map(|b| &b.ops).any(|op| {
        let (Some(Operand::Value(addr)), Some(Operand::Value(val))) =
            (op.inputs.first(), op.inputs.get(1))
        else {
            return false;
        };
        let def = ssa.values[val.index()];
        op.code == OpCode::Store
            && frame.rel.get(addr.index()) == Some(&Rel::Known(k))
            && def.origin == Origin::Entry
            && owners.iter().flatten().any(|&&r| def.location == Location::Slot(r))
    })
}
