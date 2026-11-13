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
//! argument register at a call, or as the value of a store. Home slots at or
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
    floor
}
