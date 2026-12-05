//! Explicit entry machine-environment inputs. Providers describe the target
//! environment; they are not calls recovered from the analysed binary.
//!
//! CS-0 (C-01): a register read at entry is an input of the function, not an
//! uninitialised C local. Its variable is declared with the provider
//! `__vect_entry_<reg>()` — the caller's value of a callee-saved register
//! (`ebx`, `rsi`, …) or a register the ABI leaves undefined (`eax` of a
//! `cdecl` function, a flag). The direction flag is the one input the ABI
//! fixes: `DF = 0` on entry. Segment bases keep `__vect_fs_base()` /
//! `__vect_gs_base()`; the return-address slot — `__vect_return_address()`.
use super::*;
use crate::abi::{DF, FS_BASE, GS_BASE};

/// Initialiser of an entry input variable.
#[derive(Clone)]
pub(super) enum EntryInit {
    /// `= helper()` — segment base; declared `uint64_t helper(void)`.
    Segment(&'static str),
    /// `= (T)__vect_entry_<reg>()`.
    Register(String),
    /// `= 0` — the ABI fixes the value (DF).
    AbiZero,
}

/// Flag slots of the lifter's register file (`regfile::FLAGS_BASE` = 128).
const FLAG_NAMES: [(u64, &str); 10] = [
    (128, "cf"),
    (129, "pf"),
    (130, "af"),
    (131, "zf"),
    (132, "sf"),
    (133, "of"),
    (134, "df"),
    (224, "c0"),
    (225, "c2"),
    (226, "c3"),
];

/// C name of a register slot for the provider: `eax`, `xmm0`, `zf`.
fn reg_name(abi: &Abi, slot: u64) -> String {
    let named = [8u16, 16].iter().find_map(|&size| {
        abi.name(Varnode { space: vect_ir::Space::Register, offset: slot, size })
    });
    match named {
        Some(n) => n.to_owned(),
        None => FLAG_NAMES
            .iter()
            .find(|&&(s, _)| s == slot)
            .map_or_else(|| format!("slot{slot}"), |&(_, n)| n.to_owned()),
    }
}

/// The function that gives register `slot` as it was on entry.
pub(super) fn provider(abi: &Abi, slot: u64) -> String {
    format!("__vect_entry_{}", reg_name(abi, slot))
}

pub(super) fn declare(p: &mut Printer, high: &HighFunc) {
    let mut assigned = HashSet::new();
    for block in &high.blocks {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Assign { dst, .. } | Stmt::Call { ret: Some(dst), .. } => {
                    assigned.insert(*dst);
                }
                _ => {}
            }
        }
    }
    let mut fs = false;
    let mut gs = false;
    // Provider → its declaration, in first-use order.
    let mut providers: Vec<(String, String)> = Vec::new();
    for var in &high.vars {
        if !p.used_vars.contains(&var.id) {
            continue;
        }
        let VarOrigin::LiveOut { slot } = var.origin else { continue };
        if !high.entry_values.contains(&(var.id, slot)) || high.is_stack_var(var.id, &p.abi) {
            continue;
        }
        let phi = high.phi.get(var.id.index()).copied().unwrap_or(false);
        let init = if slot == FS_BASE.offset || slot == GS_BASE.offset {
            if assigned.contains(&var.id) || phi {
                continue;
            }
            if slot == FS_BASE.offset {
                fs = true;
                EntryInit::Segment("__vect_fs_base")
            } else {
                gs = true;
                EntryInit::Segment("__vect_gs_base")
            }
        } else if slot == DF.offset {
            EntryInit::AbiZero
        } else {
            let name = provider(&p.abi, slot);
            if !providers.iter().any(|(n, _)| *n == name) {
                let ty = if (128..144).contains(&slot) {
                    "uint8_t"
                } else if slot >= 256 || crate::abi::is_x87_slot(slot) {
                    "uint64_t"
                } else {
                    tname(&p.abi, false, p.abi.ptr)
                };
                providers.push((name.clone(), format!("{ty} {name}(void);\n")));
            }
            EntryInit::Register(name)
        };
        p.environment.insert(var.id, init);
    }
    if fs {
        p.write("uint64_t __vect_fs_base(void);\n");
    }
    if gs {
        p.write("uint64_t __vect_gs_base(void);\n");
    }
    for (_, decl) in providers {
        p.write(&decl);
    }
    if p.frame.slots.contains_key(&0) {
        p.write("uint64_t ");
        p.write(super::frame_slots::RETURN_ADDRESS);
        p.write("(void);\n");
    }
}

pub(super) fn initialize(p: &mut Printer, var: &Var) {
    let Some(init) = p.environment.get(&var.id).cloned() else { return };
    match init {
        EntryInit::Segment(helper) => {
            p.write(" = ");
            p.write(helper);
            p.write("()");
        }
        EntryInit::Register(helper) => {
            let ty = c_type(var.hint, &p.abi);
            p.write(" = (");
            p.write(&ty);
            p.write(")");
            p.write(&helper);
            p.write("()");
        }
        EntryInit::AbiZero => p.write(" = 0 /* DF = 0 on entry (ABI) */"),
    }
}
