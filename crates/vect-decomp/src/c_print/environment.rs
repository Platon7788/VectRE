//! Explicit entry machine-environment inputs. Providers describe the target
//! environment; they are not calls recovered from the analysed binary.
use super::*;
use crate::abi::{FS_BASE, GS_BASE};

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
    for var in &high.vars {
        if !p.used_vars.contains(&var.id)
            || assigned.contains(&var.id)
            || high.phi.get(var.id.index()).copied().unwrap_or(false)
        {
            continue;
        }
        let VarOrigin::LiveOut { slot } = var.origin else { continue };
        if !high.entry_values.contains(&(var.id, slot)) {
            continue;
        }
        let helper = if slot == FS_BASE.offset {
            fs = true;
            "__vect_fs_base"
        } else if slot == GS_BASE.offset {
            gs = true;
            "__vect_gs_base"
        } else {
            continue;
        };
        p.environment.insert(var.id, helper);
    }
    if fs {
        p.write("uint64_t __vect_fs_base(void);\n");
    }
    if gs {
        p.write("uint64_t __vect_gs_base(void);\n");
    }
}

pub(super) fn initialize(p: &mut Printer, var: &Var) {
    if let Some(&helper) = p.environment.get(&var.id) {
        p.write(" = ");
        p.write(helper);
        p.write("()");
    }
}
