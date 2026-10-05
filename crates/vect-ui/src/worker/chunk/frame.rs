//! LST-2: имена кадра для чанка — операнды стека инструкций чанка
//! (`vect_db::frame_refs` функций окна) и определения переменных в
//! заголовке функции.

use std::collections::BTreeMap;

use egui_listing::Line;
use vect_db::queries::Function;
use vect_db::{FrameOperand, frame_refs, local_signature, signature};
use vect_decomp::signature::{Confidence, ParamLoc};

use super::super::Opened;
use crate::line_build;

/// Операнды стека с именем кадра для инструкций `[start, end)` функций
/// `funcs` (их CFG рисует чанк). Кадр — запрос по функции, L1: считается раз
/// на функцию, дальше из мемо. Инструкция, которую две функции называют
/// по-разному (общий хвост с разным SP), имени не получает.
pub(in crate::worker) fn frame_operands(
    slot: &Opened,
    funcs: &[u64],
    start: u64,
    end: u64,
) -> BTreeMap<u64, FrameOperand> {
    let mut out: BTreeMap<u64, Option<FrameOperand>> = BTreeMap::new();
    for &f in funcs {
        let refs = frame_refs(&slot.db, slot.img, Function::new(&slot.db, f));
        let i = refs.ops.partition_point(|o| o.addr < start);
        for op in refs.ops[i..].iter().take_while(|o| o.addr < end) {
            let named = refs.operand(op.addr);
            out.entry(op.addr)
                .and_modify(|seen| {
                    if *seen != named {
                        *seen = None;
                    }
                })
                .or_insert(named);
        }
    }
    out.into_iter().filter_map(|(a, op)| Some((a, op?))).collect()
}

/// Строки определений переменных кадра под `proc`, как у IDA: `var_8 =
/// dword ptr -8`; аргумент, который сигнатура знает стековым параметром,
/// — с комментарием `param N`.
pub(super) fn frame_definitions(slot: &Opened, addr: u64, segment: &str) -> Vec<Line> {
    let f = Function::new(&slot.db, addr);
    let refs = frame_refs(&slot.db, slot.img, f);
    if refs.vars.is_empty() {
        return Vec::new();
    }
    // MEM-1a: как у заголовка — полная сигнатура, только если прогрета.
    let sig = if slot.sig_ready.contains(addr) {
        signature(&slot.db, slot.img, f)
    } else {
        local_signature(&slot.db, slot.img, f)
    };
    let param_at = |offset: i64| {
        sig.value.params.iter().find(|p| {
            matches!(p.loc, ParamLoc::Stack { offset: o } if o == offset)
                && matches!(p.confidence, Confidence::Confirmed | Confidence::Hypothesis)
        })
    };
    refs.vars
        .iter()
        .filter_map(|v| {
            let name = refs.name_of(v.offset)?;
            let def = refs.definition(v)?;
            let note = param_at(v.offset).map(|p| format!("param {}", p.index + 1));
            Some(line_build::frame_definition(addr, segment, &name, &def, note.as_deref()))
        })
        .collect()
}
