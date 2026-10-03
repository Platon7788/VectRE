//! LST-2: перекрёстные ссылки над `proc` функции, как у IDA: места вызовов
//! (`CODE XREF: main+1A↑p` — по `vect_db::call_sites` вызывающих, не только
//! их имя), ссылки как на данные (`DATA XREF: .rdata:X↑o` — указатель на
//! функцию, `push offset sub_X`), затем `CALL:` — кого зовёт она. Предел
//! строк — настройка «Листинг», у последней показанной ` ...`; каждая строка
//! ведёт к своему месту.

use egui_listing::Line;
use vect_db::queries::Function;
use vect_db::{CallGraph, call_sites};

use super::super::Opened;
use crate::data_items::{DataIndex, ItemComment, XrefRef, xref_comments};
use crate::line_build;

/// Строки `CODE XREF` / `DATA XREF` к началу функции `addr` и `CALL:` её
/// вызываемых — не больше `cap` каждых.
pub(super) fn header_xrefs(
    slot: &Opened,
    addr: u64,
    segment: &str,
    graph: &CallGraph,
    data: &DataIndex<'_>,
    cap: usize,
) -> Vec<Line> {
    // Места вызовов: вызывающие по возрастанию, места в каждом — тоже;
    // хватает `cap + 1` (есть ли ещё — для ` ...`): у `memset` тысячи
    // вызывающих, и разбирать их все ради восьми строк незачем.
    let mut code: Vec<XrefRef> = Vec::new();
    for &caller in graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]) {
        if code.len() > cap {
            break;
        }
        let sites = call_sites(&slot.db, slot.img, Function::new(&slot.db, caller));
        let i = sites.partition_point(|&(_, t)| t < addr);
        let before = code.len();
        code.extend(sites[i..].iter().take_while(|&&(_, t)| t == addr).map(|&(site, _)| XrefRef {
            from: site,
            place: data.code_place(site),
            kind: 'p',
        }));
        if code.len() == before {
            // Вызов есть по графу, а места нет (не должно быть: граф из тех
            // же `call`) — хотя бы начало вызывающей.
            code.push(XrefRef { from: caller, place: data.code_place(caller), kind: 'p' });
        }
    }
    let refs = data.data_xrefs(addr);
    let mut out: Vec<Line> = xref_comments(addr, &code, &refs, cap)
        .iter()
        .map(|c| line_build::linked_meta(addr, segment, c))
        .collect();
    // `CALL:` — кого зовёт эта функция; суффикс `o` — «наружу».
    if let Some(callees) = graph.callees.get(&addr) {
        let shown = callees.len().min(cap);
        for (i, &callee) in callees.iter().take(shown).enumerate() {
            let dir = if callee < addr { '\u{2191}' } else { '\u{2193}' };
            let more = if i + 1 == shown && callees.len() > shown { " ..." } else { "" };
            let text = format!("CALL:      {} {dir}o{more}", data.code_place(callee));
            let c = ItemComment { text, link: Some(callee) };
            out.push(line_build::linked_meta(addr, segment, &c));
        }
    }
    out
}
