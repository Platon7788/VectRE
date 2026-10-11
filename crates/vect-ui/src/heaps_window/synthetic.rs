//! Синтетический ответ обхода куч — для тестов и снимков (`test-harness`):
//! у корпуса снимков минидампа нет, а типы rdex `#[non_exhaustive]`, так
//! что ответ собирается из JSON (фича `rdex/serde`) в той же форме, что
//! отдаёт обход: кучи, сегменты, блоки трёх состояний, CRT debug, зазоры,
//! отказы кучи и мира. Окно рисует его настоящим кодом.

use rdex::facts::DumpHeaps;
use serde_json::{Value, json};

/// `n` блоков по 0x40 байт в первой куче (с базы `base + 0x1000`):
/// каждый третий свободен, каждый седьмой — внутренний, у каждого
/// пятого занятого — заголовок CRT debug. Вторая куча найдена сканом
/// (не в списке) и отказала на нулях; у 32-битного мира — отказ списка.
#[must_use]
pub(crate) fn heaps(base: u64, n: u64) -> DumpHeaps {
    let first = base + 0x1000;
    let mut blocks: Vec<Value> = Vec::new();
    let mut crt: Vec<Value> = Vec::new();
    for i in 0..n {
        let address = first + 0x40 * i;
        let user = address + 0x10;
        let (state, user_address, user_size) = if i % 7 == 6 {
            (json!({ "Internal": "Allocator" }), Value::Null, Value::Null)
        } else if i % 3 == 2 {
            (json!("Free"), json!(user), json!(0x20))
        } else {
            (json!("Busy"), json!(user), json!(0x18 + (i % 4) * 4))
        };
        if state == json!("Busy") && i % 5 == 0 {
            crt.push(json!({
                "block": address, "user_address": user + 0x20, "user_size": 8,
                "block_use": "Normal", "subtype": 0, "request": 1000 + i, "line": 42,
            }));
        }
        blocks.push(json!({
            "address": address, "user_address": user_address, "user_size": user_size,
            "block_size": 0x40, "state": state,
            "origin": if i % 2 == 0 { json!({ "Backend": { "segment": 0 } }) }
                      else { json!({ "Lfh": { "subsegment": first } }) },
            "proof": if i % 2 == 0 { "HeaderChecksum" } else { "LfhBitmap" },
        }));
    }
    let end = first + 0x40 * n;
    let second = base + 0x40_0000;
    let wire = json!({
        "heaps": [
            {
                "base": base, "width": "Bits64", "kind": "Nt", "front_end": "Lfh",
                "discovery": "HeapList", "layout": null,
                "segments": [{ "base": base, "first_block": first, "end": end + 0x2000 }],
                "blocks": blocks,
                "gaps": [
                    { "start": base, "end": first, "kind": "SegmentHeader" },
                    { "start": end, "end": end + 0x1000, "kind": "Uncommitted" },
                    { "start": end + 0x1000, "end": end + 0x2000,
                      "kind": { "Unwalkable": "BlockSizeZero" } },
                ],
                "refusals": [],
                "crt_debug_blocks": crt,
            },
            {
                "base": second, "width": "Bits64", "kind": "Unknown",
                "front_end": "NotApplicable", "discovery": "SignatureScan", "layout": null,
                "segments": [], "blocks": [], "gaps": [],
                "refusals": [{ "at": second, "reason": "ZeroFilled" }],
                "crt_debug_blocks": [],
            },
        ],
        "refusals": [["Bits32", { "at": null, "reason": "HeapListNotFound" }]],
    });
    serde_json::from_value(wire).expect("the synthetic walk matches rdex's serde form")
}
