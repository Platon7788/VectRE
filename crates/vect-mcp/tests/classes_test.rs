//! MCP-2: классы и vtable настоящей DLL с RTTI (`msvcp140.dll` системы):
//! `classes` даёт ключи классов (hex `key_bytes` rdex — один у RTTI-имени и
//! у искажённого члена), `class` — слоты и доказательство, `vtables` — те же
//! vtable, `virtual_call` на загрузке слота `mov rax,[rax+N]` её кода (DLL
//! собрана с Control Flow Guard: сам вызов идёт через
//! `__guard_dispatch_icall_fptr`) — кандидатов из этих vtable (получатель
//! неизвестен — ответ открыт). Образа нет на хосте — пропуск с причиной.

mod common;

use common::{call, open, start};
use serde_json::json;

const DLL: &str = r"C:\Windows\System32\msvcp140.dll";

#[tokio::test(flavor = "multi_thread")]
async fn rtti_classes_of_a_real_dll_have_keys_slots_and_virtual_call_candidates() {
    if !std::path::Path::new(DLL).exists() {
        vect_image::test_input::missing(format_args!("{DLL}: not present on this host"));
        return;
    }
    let live = start().await;
    let image = open(&live, DLL).await;
    let cls = call(&live, "classes", json!({ "image": image, "source": "rtti", "limit": 10_000 }))
        .await
        .structured_content
        .unwrap();
    let items = cls["items"].as_array().unwrap();
    assert!(items.len() > 20, "msvcp140 states RTTI for its classes: {}", items.len());
    let with_vt = items
        .iter()
        .find(|c| !c["vtables"].as_array().unwrap().is_empty() && c["class_key"].is_string())
        .expect("a keyed class with a vtable");
    // Ключ — тот же, что у rdex по RTTI-имени.
    let key = vect_db::class_key_hex(with_vt["raw_name"].as_str(), None).unwrap();
    assert_eq!(with_vt["class_key"], key.as_str());
    let one = call(&live, "class", json!({ "image": image, "class_key": key }))
        .await
        .structured_content
        .unwrap();
    assert_eq!(one["class"]["name"], with_vt["name"], "{one}");
    assert!(!one["slots"].as_array().unwrap().is_empty(), "{one}");
    assert!(!one["proof"].as_array().unwrap().is_empty(), "{one}");
    let vt = call(&live, "vtables", json!({ "image": image, "limit": 10_000 }))
        .await
        .structured_content
        .unwrap();
    let first = with_vt["vtables"][0].as_u64().unwrap();
    assert!(vt["items"].as_array().unwrap().iter().any(|v| v["addr"] == first), "{first:#x}");

    // `call [reg+N]` в коде DLL — кандидаты из vtable образа.
    let funcs = call(&live, "functions", json!({ "image": image, "limit": 400 }))
        .await
        .structured_content
        .unwrap();
    let mut answered = None;
    'scan: for f in funcs["items"].as_array().unwrap() {
        let d = call(&live, "disasm", json!({ "image": image, "addr": f["addr"] })).await;
        for b in d.structured_content.unwrap()["blocks"].as_array().unwrap() {
            for i in b["insns"].as_array().unwrap() {
                let t = i["text"].as_str().unwrap();
                // Код собран с Control Flow Guard: вызов — через
                // `__guard_dispatch_icall_fptr`, слот читает `mov rax, [rax+N]`.
                let through = t.starts_with("call [r") && t.contains('+');
                let load = t.starts_with("mov rax,[rax+");
                if !(through || load) || t.contains('*') {
                    continue;
                }
                let r =
                    call(&live, "virtual_call", json!({ "image": image, "addr": i["addr"] })).await;
                if r.is_error == Some(true) {
                    continue;
                }
                let v = r.structured_content.unwrap();
                if !v["candidates"].as_array().unwrap().is_empty() {
                    answered = Some(v);
                    break 'scan;
                }
            }
        }
    }
    let v = answered.expect("a virtual call with candidates in msvcp140");
    assert_eq!(v["completeness"], "open", "{v}");
    let c = &v["candidates"][0];
    assert!(c["class"].as_str().is_some_and(|s| !s.is_empty()), "{v}");
    assert!(!c["proof"].as_array().unwrap().is_empty(), "{v}");
}
