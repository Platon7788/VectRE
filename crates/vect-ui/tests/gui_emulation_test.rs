//! Actual GUI host, through MCP, on a small authored arithmetic PE.

mod common;

#[path = "../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use common::{Client, HANG, call, connect, try_call};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use vect_ui::harness::{GuiHarness, HarnessOptions, HostState};

async fn offer(steps: u64) -> (GuiHarness, Client, String) {
    let dir = vect_perf::app_dir::for_tests();
    let path = dir.join("add.exe");
    let bytes = pe_fixture::x64().with_text(vec![0x8b, 0xc1, 0x03, 0xc2, 0xc3]).build();
    std::fs::write(&path, &bytes).unwrap();
    let harness = GuiHarness::start();
    let (tab, url, token) = tokio::task::block_in_place(|| {
        harness.open(&path);
        let tab = harness.wait_tab(&path, HANG).expect("PE tab never opened");
        (tab.image_id, harness.url().unwrap(), harness.token().unwrap())
    });
    let client = connect(&url, Some(&token)).await;
    let entry = pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA);
    let proposal = call(
        &client,
        "emulate_request",
        json!({
            "tab": tab,
            "addr": entry,
            "args": [{"kind":"word", "value":"19"}, {"kind":"word", "value":"23"}],
            "budget": {"instructions":steps, "wall_ms":1000}
        }),
    )
    .await
    .structured_content
    .unwrap();
    assert_eq!(proposal["decision"], "pending");
    let ticket = proposal["ticket"].as_str().expect("opaque receipt ticket").to_owned();
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    (harness, client, ticket)
}

async fn approved_outcome(steps: u64) -> Value {
    let (harness, client, ticket) = offer(steps).await;
    let receipt = || async {
        call(&client, "emulate_status", json!({"ticket":ticket})).await.structured_content.unwrap()
    };
    assert_eq!(receipt().await["decision"], "pending");
    assert!(tokio::task::block_in_place(|| harness.approve_emulation()));

    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let status = receipt().await;
        if status["decision"] != "running" || Instant::now() >= until {
            break status;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_can_approve_a_bounded_mcp_call_without_a_visible_window() {
    let finished = approved_outcome(1000).await;
    assert_eq!(finished["decision"], "returned", "{finished}");
    assert_eq!(finished["outcome"]["value"], "0x2a");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_instruction_stop_returns_the_tally_and_no_value() {
    let finished = approved_outcome(1).await;
    assert_eq!(finished["decision"], "stopped", "{finished}");
    let outcome = &finished["outcome"];
    let detail = &outcome["detail"];
    assert_eq!(detail["resource"], "instructions");
    assert_eq!(detail["used"], 1);
    assert_eq!(detail["allowed"], 1);
    assert_eq!(detail["unit"], "instructions");
    assert!(detail["stop_va"].is_u64(), "{detail}");
    assert!(outcome.get("value").is_none());
    assert!(outcome.get("buffers").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_mcp_revokes_a_pending_request_before_the_user_can_approve_it() {
    let (harness, _client, _ticket) = offer(1000).await;
    tokio::task::block_in_place(|| {
        harness.set_host(false);
        let deadline = Instant::now() + HANG;
        while harness.host() != HostState::Off {
            assert!(Instant::now() < deadline, "host never stopped");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!harness.approve_emulation(), "the stopped host's proposal survived revocation");
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn externally_replacing_a_named_key_does_not_inherit_the_old_permit_or_receipt() {
    let dir = vect_perf::app_dir::for_tests();
    let own_file = dir.join("add.exe");
    let app_dir = dir.join("app");
    let folder = app_dir.join("mcp");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(&own_file, pe_fixture::x64().with_text(vec![0x31, 0xc0, 0xc3]).build()).unwrap();
    let credential_path = folder.join("credentials.json");
    let create_named = || vect_mcp::credentials::Credentials::try_load(&credential_path).unwrap();
    let name = "isolated-emulation-key";
    let initial_token = create_named().add(name).unwrap();
    let harness =
        GuiHarness::start_with(HarnessOptions { app_dir: Some(app_dir), ..Default::default() });
    let (tab, url) = tokio::task::block_in_place(|| {
        harness.open(&own_file);
        (harness.wait_tab(&own_file, HANG).unwrap().image_id, harness.url().unwrap())
    });
    let client = connect(&url, Some(&initial_token)).await;
    let entry = pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA);
    let pending = call(&client, "emulate_request", json!({"tab":tab, "addr":entry}))
        .await
        .structured_content
        .unwrap();
    assert_eq!(pending["decision"], "pending");
    // This store is outside the running GUI handle, as for --remove-key.
    let external = create_named();
    assert!(external.remove(name).unwrap());
    let replacement_token = external.add(name).unwrap();
    let replacement = connect(&url, Some(&replacement_token)).await;
    let receipt =
        try_call(&replacement, "emulate_status", json!({"ticket":pending["ticket"]})).await;
    assert!(
        receipt.is_err() || receipt.unwrap().is_error == Some(true),
        "new credential inherited an old receipt"
    );

    tokio::task::block_in_place(|| {
        if harness.approve_emulation() {
            let deadline = Instant::now() + HANG;
            loop {
                if let Some(revoked) = harness.emulation_credential_revoked() {
                    assert!(revoked, "the worker did not report the revoked credential");
                    break;
                }
                assert!(Instant::now() < deadline, "pending receipt never became terminal");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });
}
