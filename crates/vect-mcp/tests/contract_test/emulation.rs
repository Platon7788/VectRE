//! GUI-only emulation MCP contracts; the fake GUI never starts a guest.

use super::super::{Live, call, checked, common};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use vect_mcp::{AgentCmd, testkit::FakeGuiLink};

pub(crate) async fn start_gui() -> (Arc<FakeGuiLink>, Live) {
    let link = FakeGuiLink::new();
    let ws = Arc::new(vect_mcp::Workspace::gui(link.clone()));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer gui-contract-token"));
    let live = common::start_server_with_http(
        vect_mcp::VectServer::new(ws),
        vect_mcp::HttpConfig { token: Some("gui-contract-token".into()), ..Default::default() },
        rmcp::model::ClientCapabilities::default(),
        reqwest::Client::builder().default_headers(headers).build().unwrap(),
    )
    .await;
    (link, live)
}

pub(crate) async fn check(
    link: &FakeGuiLink,
    live: &Live,
    schemas: &Map<String, Value>,
    seen: &mut BTreeSet<&'static str>,
    tab: u64,
    main: u64,
) {
    let offer = json!({
        "tab": tab, "addr": main, "abi": "win64",
        "args": [{"kind": "word", "value": "0x2a"}],
        "budget": {"instructions": 40, "wall_ms": 300, "api_calls": 5}
    });
    // More than the host ceiling, a zero limit, and a path-bearing
    // proposal must all be rejected before reaching the GUI.
    for bad_steps in [0, 200_000_001] {
        let mut bad = offer.clone();
        bad["budget"]["instructions"] = json!(bad_steps);
        assert!(common::try_call(live, "emulate_request", bad).await.is_err());
    }
    let mut path = offer.clone();
    path["path"] = json!("unused.exe");
    // Schema rejection may be reported by the MCP transport or as a tool
    // error. Neither form may create a proposal or deliver a GUI command.
    if let Ok(rejected) = common::try_call(live, "emulate_request", path).await {
        assert_eq!(rejected.is_error, Some(true), "unexpected reply: {rejected:?}");
    }
    assert!(!link.commands().iter().any(|cmd| matches!(cmd, AgentCmd::Emulate { .. })));
    let proposal = checked(live, schemas, seen, "emulate_request", offer.clone()).await;
    assert_eq!(proposal["decision"], "pending");
    assert_eq!(proposal["status"]["ticket"], proposal["ticket"]);
    let ticket = json!({"ticket": proposal["ticket"]});
    let pending = checked(live, schemas, seen, "emulate_status", ticket.clone()).await;
    assert_eq!(pending["decision"], "pending");
    assert!(pending.get("outcome").is_none());
    let other = call(live, "emulate_request", offer).await;
    assert_eq!(other.is_error, Some(true), "at most one pending offer: {other:?}");
    let commands = link.commands();
    let [AgentCmd::Emulate { proposal, .. }] = commands.as_slice() else {
        panic!("one proposal, not a run: {commands:?}");
    };
    assert!(proposal.is_pending());
    assert_eq!(proposal.limits().instructions(), 40);
    assert_eq!(proposal.limits().wall_ms(), 300);
    assert_eq!(proposal.request().entry, main);
    assert_eq!(proposal.request().args, [vect_image::emulate::Argument::Word(42)]);
    assert_eq!(link.ran(), 0, "the tool only delivered a proposal");
    // The local GUI, not the RPC, is the only owner of the launch transition.
    // This fake GUI has no guest; provide an authored receipt.
    assert!(proposal.mark_running());
    let running = checked(live, schemas, seen, "emulate_status", ticket.clone()).await;
    assert_eq!(running["decision"], "running");
    assert!(proposal.complete(Ok(vect_image::emulate::Outcome {
        returned: Some(vect_image::emulate::Returned {
            register: "rax",
            value: 42,
            buffers: Vec::new(),
        }),
        report: Box::new(vect_image::emulate::Report::sample(
            vect_image::emulate::Stop::Returned,
            2
        )),
    })));
    let done = checked(live, schemas, seen, "emulate_status", ticket).await;
    assert_eq!(done["decision"], "returned");
    assert_eq!(done["outcome"]["value"], "0x2a");
}

#[tokio::test(flavor = "multi_thread")]
async fn anonymous_transport_does_not_create_proposals_or_read_receipts() {
    let link = FakeGuiLink::new();
    let ws = Arc::new(vect_mcp::Workspace::gui(link.clone()));
    let live = common::start_server(
        vect_mcp::VectServer::new(ws),
        vect_mcp::HttpConfig::default(),
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    for (tool, args) in [
        ("emulate_request", json!({"tab": 1, "addr": 0x401000})),
        ("emulate_status", json!({"ticket": "0".repeat(32)})),
    ] {
        let reply = call(&live, tool, args).await;
        assert_eq!(reply.is_error, Some(true));
        assert!(super::super::text(&reply).contains("authenticated GUI access"));
    }
    assert!(link.commands().is_empty());
}
