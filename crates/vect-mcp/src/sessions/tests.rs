//! Session lifetime and admission controls, independent of analysis speed.
use super::*;
use rmcp::ServiceExt as _;
use serde_json::json;

fn message(value: serde_json::Value) -> ClientJsonRpcMessage {
    serde_json::from_value(value).unwrap()
}

fn ping(id: u32) -> ClientJsonRpcMessage {
    message(json!({"jsonrpc":"2.0","id":id,"method":"ping"}))
}

async fn connected() -> (Arc<BoundedSessions>, SessionId, tokio::task::JoinHandle<()>) {
    let manager = BoundedSessions::new(Arc::default(), 4, ONE_SHOT_IDLE);
    let server = crate::VectServer::new(Arc::new(crate::Workspace::new()));
    let (id, task) = connect(&*manager, server).await;
    (manager, id, task)
}

async fn connect<M>(
    manager: &M,
    server: crate::VectServer,
) -> (SessionId, tokio::task::JoinHandle<()>)
where
    M: SessionManager<Transport = <LocalSessionManager as SessionManager>::Transport>,
{
    let (id, transport) = manager.create_session().await.unwrap();
    let task = tokio::spawn(async move {
        if let Ok(service) = server.serve(transport).await {
            let _ = service.waiting().await;
        }
    });
    manager
        .initialize_session(
            &id,
            message(json!({
                "jsonrpc":"2.0","id":1,"method":"initialize", "params":{
                    "protocolVersion":"2025-06-18","capabilities":{},
                    "clientInfo":{"name":"lifetime-control","version":"1"}
                }
            })),
        )
        .await
        .unwrap();
    manager
        .accept_message(
            &id,
            message(json!({
                "jsonrpc":"2.0","method":"notifications/initialized"
            })),
        )
        .await
        .unwrap();
    (id, task)
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn active_response_lease_survives_sdk_idle_deadline_without_client_ping() {
    let (manager, id, task) = connected().await;
    let first = manager.create_stream(&id, ping(2)).await.unwrap();
    let second = manager.create_stream(&id, ping(3)).await.unwrap();
    // Drain both replies and let the SDK install its next idle timer before
    // moving the clock. The response leases remain held by the caller.
    settle().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    settle().await;
    manager.sweep().await;
    assert_eq!(manager.book.snapshot().live[0].in_flight, 2);
    assert!(
        manager.create_stream(&id, ping(4)).await.is_ok(),
        "pending response leases must retain a working underlying session beyond300s"
    );
    drop((first, second));
    manager.close_all().await;
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_initialize_cannot_overbook_session_limit() {
    let manager = BoundedSessions::new(Arc::default(), 4, ONE_SHOT_IDLE);
    let mut jobs = tokio::task::JoinSet::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    for _ in 0..32 {
        let manager = Arc::clone(&manager);
        let barrier = Arc::clone(&barrier);
        jobs.spawn(async move {
            barrier.wait().await;
            manager.create_session().await
        });
    }
    let mut held = Vec::new();
    while let Some(job) = jobs.join_next().await {
        if let Ok(value) = job.unwrap() {
            held.push(value);
        }
    }
    assert_eq!(held.len(), 4, "admission must reserve capacity across awaits");
    assert_eq!(manager.book.snapshot().live.len(), 4);
    manager.close_all().await;
}

async fn consume(manager: &BoundedSessions, id: &SessionId, request: u32) {
    let mut stream = Box::pin(manager.create_stream(id, ping(request)).await.unwrap());
    while std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await.is_some() {}
    // Reaching EOF releases the lease even if the stream object is retained.
    assert_eq!(manager.book.snapshot().live[0].in_flight, 0);
}

#[tokio::test]
async fn one_shot_idle_reclaims_both_book_and_sdk() {
    let (manager, id, task) = connected().await;
    consume(&manager, &id, 2).await;
    tokio::time::pause();
    tokio::time::advance(ONE_SHOT_IDLE + Duration::from_secs(1)).await;
    manager.sweep().await;
    assert!(!manager.has_session(&id).await.unwrap());
    assert!(!manager.inner.has_session(&id).await.unwrap());
    assert!(manager.book.snapshot().live.is_empty());
    assert_eq!(manager.book.snapshot().closed[0].closed.unwrap().1, CloseReason::OneShotIdle);
    task.await.unwrap();
    manager.close_all().await;
}

#[tokio::test]
async fn repeated_session_idle_starts_when_the_last_response_finishes() {
    let (manager, id, task) = connected().await;
    consume(&manager, &id, 2).await;
    let held = manager.create_stream(&id, ping(3)).await.unwrap();
    settle().await;
    tokio::time::pause();
    tokio::time::advance(SESSION_IDLE * 2).await;
    manager.sweep().await;
    assert!(manager.has_session(&id).await.unwrap());
    drop(held);
    tokio::time::advance(SESSION_IDLE - Duration::from_secs(1)).await;
    manager.sweep().await;
    assert!(manager.has_session(&id).await.unwrap());
    tokio::time::advance(Duration::from_secs(2)).await;
    manager.sweep().await;
    assert!(!manager.has_session(&id).await.unwrap());
    assert!(!manager.inner.has_session(&id).await.unwrap());
    assert_eq!(manager.book.snapshot().closed[0].closed.unwrap().1, CloseReason::Idle);
    task.await.unwrap();
    manager.close_all().await;
}

#[tokio::test]
async fn cancellation_during_sdk_admission_releases_reserved_flight() {
    let (manager, id, task) = connected().await;
    let locked = manager.inner.sessions.write().await;
    let pending = {
        let manager = Arc::clone(&manager);
        let id = id.clone();
        tokio::spawn(async move {
            drop(manager.create_stream(&id, ping(2)).await);
        })
    };
    settle().await;
    assert_eq!(manager.book.snapshot().live[0].in_flight, 1);
    pending.abort();
    assert!(matches!(pending.await, Err(e) if e.is_cancelled()));
    assert_eq!(manager.book.snapshot().live[0].in_flight, 0);
    drop(locked);
    manager.close_all().await;
    task.await.unwrap();
}

#[tokio::test]
async fn shutdown_cannot_be_followed_by_a_new_session() {
    let manager = BoundedSessions::new(Arc::default(), 4, ONE_SHOT_IDLE);
    let _session = manager.create_session().await.unwrap();
    manager.close_all().await;
    assert!(matches!(manager.create_session().await, Err(SessionsError::Shutdown)));
    assert!(manager.book.snapshot().live.is_empty());
    assert!(manager.inner.sessions.read().await.is_empty());
}

#[tokio::test]
async fn cancellation_after_detaching_a_session_cannot_leave_sdk_state_behind() {
    let manager = BoundedSessions::new(Arc::default(), 4, ONE_SHOT_IDLE);
    let server = crate::VectServer::new(Arc::new(crate::Workspace::new()));
    let (id, service) = connect(&*manager, server).await;
    let locked = manager.inner.sessions.read().await;
    let close = tokio::spawn({
        let manager = Arc::clone(&manager);
        let id = id.clone();
        async move { manager.close_session(&id).await }
    });
    settle().await;
    assert!(manager.book.snapshot().live.is_empty(), "close must reach the SDK lock");
    close.abort();
    assert!(close.await.unwrap_err().is_cancelled());
    assert!(manager.admission.try_lock().is_err(), "cleanup must still own admission");
    drop(locked);
    settle().await;
    assert!(
        manager.inner.sessions.read().await.is_empty(),
        "cancelled caller left an untracked SDK session"
    );
    service.await.unwrap();
    settle().await;
    assert!(manager.admission.try_lock().is_ok());
}

#[tokio::test]
async fn cancelled_eviction_finishes_cleanup_before_another_admission() {
    let manager = BoundedSessions::new(Arc::default(), 1, ONE_SHOT_IDLE);
    let server = crate::VectServer::new(Arc::new(crate::Workspace::new()));
    let (_, service) = connect(&*manager, server).await;
    settle().await;
    tokio::time::pause();
    tokio::time::advance(EVICT_IDLE + Duration::from_millis(1)).await;
    let locked = manager.inner.sessions.read().await;
    let replacement = tokio::spawn({
        let manager = Arc::clone(&manager);
        async move { manager.create_session().await }
    });
    settle().await;
    assert!(manager.book.snapshot().live.is_empty(), "eviction must reach SDK cleanup");
    replacement.abort();
    assert!(replacement.await.is_err());
    assert!(manager.admission.try_lock().is_err());
    drop(locked);
    settle().await;
    assert!(manager.inner.sessions.read().await.is_empty());
    service.await.unwrap();
    let fresh = manager.create_session().await.unwrap();
    assert_eq!(manager.book.snapshot().live.len(), 1);
    assert_eq!(manager.inner.sessions.read().await.len(), 1);
    drop(fresh);
    manager.close_all().await;
}

#[tokio::test]
async fn cancelled_shutdown_still_closes_every_underlying_session() {
    let manager = BoundedSessions::new(Arc::default(), 4, ONE_SHOT_IDLE);
    let mut services = Vec::new();
    for _ in 0..2 {
        services.push(
            connect(&*manager, crate::VectServer::new(Arc::new(crate::Workspace::new()))).await.1,
        );
    }
    let locked = manager.inner.sessions.read().await;
    let close = tokio::spawn({
        let manager = Arc::clone(&manager);
        async move { manager.close_all().await }
    });
    settle().await;
    assert!(manager.book.snapshot().live.is_empty());
    close.abort();
    assert!(close.await.unwrap_err().is_cancelled());
    assert!(manager.admission.try_lock().is_err());
    drop(locked);
    settle().await;
    assert!(manager.inner.sessions.read().await.is_empty());
    for service in services {
        service.await.unwrap();
    }
    assert!(matches!(manager.create_session().await, Err(SessionsError::Shutdown)));
}

#[tokio::test]
async fn negative_control_sdk_default_still_terminates_an_undelivered_response() {
    let sdk = LocalSessionManager::default();
    let server = crate::VectServer::new(Arc::new(crate::Workspace::new()));
    let (id, task) = connect(&sdk, server).await;
    let held = sdk.create_stream(&id, ping(2)).await.unwrap();
    settle().await;
    tokio::time::pause();
    tokio::time::advance(SESSION_IDLE + Duration::from_secs(1)).await;
    settle().await;
    assert!(
        sdk.create_stream(&id, ping(3)).await.is_err(),
        "negative control must detect SDK idle expiry"
    );
    drop(held);
    sdk.close_session(&id).await.unwrap();
    task.await.unwrap();
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn actual_census_finishes_after_301_seconds_of_client_silence() {
    use crate::test_hooks::WalkGate;
    struct Release(Arc<WalkGate>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let gate = WalkGate::after(1);
    let _release = Release(Arc::clone(&gate));
    let ws = Arc::new(crate::Workspace::new());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/cond-x64-Od.exe")
        .to_string_lossy()
        .into_owned();
    let (image, _, _) = ws.open_image(path).await.unwrap();
    let server = crate::VectServer::new(ws).with_walk_gate(Arc::clone(&gate));
    let manager = BoundedSessions::new(Arc::default(), 4, ONE_SHOT_IDLE);
    let (id, task) = connect(&*manager, server).await;
    let mut stream = Box::pin(
        manager
            .create_stream(
                &id,
                message(json!({
                    "jsonrpc":"2.0","id":2,"method":"tools/call",
                    "params":{"name":"census","arguments":{"image":image.0}}
                })),
            )
            .await
            .unwrap(),
    );
    let reached = tokio::task::spawn_blocking({
        let gate = Arc::clone(&gate);
        move || gate.wait_reached(Duration::from_secs(20))
    })
    .await
    .unwrap();
    assert!(reached, "the real census must be pending before advancing the clock");
    settle().await;
    tokio::time::pause();
    tokio::time::advance(SESSION_IDLE + Duration::from_secs(1)).await;
    settle().await;
    manager.sweep().await;
    assert_eq!(manager.book.snapshot().live[0].in_flight, 1);
    gate.release();
    let mut result = None;
    while let Some(event) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        if let Some(response) = event.message {
            let response = serde_json::to_value(&*response).unwrap();
            if response["id"] == 2 {
                result = Some(response);
            }
        }
    }
    let response = result.expect("pending census response survived without ping");
    assert!(response.get("error").is_none(), "{response}");
    assert_ne!(response["result"]["isError"], true, "{response}");
    assert!(manager.create_stream(&id, ping(3)).await.is_ok());
    manager.close_all().await;
    task.await.unwrap();
}
