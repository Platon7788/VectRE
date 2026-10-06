//! MG-5 (спек MG §8): инструменты вида `gui_*` на настоящем `App` без окна
//! (`vect_ui::harness`) — агент узнаёт, где пользователь, и показывает ему
//! место.
//!
//! - MCP-1: `gui_goto` без следования — предложение, вид пользователя на
//!   месте; пользователь следует за агентом — `gui_goto` делает вкладку
//!   текущей, выбирает функцию и ставит курсор — `gui_context` в ответе
//!   видит это; фоновой вкладке (`activate: false`) — только переход её
//!   листинга;
//! - `gui_context` с `since` отвечает по переходу пользователя и по
//!   таймауту;
//! - подсветка агента фоновой вкладки сохраняется до её активации и после
//!   клика пользователя;
//! - `gui_message` — тост «Агент <имя>: …» и предел частоты; `gui_focus` —
//!   просьба внимания окну, вкладку — только при следовании;
//! - адрес вне образа — `is_error`, закрытая вкладка — «closed in the GUI».

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{Client, HANG, call, connect, connect_as, corpus, protocol_error, text, try_call};
use serde_json::{Value, json};
use vect_ui::harness::GuiHarness;

fn block<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

/// GUI с двумя брошенными файлами корпуса (discovery кончилась) и агент.
async fn start(a: &Path, b: &Path) -> (GuiHarness, Client) {
    let h = GuiHarness::start();
    let url = block(|| {
        for path in [a, b] {
            h.open(path);
            assert!(h.wait_tab(path, HANG).is_some(), "{} never got ready", path.display());
        }
        h.url().expect("the GUI host listens")
    });
    let client = connect_as(&url, h.token().as_deref(), AGENT).await;
    (h, client)
}

/// Имя агента теста (MCP-1: подпись предложений и тостов).
const AGENT: &str = "tools";

/// Идентификатор образа файла `path` по `images`.
async fn image_of(client: &Client, path: &Path) -> String {
    let images = call(client, "images", json!({})).await.structured_content.unwrap();
    images["images"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["path"] == path.display().to_string())
        .unwrap_or_else(|| panic!("{} is not among {images}", path.display()))["image"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Адрес функции `name` по `functions` агента.
async fn function_addr(client: &Client, image: &str, name: &str) -> u64 {
    let listed = call(client, "functions", json!({ "image": image, "limit": 10_000 })).await;
    let items = listed.structured_content.unwrap()["items"].clone();
    items
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not a function of {image}"))["addr"]
        .as_u64()
        .unwrap()
}

async fn context(client: &Client) -> Value {
    call(client, "gui_context", json!({})).await.structured_content.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_sees_the_user_and_shows_him_places() {
    let (Some(a), Some(b)) = (corpus("calls-x64-Od.exe"), corpus("calls-x86-Od.exe")) else {
        return;
    };
    let (h, c) = start(&a, &b).await;
    let img_a = image_of(&c, &a).await;
    let img_b = image_of(&c, &b).await;
    let id_a = block(|| h.tab(&a)).unwrap().image_id;
    let id_b = block(|| h.tab(&b)).unwrap().image_id;
    let main_a = function_addr(&c, &img_a, "main").await;
    let main_b = function_addr(&c, &img_b, "main").await;
    block(|| h.select_tab(id_b));

    // MCP-1: без следования — предложение, вид пользователя на месте.
    let inside = main_a + 1;
    let offered = call(&c, "gui_goto", json!({ "image": img_a, "addr": inside })).await;
    let offered = offered.structured_content.unwrap();
    assert_eq!(
        (offered["delivered"].as_str(), offered["following"].as_bool()),
        (Some("suggested"), Some(false))
    );
    assert_eq!(block(|| h.current_tab()), Some(id_b), "the user's tab stays");
    assert_eq!(block(|| h.suggestions()), [(format!("agent:{AGENT}"), id_a, inside)]);

    // Следует за агентом: вкладка текущая, функция выбрана, курсор на
    // адресе — и контекст в ответе уже это видит.
    block(|| h.follow(&format!("agent:{AGENT}"), true));
    let went = call(&c, "gui_goto", json!({ "image": img_a, "addr": inside })).await;
    let went_s = went.structured_content.clone().unwrap();
    assert_eq!(went_s["delivered"], "moved", "{went_s}");
    assert_eq!(went_s["function"]["addr"].as_u64(), Some(main_a), "{went_s}");
    assert_eq!(went_s["function"]["name"], "main", "{went_s}");
    assert_eq!(went_s["text"].as_str(), Some(text(&went).as_str()));
    let ctx = context(&c).await;
    assert_eq!(ctx["current"]["image"], img_a, "{ctx}");
    assert_eq!(ctx["current"]["function"]["addr"].as_u64(), Some(main_a), "{ctx}");
    assert_eq!(ctx["current"]["cursor"].as_u64(), Some(inside), "{ctx}");
    assert_eq!(ctx["current"]["selection"], json!([inside]), "{ctx}");
    assert_eq!(block(|| h.current_tab()), Some(id_a));

    // Фоновая вкладка: текущая не меняется, листинг той встанет на адрес.
    let bg = call(&c, "gui_goto", json!({ "image": img_b, "addr": main_b, "activate": false }))
        .await
        .structured_content
        .unwrap();
    assert_eq!(bg["activated"], false, "{bg}");
    assert_eq!(block(|| h.current_tab()), Some(id_a), "activate: false keeps the user's tab");
    assert_eq!(block(|| h.pending_goto(id_b)), Some(main_b));

    // Длинный опрос: таймаут — `changed: false` не раньше срока.
    let view = context(&c).await["view_version"].as_u64().unwrap();
    let t0 = Instant::now();
    let idle = call(&c, "gui_context", json!({ "since": view, "timeout_ms": 300 }))
        .await
        .structured_content
        .unwrap();
    assert_eq!(idle["changed"], false, "{idle}");
    assert!(t0.elapsed() >= Duration::from_millis(300));

    // Переход пользователя будит ожидание.
    let waiting = {
        let (url, token) = block(|| (h.url().expect("the GUI host listens"), h.token()));
        tokio::spawn(async move {
            let other = connect(&url, token.as_deref()).await;
            call(&other, "gui_context", json!({ "since": view, "timeout_ms": 20_000 })).await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "the long poll answered before the user moved");
    let moved_at = Instant::now();
    block(|| h.select_tab(id_b));
    let moved = tokio::time::timeout(HANG, waiting).await.unwrap().unwrap();
    let moved = moved.structured_content.unwrap();
    assert_eq!(moved["changed"], true, "{moved}");
    assert_eq!(moved["current"]["image"], img_b, "{moved}");
    assert!(moved_at.elapsed() < Duration::from_secs(10), "{:?}", moved_at.elapsed());

    // Подсветка фоновой вкладки — до её активации и после клика.
    let lit = call(&c, "gui_highlight", json!({ "image": img_a, "addrs": [main_a, inside] }))
        .await
        .structured_content
        .unwrap();
    assert_eq!(lit["count"], 2, "{lit}");
    let ctx = context(&c).await;
    let tab_a = ctx["tabs"].as_array().unwrap().iter().find(|t| t["image"] == img_a).unwrap();
    assert_eq!(tab_a["highlights"], 2, "{ctx}");
    assert_eq!(ctx["current"]["image"], img_b, "highlighting does not switch tabs");
    block(|| {
        h.select_tab(id_b);
        h.select_tab(id_a);
        h.click_listing(main_a + 2);
    });
    assert_eq!(block(|| h.agent_highlight(id_a)), vec![main_a, inside], "kept after a click");
    let ctx = context(&c).await;
    assert_eq!(ctx["current"]["highlights"], 2, "{ctx}");
    let bad = call(&c, "gui_highlight", json!({ "image": img_a, "addrs": [main_a, 0x10] })).await;
    assert_eq!(bad.is_error, Some(true));
    assert_eq!(text(&bad), format!("0x10 is not in {}", a.display()));
    assert_eq!(block(|| h.agent_highlight(id_a)).len(), 2, "a refusal changes nothing");

    // Сообщение: тост «Агент <имя>: …»; второе сразу — предел частоты.
    let shown = call(&c, "gui_message", json!({ "text": "смотри main" })).await;
    assert_ne!(shown.is_error, Some(true), "{}", text(&shown));
    let want = [format!("Агент {AGENT}: смотри main"), format!("Agent {AGENT}: смотри main")];
    assert!(block(|| h.toasts()).iter().any(|t| want.contains(t)), "{:?}", block(|| h.toasts()));
    let again = call(&c, "gui_message", json!({ "text": "ещё" })).await;
    assert_eq!(again.is_error, Some(true));
    assert!(text(&again).starts_with("rate limited: at most one gui_message per second"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let later = call(&c, "gui_message", json!({ "text": "ещё", "level": "warn" })).await;
    assert_ne!(later.is_error, Some(true), "{}", text(&later));

    // Фокус: просьба внимания окну; клики пользователя выше сняли
    // следование — вкладка не переключается, бейдж — на вкладке.
    let _ = block(|| h.take_attention());
    let focus = call(&c, "gui_focus", json!({ "image": img_b })).await.structured_content.unwrap();
    assert_eq!(focus["switched"], false, "{focus}");
    assert_eq!(block(|| h.current_tab()), Some(id_a), "the user's tab stays");
    assert!(block(|| h.agent_badge(id_b)) >= 1, "a badge on the called tab");
    assert!(block(|| h.take_attention()), "gui_focus asks the window for attention");
    // Следует — вкладка переключается.
    block(|| h.follow(&format!("agent:{AGENT}"), true));
    let focus = call(&c, "gui_focus", json!({ "image": img_b })).await.structured_content.unwrap();
    assert_eq!(focus["switched"], true, "{focus}");
    assert_eq!(block(|| h.current_tab()), Some(id_b));

    // Вне образа — `is_error`; закрытая вкладка — «closed in the GUI».
    let out = call(&c, "gui_goto", json!({ "image": img_a, "addr": 0x10 })).await;
    assert_eq!(out.is_error, Some(true));
    assert_eq!(text(&out), format!("0x10 is not in {}", a.display()));
    block(|| h.close_tab(id_a));
    let e =
        protocol_error(try_call(&c, "gui_goto", json!({ "image": img_a, "addr": main_a })).await);
    assert_eq!(e, format!("no such image: {img_a} (closed in the GUI)"));
    let e = protocol_error(try_call(&c, "gui_focus", json!({ "image": img_a })).await);
    assert_eq!(e, format!("no such image: {img_a} (closed in the GUI)"));
    drop(c);
    assert!(block(|| h.shutdown()));
}
