//! Ворота 1 стадии F, первая часть: текст инструмента `functions` через
//! живой сервер равен stdout `vectre functions` байт в байт на пяти образах.
//! Тот же путь — и в `open`, и в `vectre`: заголовок печатает его как дан.

mod common;

#[tokio::test(flavor = "multi_thread")]
async fn functions_through_mcp_prints_what_the_cli_prints() {
    let live = common::start().await;
    for path in common::present_samples() {
        let image = common::open(&live, path).await;
        let got = common::call(&live, "functions", serde_json::json!({ "image": image })).await;
        assert_eq!(common::text(&got), common::vectre(&["functions", path]), "{path}");
        let structured = got.structured_content.unwrap();
        let items = structured["items"].as_array().unwrap();
        assert_eq!(items.len(), structured["total"].as_u64().unwrap() as usize, "{path}");
        assert!(!items.is_empty(), "{path}");
    }
}
