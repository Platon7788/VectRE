//! `docs/mcp.md` не может отстать от кода: таблица инструментов в разделе
//! `## Инструменты` — ровно `list_tools` отдельного хоста: имя и первая
//! строка описания каждого инструмента, и ни одной строки про инструмент,
//! которого нет. Таблица `## Инструменты GUI-хоста` (MG-5) — ровно разница
//! хостов: инструменты, которые есть только у GUI-хоста (его `list_tools`
//! на поддельном GUI минус общие), и снятые у него (`patch`, `patches`).
//! При расхождении тест печатает таблицу целиком — её и надо вставить.

mod common;

use std::collections::BTreeMap;

use common::start;

const DOC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/mcp.md");
const SECTION: &str = "## Инструменты";
const GUI_SECTION: &str = "## Инструменты GUI-хоста";

/// Строка таблицы: имя в обратных кавычках, первая строка описания, `|`
/// экранирован.
fn row(name: &str, description: &str) -> String {
    let first = description.lines().next().unwrap_or_default().trim().replace('|', "\\|");
    format!("| `{name}` | {first} |")
}

/// Строка таблицы GUI-хоста про инструмент, снятый у него (спек MG §5.6).
fn removed_row(name: &str) -> String {
    format!("| `{name}` | нет в GUI-хосте: только у отдельного `vectre-mcp` |")
}

/// Раздел `heading` документа (заголовок — целой строкой) до следующего
/// `## `.
fn section<'d>(doc: &'d str, heading: &str) -> &'d str {
    let line = format!("\n{heading}\n");
    let start = doc.find(&line).unwrap_or_else(|| panic!("{DOC} has no `{heading}` section"));
    let body = &doc[start + line.len()..];
    let end = body.find("\n## ").unwrap_or(body.len());
    &body[..end]
}

/// Строки таблицы `table` против ожидаемых `expected` (имя → строка): нет
/// нужной или есть лишняя — провал с таблицей целиком.
fn compare(heading: &str, table: &str, expected: &BTreeMap<String, String>) {
    let missing: Vec<&String> = expected.values().filter(|r| !table.contains(r.as_str())).collect();
    // Строка таблицы про инструмент, которого у сервера нет (или
    // переименованный).
    let stale: Vec<&str> = table
        .lines()
        .filter(|l| l.starts_with("| `"))
        .filter(|l| {
            let name = l[3..].split('`').next().unwrap_or_default();
            !expected.contains_key(name)
        })
        .collect();
    if !missing.is_empty() || !stale.is_empty() {
        let mut want = String::from("| инструмент | что делает |\n|---|---|\n");
        for r in expected.values() {
            want.push_str(r);
            want.push('\n');
        }
        panic!(
            "docs/mcp.md `{heading}` differs from list_tools.\n\
             missing rows ({}):\n{}\n\
             stale rows ({}):\n{}\n\
             the whole table should read:\n\n{want}",
            missing.len(),
            missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n"),
            stale.len(),
            stale.join("\n"),
        );
    }
}

/// Инструментов у отдельного сервера (MCP-1: + `server_info`, `changes`, `undo_origin`;
/// F21: + `data_map`; W1: + `triage`, `threads`, `objects`; + `receivers`).
const TOOLS: usize = 63;

#[tokio::test(flavor = "multi_thread")]
async fn the_tool_table_in_the_docs_is_list_tools() {
    let live = start().await;
    let tools = live.client.list_all_tools().await.unwrap();
    let expected: BTreeMap<String, String> = tools
        .iter()
        .map(|t| (t.name.to_string(), row(&t.name, t.description.as_deref().unwrap_or_default())))
        .collect();
    assert_eq!(expected.len(), TOOLS);

    let doc = std::fs::read_to_string(DOC).unwrap_or_else(|e| panic!("{DOC}: {e}"));
    compare(SECTION, section(&doc, SECTION), &expected);
}

/// MG-5: таблица GUI-хоста — его `gui_*` (по `list_tools` GUI-хоста на
/// поддельном GUI) и снятые у него инструменты.
#[tokio::test(flavor = "multi_thread")]
async fn the_gui_host_table_is_the_difference_of_the_hosts() {
    let alone = start().await;
    let shared: Vec<String> =
        alone.client.list_all_tools().await.unwrap().iter().map(|t| t.name.to_string()).collect();
    let link = vect_mcp::testkit::FakeGuiLink::new();
    let gui = common::start_server(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::gui(link))),
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    let tools = gui.client.list_all_tools().await.unwrap();
    let mut expected: BTreeMap<String, String> = tools
        .iter()
        .filter(|t| !shared.iter().any(|s| s == t.name.as_ref()))
        .map(|t| (t.name.to_string(), row(&t.name, t.description.as_deref().unwrap_or_default())))
        .collect();
    assert_eq!(expected.len(), vect_mcp::GUI_ONLY.len(), "{expected:?}");
    for name in vect_mcp::NOT_IN_GUI {
        assert!(!tools.iter().any(|t| t.name == *name), "{name} is listed by the GUI host");
        expected.insert((*name).to_owned(), removed_row(name));
    }

    let doc = std::fs::read_to_string(DOC).unwrap_or_else(|e| panic!("{DOC}: {e}"));
    compare(GUI_SECTION, section(&doc, GUI_SECTION), &expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_docs_name_the_resources_and_the_connect_commands() {
    let live = start().await;
    let doc = std::fs::read_to_string(DOC).unwrap_or_else(|e| panic!("{DOC}: {e}"));
    let templates = live.client.list_all_resource_templates().await.unwrap();
    assert!(!templates.is_empty());
    for t in &templates {
        let uri = t.uri_template.as_str();
        assert!(doc.contains(uri), "docs/mcp.md does not mention the resource template {uri}");
    }
    for needle in [
        // MCP-1: ключ агента, мост stdio, самопроверка.
        "claude mcp add --transport http vectre http://127.0.0.1:7391/mcp --header \"Authorization: Bearer <секрет>\"",
        "claude mcp add --scope user vectre -- <путь>/vectre-mcp --stdio --name <агент>",
        "vectre-mcp --add-key",
        "vectre-mcp --check",
        "## Идентификаторы образов",
        "## Изменения: кольцо `changes`",
        "### Модель внимания",
        "npx @modelcontextprotocol/inspector",
        "mcp.json",
        "--no-token",
        "--stdio",
        "--listen 127.0.0.1:7391",
        // MG-5: GUI-хост — команда Claude Code из Настроек и `.mcp.json` с
        // токеном из окружения.
        "## GUI-хост",
        "claude mcp add --transport http --scope user vectre-gui http://127.0.0.1:7392/mcp --header \"Authorization: Bearer <token>\"",
        "\"Authorization\": \"Bearer ${VECTRE_GUI_TOKEN}\"",
    ] {
        assert!(doc.contains(needle), "docs/mcp.md does not say `{needle}`");
    }
}

/// MCP-2 (дизайн §4.2): описание каждого инструмента обоих хостов — не
/// длиннее 600 символов; полный текст, аргументы и поля ответа — ресурс
/// `vectre://help/<tool>` (у сокращённых — с полным текстом).
#[tokio::test(flavor = "multi_thread")]
async fn descriptions_are_short_and_every_tool_has_a_help_resource() {
    let link = vect_mcp::testkit::FakeGuiLink::new();
    let gui = common::start_server(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::gui(link))),
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    for live in [&start().await, &gui] {
        for t in live.client.list_all_tools().await.unwrap() {
            let d = t.description.as_deref().unwrap_or_default();
            let n = d.chars().count();
            assert!(n <= vect_mcp::help::MAX_DESCRIPTION, "{}: description is {n} chars", t.name);
            let uri = format!("{}{}", vect_mcp::help::PREFIX, t.name);
            let read = live
                .client
                .read_resource(rmcp::model::ReadResourceRequestParams::new(uri.clone()))
                .await
                .unwrap_or_else(|e| panic!("{uri}: {e}"));
            let text = match &read.contents[0] {
                rmcp::model::ResourceContents::TextResourceContents { text, .. } => text.clone(),
                other => panic!("{uri}: {other:?}"),
            };
            assert!(text.starts_with(t.name.as_ref()), "{uri}: {text}");
            if vect_mcp::help::long_tools().contains(&t.name.as_ref()) {
                assert!(text.chars().count() > n, "{uri}: the long text is missing");
                assert!(d.contains(&format!("vectre://help/{}", t.name)), "{}: no pointer", t.name);
            }
            if t.input_schema
                .get("properties")
                .and_then(|p| p.as_object())
                .is_some_and(|p| !p.is_empty())
            {
                assert!(text.contains("Arguments:"), "{uri}: {text}");
            }
        }
    }
}
