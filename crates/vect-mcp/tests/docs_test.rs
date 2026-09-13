//! `docs/mcp.md` не может отстать от кода: таблица инструментов в разделе
//! `## Инструменты` — ровно `list_tools`: имя и первая строка описания
//! каждого инструмента, и ни одной строки про инструмент, которого нет.
//! При расхождении тест печатает таблицу целиком — её и надо вставить.

mod common;

use std::collections::BTreeMap;

use common::start;

const DOC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/mcp.md");
const SECTION: &str = "## Инструменты";

/// Строка таблицы: имя в обратных кавычках, первая строка описания, `|`
/// экранирован.
fn row(name: &str, description: &str) -> String {
    let first = description.lines().next().unwrap_or_default().trim().replace('|', "\\|");
    format!("| `{name}` | {first} |")
}

/// Раздел `## Инструменты` документа до следующего `## `.
fn section(doc: &str) -> &str {
    let start = doc.find(SECTION).unwrap_or_else(|| panic!("{DOC} has no `{SECTION}` section"));
    let body = &doc[start + SECTION.len()..];
    let end = body.find("\n## ").unwrap_or(body.len());
    &body[..end]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tool_table_in_the_docs_is_list_tools() {
    let live = start().await;
    let tools = live.client.list_all_tools().await.unwrap();
    let expected: BTreeMap<String, String> = tools
        .iter()
        .map(|t| (t.name.to_string(), row(&t.name, t.description.as_deref().unwrap_or_default())))
        .collect();
    assert_eq!(expected.len(), 22);

    let doc = std::fs::read_to_string(DOC).unwrap_or_else(|e| panic!("{DOC}: {e}"));
    let table = section(&doc);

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
            "docs/mcp.md `{SECTION}` differs from list_tools.\n\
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
        "claude mcp add --transport http vectre http://127.0.0.1:7391/mcp --header \"Authorization: Bearer <token>\"",
        "npx @modelcontextprotocol/inspector",
        "mcp.json",
        "--no-token",
        "--stdio",
        "--listen 127.0.0.1:7391",
    ] {
        assert!(doc.contains(needle), "docs/mcp.md does not say `{needle}`");
    }
}
