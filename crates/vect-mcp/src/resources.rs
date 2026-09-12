//! Ресурсы MCP: открытые образы (`vectre://{image}`) и три шаблона —
//! `vectre://{image}/function/{addr}`, `…/disasm/{addr}`, `…/ssa/{addr}`.
//!
//! Ресурс — та же дорога, что у инструмента с тем же именем
//! ([`VectServer::read_function`] и соседи): текст ресурса слово в слово
//! равен текстовому блоку инструмента, чтобы агент мог сослаться на объект
//! ссылкой, а не переспрашивать. Отказ образа (`is_error` у инструмента)
//! для ресурса — ошибка `invalid_params` с тем же текстом: у чтения ресурса
//! нет «ответа с ошибкой», только ответ или ошибка.

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, Resource, ResourceTemplate};
use tokio_util::sync::CancellationToken;

use crate::VectServer;
use crate::workspace::Workspace;

/// Схема URI ресурсов.
pub const SCHEME: &str = "vectre://";

/// Что просят у образа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Function,
    Disasm,
    Ssa,
}

impl Kind {
    fn segment(self) -> &'static str {
        match self {
            Kind::Function => "function",
            Kind::Disasm => "disasm",
            Kind::Ssa => "ssa",
        }
    }
}

/// Разобранный URI ресурса: образ, что просят, адрес.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceUri {
    pub image: String,
    pub kind: Kind,
    pub addr: u64,
}

/// Адрес из URI — hex, с `0x` или без, как у `vectre`.
pub fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).ok()
}

/// `vectre://{image}/{function|disasm|ssa}/{addr}` — или `None`, если это
/// не такой URI.
pub fn parse(uri: &str) -> Option<ResourceUri> {
    let rest = uri.strip_prefix(SCHEME)?;
    let mut parts = rest.split('/');
    let image = parts.next().filter(|s| !s.is_empty())?.to_owned();
    let kind = match parts.next()? {
        "function" => Kind::Function,
        "disasm" => Kind::Disasm,
        "ssa" => Kind::Ssa,
        _ => return None,
    };
    let addr = parse_addr(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(ResourceUri { image, kind, addr })
}

/// URI ресурса для образа, вида и адреса.
pub fn uri(image: &str, kind: Kind, addr: u64) -> String {
    format!("{SCHEME}{image}/{}/{addr:#x}", kind.segment())
}

/// Открытые образы как ресурсы: `vectre://{image}`, имя — путь.
pub fn list(ws: &Workspace) -> Vec<Resource> {
    ws.list()
        .into_iter()
        .map(|(id, slot)| {
            Resource::new(format!("{SCHEME}{id}"), slot.path.clone()).with_description(format!(
                "{}-bit PE image, {} patches",
                slot.bits(),
                slot.patch_count()
            ))
        })
        .collect()
}

/// Три шаблона.
pub fn templates() -> Vec<ResourceTemplate> {
    let t = |kind: Kind, what: &str| {
        ResourceTemplate::new(
            format!("{SCHEME}{{image}}/{}/{{addr}}", kind.segment()),
            kind.segment(),
        )
        .with_description(format!("{what}; addr — hex, как `0x140003130`"))
        .with_mime_type("text/plain")
    };
    vec![
        t(
            Kind::Function,
            "Функция: имя, границы, блоки, кто зовёт и кого зовёт — текст инструмента `function`",
        ),
        t(Kind::Disasm, "Листинг функции по блокам — текст инструмента `disasm`"),
        t(Kind::Ssa, "SSA функции после проходов — текст инструмента `ssa`"),
    ]
}

impl VectServer {
    /// Текст ресурса — текстовый блок инструмента с тем же именем; отказ
    /// образа — `invalid_params` с его текстом.
    pub async fn read_resource_text(
        &self,
        uri: &ResourceUri,
        ct: CancellationToken,
    ) -> Result<String, McpError> {
        let result = match uri.kind {
            Kind::Function => self.read_function(&uri.image, uri.addr, ct).await?,
            Kind::Disasm => self.read_disasm(&uri.image, uri.addr, ct).await?,
            Kind::Ssa => self.read_ssa(&uri.image, uri.addr, false, ct).await?,
        };
        text_of(result)
    }
}

/// Текстовый блок ответа; ответ с `is_error` — ошибка с тем же текстом.
fn text_of(result: CallToolResult) -> Result<String, McpError> {
    let text =
        result.content.iter().find_map(|c| c.as_text().map(|t| t.text.clone())).unwrap_or_default();
    if result.is_error == Some(true) {
        return Err(McpError::invalid_params(text, None));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris_parse_and_print_back() {
        let u = parse("vectre://img1/function/0x140003130").unwrap();
        assert_eq!(
            u,
            ResourceUri { image: "img1".into(), kind: Kind::Function, addr: 0x140003130 }
        );
        assert_eq!(uri("img1", Kind::Function, 0x140003130), "vectre://img1/function/0x140003130");
        assert_eq!(parse("vectre://img2/ssa/140003130").unwrap().kind, Kind::Ssa);
        assert_eq!(parse("vectre://img2/disasm/0x10").unwrap().addr, 0x10);
        for bad in [
            "vectre://img1",
            "vectre://img1/function",
            "vectre://img1/function/zz",
            "vectre://img1/cfg/0x10",
            "vectre:///function/0x10",
            "vectre://img1/function/0x10/extra",
            "file:///x",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
