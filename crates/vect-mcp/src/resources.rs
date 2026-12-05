//! Ресурсы MCP: открытые образы (`vectre://{image}`) и три шаблона —
//! `vectre://{image}/function/{addr}`, `…/disasm/{addr}`, `…/ssa/{addr}`.
//!
//! Ресурс — та же дорога, что у инструмента с тем же именем
//! ([`VectServer::read_function`] и соседи): текст ресурса слово в слово
//! равен текстовому блоку инструмента, чтобы агент мог сослаться на объект
//! ссылкой, а не переспрашивать. Образ `vectre://{image}` — то, что
//! `resources/list` перечисляет, — читается тоже: его строка из `images` и
//! текст `sections`. Отказ образа (`is_error` у инструмента)
//! для ресурса — ошибка `invalid_params` с тем же текстом: у чтения ресурса
//! нет «ответа с ошибкой», только ответ или ошибка.

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, Resource, ResourceTemplate};
use tokio_util::sync::CancellationToken;

use crate::VectServer;
use crate::tools::args::ImageInfo;
use crate::tools::args::sections_of;
use crate::tools::{image_line, sections_text};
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

/// Разобранный URI ресурса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceUri {
    /// `vectre://{image}` — сам образ, как в `resources/list`.
    Image(String),
    /// `vectre://{image}/{function|disasm|ssa}/{addr}`.
    At { image: String, kind: Kind, addr: u64 },
}

/// Адрес из URI — hex, с `0x` или без, как у `vectre`.
pub fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).ok()
}

/// `vectre://{image}` или `vectre://{image}/{function|disasm|ssa}/{addr}` —
/// или `None`, если это не такой URI.
pub fn parse(uri: &str) -> Option<ResourceUri> {
    let rest = uri.strip_prefix(SCHEME)?;
    let mut parts = rest.split('/');
    let image = decode(parts.next().filter(|s| !s.is_empty())?)?;
    let Some(segment) = parts.next() else {
        return Some(ResourceUri::Image(image));
    };
    let kind = match segment {
        "function" => Kind::Function,
        "disasm" => Kind::Disasm,
        "ssa" => Kind::Ssa,
        _ => return None,
    };
    let addr = parse_addr(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(ResourceUri::At { image, kind, addr })
}

/// URI ресурса для образа, вида и адреса.
pub fn uri(image: &str, kind: Kind, addr: u64) -> String {
    format!("{SCHEME}{}/{}/{addr:#x}", encode(image), kind.segment())
}

/// Идентификатор образа в URI (MCP-1: имя файла — пробелы, `#`, `%`, не
/// ASCII): всё, кроме `A-Z a-z 0-9 - . _ ~`, — `%XX` по байтам UTF-8.
pub fn encode(image: &str) -> String {
    let mut out = String::with_capacity(image.len());
    for b in image.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{b:02X}"));
        }
    }
    out
}

/// Обратное [`encode`]; битый `%` или не UTF-8 — `None`.
fn decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Имя и аргументы чтения ресурса для журнала вызовов: имя — шаблон
/// (`vectre://{image}/function/{addr}`), аргументы — `image` и `addr`; URI не
/// наш — имя `resource`, аргумент — сам URI (сводка его обрежет).
pub fn journal_entry(
    uri: &str,
    parsed: Option<&ResourceUri>,
) -> (String, serde_json::Map<String, serde_json::Value>) {
    let mut args = serde_json::Map::new();
    let name = match parsed {
        Some(ResourceUri::Image(image)) => {
            args.insert("image".into(), image.clone().into());
            format!("{SCHEME}{{image}}")
        }
        Some(ResourceUri::At { image, kind, addr }) => {
            args.insert("image".into(), image.clone().into());
            args.insert("addr".into(), (*addr).into());
            format!("{SCHEME}{{image}}/{}/{{addr}}", kind.segment())
        }
        None => {
            args.insert("uri".into(), uri.into());
            "resource".to_owned()
        }
    };
    (name, args)
}

/// Открытые образы как ресурсы: `vectre://{image}`, имя — путь.
pub fn list(ws: &Workspace) -> Vec<Resource> {
    ws.list()
        .into_iter()
        .map(|(id, slot)| {
            Resource::new(format!("{SCHEME}{}", encode(&id.0)), slot.path.clone())
                .with_description(format!(
                    "{}-bit PE image, {} patches; текст — строка `images` и секции",
                    slot.bits(),
                    slot.patch_count()
                ))
                .with_mime_type("text/plain")
        })
        .collect()
}

/// MCP-1: ресурс кольца изменений — его можно прочитать (последние
/// события) и на него подписаться (`resources/updated`).
pub fn changes_resource() -> Resource {
    Resource::new(crate::changes::CHANGES_URI, "changes")
        .with_description(
            "Кольцо изменений: последние переименования, комментарии, функции, вкладки — \
             текст инструмента `changes`; подписка — уведомление на каждое новое событие",
        )
        .with_mime_type("text/plain")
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
        let result = match uri {
            ResourceUri::Image(image) => return self.read_image(image),
            ResourceUri::At { image, kind: Kind::Function, addr } => {
                self.read_function(image, *addr, ct).await?
            }
            ResourceUri::At { image, kind: Kind::Disasm, addr } => {
                self.read_disasm_raw(image, *addr, ct).await?
            }
            ResourceUri::At { image, kind: Kind::Ssa, addr } => {
                self.read_ssa(image, *addr, false, ct).await?
            }
        };
        text_of(result)
    }

    /// `vectre://{image}`: строка `images` об образе и текст `sections` —
    /// из разобранного образа, без снимка и без замка.
    fn read_image(&self, image: &str) -> Result<String, McpError> {
        let slot = self.slot(image)?;
        let info = ImageInfo {
            project: self.ws.image_project(&slot).map(|p| p.display().to_string()),
            image: image.to_owned(),
            path: slot.path.clone(),
            bits: slot.bits(),
            patches: slot.patch_count(),
        };
        let sections = sections_of(slot.image());
        Ok(image_line(&info) + &sections_text(&slot.path, &sections))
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
            ResourceUri::At { image: "img1".into(), kind: Kind::Function, addr: 0x140003130 }
        );
        assert_eq!(uri("img1", Kind::Function, 0x140003130), "vectre://img1/function/0x140003130");
        assert_eq!(
            parse("vectre://img2/ssa/140003130"),
            Some(ResourceUri::At { image: "img2".into(), kind: Kind::Ssa, addr: 0x140003130 })
        );
        assert_eq!(
            parse("vectre://img2/disasm/0x10"),
            Some(ResourceUri::At { image: "img2".into(), kind: Kind::Disasm, addr: 0x10 })
        );
        assert_eq!(parse("vectre://img1"), Some(ResourceUri::Image("img1".into())));
        // MCP-1: имя файла в URI — с процентами, туда и обратно.
        let u = uri("My Game #2.exe~3f2a", Kind::Ssa, 0x10);
        assert_eq!(u, "vectre://My%20Game%20%232.exe~3f2a/ssa/0x10");
        assert_eq!(
            parse(&u),
            Some(ResourceUri::At {
                image: "My Game #2.exe~3f2a".into(),
                kind: Kind::Ssa,
                addr: 0x10
            })
        );
        assert_eq!(parse("vectre://%zz/ssa/0x10"), None);
        for bad in [
            "vectre://",
            "vectre://img1/",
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
